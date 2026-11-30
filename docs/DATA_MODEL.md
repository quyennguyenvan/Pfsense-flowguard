# FlowGuard — Data Model (Embedded SQLite 3 Edition)

Status: **Revision 2.0 — Embedded SQLite 3 (WAL)** (approved 2026-11-27, ADR-021, ADR-022).
Supersedes the Revision 1.0 ClickHouse schema (`database/schemas/001_init.sql`).

---

## 1. Engine, File Layout, and Connection Pragmas

- **Database file:** `/var/db/flowguard/flowguard.db` (plus `flowguard.db-wal` and `flowguard.db-shm`).
- **Permissions:** directory `/var/db/flowguard` mode `0700` `root:wheel`; database files mode `0600` `root:wheel`.
- **Concurrency model:** **Single writer** (`flowguardd` collector/worker daemon) + **multiple concurrent readers** (pfSense PHP-FPM WebGUI pages and Dashboard widget opening with `SQLITE3_OPEN_READONLY`). State-changing WebGUI actions (e.g., recording a manual block in `audit_log` or acknowledging an alert) use short parameterized transactions with `busy_timeout = 5000`.

Mandatory pragmas applied on connection open:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA auto_vacuum = INCREMENTAL;   -- set before first table creation so pruning shrinks file without 2x disk spike
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
PRAGMA temp_store = MEMORY;
PRAGMA wal_autocheckpoint = 1000;
```

---

## 2. Retention and Hard Disk-Budget Policy (ADR-022)

| Table | Purpose | Default Age Limit | Disk-Pressure Behavior (`max_db_mb` default 500 MB SSD / 50 MB RAM-disk) |
|---|---|---|---|
| `network_flows` | Paired conversation records (5-tuple) | **7 days** (configurable 1–30 d) | **Pruned first** (oldest 5,000 rows per cycle + `PRAGMA incremental_vacuum`) whenever DB size exceeds 90% of `max_db_mb`. |
| `hourly_flow_aggregates` | Hourly per-host/dest/port rollups | **90 days** | Preserved during normal pruning; trimmed below 90 d only in emergency (>98% cap after `network_flows` is empty). |
| `daily_destination_aggregates` | Daily per-host/destination rollups | **365 days** | Preserved up to 365 days (compact footprint). |
| `host_inventory` | LAN hosts, first/last seen, DHCP/ARP hints | Latest state (prune unseen > 365 d) | Preserved. |
| `destination_intelligence` | Cached RDAP, GeoIP, ASN, rDNS, reputation | **30 days** (`expires_at`) | Expired rows pruned hourly. |
| `security_alerts` | Anomaly detection signals | **365 days** | Preserved. |
| `audit_log` | Security & firewall block/unblock audit trail | **Persistent (never auto-deleted)** | Never pruned; also mirrored to pfSense `syslog`. |
| `system_health` | Daemon, exporter, and disk telemetry | **30 days** | Oldest pruned automatically. |

**Filesystem safety floor:** If free disk space on `/var/db/flowguard` drops below **20% or 512 MB** (128 MB on RAM-disk), `flowguardd` immediately pauses new flow writes (`storage_paused`), prunes raw rows, and surfaces a warning in the pfSense Dashboard widget and Status page.

---

## 3. Conventions

- **Timestamps:** Integer **Unix epoch milliseconds (`INTEGER`)** in UTC (`flow_start_ms`, `flow_end_ms`, `created_at_ms`), and integer epoch seconds floored to the hour (`hour_ts = (ms/1000) - ((ms/1000) % 3600)`) or day (`day_ts = (ms/1000) - ((ms/1000) % 86400)`). Integer timestamps in SQLite are 8 bytes, sort fastest, avoid timezone string bugs, and avoid `2038` overflow.
- **IP addresses:** Canonical normalized `TEXT` validated by `filter_var(..., FILTER_VALIDATE_IP)` + `inet_ntop(inet_pton($ip))` (lowercase compressed RFC 5952 for IPv6, dotted-quad without leading zeros for IPv4).
- **Directional counters (`INTEGER`):** Non-negative 64-bit integers. **`bytes_sent` is always LAN client -> remote; `bytes_received` is always remote -> LAN client** (ADR-011, ADR-016).
- **Unavailable fields:** Stored as `NULL` and rendered in the UI as `"Unknown"` (or `"Disabled"` when a provider is off), never `0` or guessed.

---

## 4. Schema Definition (`schema_version = 1`)

### 4.1 `schema_meta`

```sql
CREATE TABLE IF NOT EXISTS schema_meta (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
) WITHOUT ROWID;
```

### 4.2 `network_flows` (Paired Conversations — ADR-016)

```sql
CREATE TABLE IF NOT EXISTS network_flows (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id               TEXT NOT NULL UNIQUE,   -- deterministic hex SHA-256/UUIDv5 key
    ingest_time_ms        INTEGER NOT NULL,
    flow_start_ms         INTEGER NOT NULL,
    flow_end_ms           INTEGER NOT NULL,
    duration_ms           INTEGER NOT NULL,

    exporter_id           TEXT NOT NULL,          -- e.g. 'softflowd'
    observation_interface TEXT NOT NULL,          -- e.g. 'LAN', 'WAN_FPT', 'WAN_VIETTEL'
    observation_role      TEXT NOT NULL CHECK (observation_role IN ('lan','wan','other')),

    -- Normalized client -> remote orientation (source_ip is LAN client on LAN, local WAN IP on WAN)
    source_ip             TEXT NOT NULL,
    source_port           INTEGER NOT NULL,
    destination_ip        TEXT NOT NULL,
    destination_port      INTEGER NOT NULL,
    protocol              INTEGER NOT NULL,       -- IANA L4 protocol (6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6)

    direction             TEXT NOT NULL CHECK (direction IN ('outbound','inbound','lan_to_lan','other')),
    pairing_status        TEXT NOT NULL CHECK (pairing_status IN ('single_direction','paired')),

    bytes_sent            INTEGER NOT NULL,
    bytes_received        INTEGER NOT NULL,
    packets_sent          INTEGER NOT NULL,
    packets_received      INTEGER NOT NULL,

    tcp_flags             INTEGER NOT NULL DEFAULT 0,
    application_hint      TEXT NOT NULL DEFAULT 'Unknown',
    time_approx           INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_flows_start       ON network_flows (flow_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_flows_src_start   ON network_flows (source_ip, flow_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_flows_dst_start   ON network_flows (destination_ip, flow_start_ms DESC);
CREATE INDEX IF NOT EXISTS idx_flows_iface_start ON network_flows (observation_interface, flow_start_ms DESC);
```

### 4.3 `hourly_flow_aggregates` (90-Day Deduplicated LAN Rollup)

Populated transactionally at ingest **only** for `observation_role = 'lan'` and `direction IN ('outbound','inbound')` so WAN observations never double-count LAN host totals (ADR-011):

```sql
CREATE TABLE IF NOT EXISTS hourly_flow_aggregates (
    hour_ts               INTEGER NOT NULL,       -- UTC epoch seconds at start of hour
    source_ip             TEXT NOT NULL,          -- LAN client IP
    destination_ip        TEXT NOT NULL,          -- remote IP
    protocol              INTEGER NOT NULL,
    destination_port      INTEGER NOT NULL,

    flow_count            INTEGER NOT NULL DEFAULT 0,
    sum_bytes_sent        INTEGER NOT NULL DEFAULT 0,
    sum_bytes_received    INTEGER NOT NULL DEFAULT 0,
    sum_packets_sent      INTEGER NOT NULL DEFAULT 0,
    sum_packets_received  INTEGER NOT NULL DEFAULT 0,
    first_seen_ms         INTEGER NOT NULL,
    last_seen_ms          INTEGER NOT NULL,

    PRIMARY KEY (source_ip, hour_ts, destination_ip, protocol, destination_port)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_hourly_ts  ON hourly_flow_aggregates (hour_ts DESC);
CREATE INDEX IF NOT EXISTS idx_hourly_dst ON hourly_flow_aggregates (destination_ip, hour_ts DESC);
```

### 4.4 `daily_destination_aggregates` (365-Day Historical Analytics)

```sql
CREATE TABLE IF NOT EXISTS daily_destination_aggregates (
    day_ts                INTEGER NOT NULL,       -- UTC epoch seconds at 00:00:00 UTC
    source_ip             TEXT NOT NULL,          -- LAN client IP
    destination_ip        TEXT NOT NULL,          -- remote IP
    protocol              INTEGER NOT NULL,
    destination_port      INTEGER NOT NULL,

    flow_count            INTEGER NOT NULL DEFAULT 0,
    sum_bytes_sent        INTEGER NOT NULL DEFAULT 0,
    sum_bytes_received    INTEGER NOT NULL DEFAULT 0,
    sum_packets_sent      INTEGER NOT NULL DEFAULT 0,
    sum_packets_received  INTEGER NOT NULL DEFAULT 0,
    max_bps               INTEGER NOT NULL DEFAULT 0,
    first_seen_ms         INTEGER NOT NULL,
    last_seen_ms          INTEGER NOT NULL,

    PRIMARY KEY (source_ip, day_ts, destination_ip, protocol, destination_port)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_daily_ts  ON daily_destination_aggregates (day_ts DESC);
CREATE INDEX IF NOT EXISTS idx_daily_dst ON daily_destination_aggregates (destination_ip, day_ts DESC);
```

### 4.5 `interface_hourly_aggregates` (Per-Interface Observed Throughput, incl. Multi-WAN)

```sql
CREATE TABLE IF NOT EXISTS interface_hourly_aggregates (
    hour_ts               INTEGER NOT NULL,
    observation_interface TEXT NOT NULL,          -- 'LAN', 'WAN_FPT', 'WAN_VIETTEL', ...
    observation_role      TEXT NOT NULL,
    direction             TEXT NOT NULL,

    flow_count            INTEGER NOT NULL DEFAULT 0,
    sum_bytes_sent        INTEGER NOT NULL DEFAULT 0,
    sum_bytes_received    INTEGER NOT NULL DEFAULT 0,
    sum_packets_sent      INTEGER NOT NULL DEFAULT 0,
    sum_packets_received  INTEGER NOT NULL DEFAULT 0,

    PRIMARY KEY (observation_interface, hour_ts, direction)
) WITHOUT ROWID;
```

### 4.6 `host_inventory` (LAN Hosts + Local DHCP/ARP Metadata)

```sql
CREATE TABLE IF NOT EXISTS host_inventory (
    source_ip             TEXT NOT NULL,
    observation_interface TEXT NOT NULL,
    mac_address           TEXT,                   -- from pfSense ARP/DHCP if known, else NULL ('Unknown')
    hostname              TEXT,                   -- from pfSense DHCP/Unbound if known, else NULL ('Unknown')
    first_seen_ms         INTEGER NOT NULL,
    last_seen_ms          INTEGER NOT NULL,
    total_bytes_sent      INTEGER NOT NULL DEFAULT 0,
    total_bytes_received  INTEGER NOT NULL DEFAULT 0,
    total_flows           INTEGER NOT NULL DEFAULT 0,

    PRIMARY KEY (source_ip, observation_interface)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_hosts_last_seen ON host_inventory (last_seen_ms DESC);
```

### 4.7 `destination_intelligence` (Cached RDAP, GeoLite2, rDNS, Reputation)

```sql
CREATE TABLE IF NOT EXISTS destination_intelligence (
    ip                    TEXT NOT NULL,
    provider              TEXT NOT NULL,          -- 'rdap', 'geolite2', 'rdns', 'abuseipdb', 'virustotal'
    fetched_at_ms         INTEGER NOT NULL,
    expires_at_ms         INTEGER NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('ok','unavailable','error','disabled')),
    registry              TEXT,
    country               TEXT,
    network_range         TEXT,
    organization          TEXT,
    asn                   INTEGER,
    asn_org               TEXT,
    abuse_contact         TEXT,
    reverse_dns           TEXT,
    reputation_score      INTEGER,
    threat_class          TEXT,
    confidence            TEXT NOT NULL DEFAULT 'unknown',
    payload_json          TEXT NOT NULL DEFAULT '{}',

    PRIMARY KEY (ip, provider)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_intel_expires ON destination_intelligence (expires_at_ms);
```

### 4.8 `security_alerts` (Module 12 — Investigation Signals)

```sql
CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id              TEXT PRIMARY KEY,       -- UUIDv4
    created_at_ms         INTEGER NOT NULL,
    updated_at_ms         INTEGER NOT NULL,
    rule_name             TEXT NOT NULL,
    severity              TEXT NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
    source_ip             TEXT NOT NULL,
    destination_ip        TEXT,
    observed_behavior     TEXT NOT NULL,
    baseline_json         TEXT NOT NULL DEFAULT '{}',
    evidence_json         TEXT NOT NULL DEFAULT '{}',
    recommended_steps     TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed'))
);

CREATE INDEX IF NOT EXISTS idx_alerts_created ON security_alerts (created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_src     ON security_alerts (source_ip, created_at_ms DESC);
```

### 4.9 `audit_log` (Persistent Security & Firewall Operations — Module 11)

```sql
CREATE TABLE IF NOT EXISTS audit_log (
    event_id              TEXT PRIMARY KEY,       -- UUIDv4
    occurred_at_ms        INTEGER NOT NULL,
    actor                 TEXT NOT NULL,          -- pfSense authenticated username or 'system:expiry'
    actor_ip              TEXT NOT NULL,
    action                TEXT NOT NULL,          -- 'block_preview','block','unblock','expire','state_kill','mode_change','emergency_disable'
    mode                  TEXT NOT NULL,          -- 'readonly','simulation','enforce'
    source_ip             TEXT,
    destination_ip        TEXT,
    block_scope           TEXT,                   -- 'global' | 'host:<ip>'
    reason                TEXT NOT NULL DEFAULT '',
    intelligence_json     TEXT NOT NULL DEFAULT '{}',
    previous_state_json   TEXT NOT NULL DEFAULT '{}',
    new_state_json        TEXT NOT NULL DEFAULT '{}',
    firewall_result       TEXT NOT NULL CHECK (firewall_result IN ('not_applicable','success','failed','verify_failed')),
    expires_at_ms         INTEGER,
    rollback_status       TEXT NOT NULL CHECK (rollback_status IN ('not_needed','succeeded','failed')),
    config_hash_before    TEXT NOT NULL DEFAULT '',
    config_hash_after     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log (occurred_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_audit_dst  ON audit_log (destination_ip, occurred_at_ms DESC);
```

Application code exposes **INSERT and SELECT only** on `audit_log` (no `UPDATE` or `DELETE` helper exists, and every entry is simultaneously written to pfSense `logger()`).

Phase 11 (ADR-027, v0.5.0) reuses `security_alerts` for `inbound_burst`, `inbound_host_fanout`, and `inbound_port_sweep` (`source_ip` = the public address) and reuses `audit_log` with actor `telegram:<chat id>`. It adds no second block table. The `getUpdates` offset, pending confirmation and sent alert ids live in `system_health` component `telegram` (`metrics_json`). That row must not store the bot token. The token stays in `/usr/local/etc/flowguard/telegram.token`.

### 4.10 `system_health`

```sql
CREATE TABLE IF NOT EXISTS system_health (
    component             TEXT PRIMARY KEY,       -- 'collector', 'storage', 'softflowd', 'rdap'
    checked_at_ms         INTEGER NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('ok','degraded','down')),
    detail                TEXT NOT NULL DEFAULT '',
    metrics_json          TEXT NOT NULL DEFAULT '{}'
) WITHOUT ROWID;
```

---

## 5. Query Discipline and Backup

1. **No unbounded queries:** Every WebGUI query enforces both a time bound (`flow_start_ms >= :since`) and a `LIMIT` (`<= 500` rows per page; CSV export streamed with bounded window).
2. **Sort/filter safety:** Column names in `ORDER BY` are mapped through a strict PHP `switch`/whitelist; all user filter values use `SQLite3Stmt::bindValue()`.
3. **Consistent live backup:** Because SQLite is a single file in WAL mode, backups use `SQLite3::backup()` (online atomic copy API) to write a clean snapshot to `/var/db/flowguard/backups/` (or administrator download from *Services > FlowGuard > Settings*) without stopping `flowguardd`.
