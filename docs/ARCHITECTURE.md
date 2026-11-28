# FlowGuard — System Architecture (All-in-One pfSense Edition)

Status: **Revision 2.0 — All-in-One on pfSense** (approved 2026-11-27, ADR-021, ADR-022, ADR-023).
Supersedes the Revision 1.0 two-server (pfSense + external Linux/ClickHouse) architecture.
Mechanisms marked *(PoC)* or **[ASSUME]** depend on staging gates G0–G5 in `TECHNICAL_FEASIBILITY.md` §6.

---

## 1. Context and Single-Appliance Topology

FlowGuard deploys **entirely inside pfSense CE 2.9.2** as a native pfSense package (`pfSense-pkg-flowguard`), alongside Netgate's official `pfSense-pkg-softflowd`. **No external Linux server, Docker host, ClickHouse cluster, or separate web port is used.**

```
                         Internet
                            │
             ┌──────────────┴──────────────┐
             │  WAN_FPT        WAN_VIETTEL │  (discovered at runtime from pfSense config)
             └──────────────┬──────────────┘
     ┌──────────────────────┴────────────────────── pfSense CE 2.9.2 (FreeBSD 16.0-CURRENT) ──┐
     │                                                                                         │
     │  [1. Packet / Flow Observation]                                                         │
     │      LAN (+ optional VLANs / WANs) ──► softflowd (stock pfSense package)                │
     │                                              │                                          │
     │                                              │ NetFlow v9 / IPFIX over loopback ONLY    │
     │                                              │ udp://127.0.0.1:2055                     │
     │                                              ▼                                          │
     │  [2. Local Collector & Worker Service — flowguardd (PHP CLI, nice +10, mem <= 128M)]    │
     │      • Bounds-checked NetFlow v9 / IPFIX decoder (ADR-014, ADR-023)                     │
     │      • Interface attribution by softflowd ifindex + runtime pfSense interface map       │
     │      • Leg normalizer, deterministic event_id dedupe, 5 s conversation pairing          │
     │      • Local host enrichment (pfSense DHCP leases + ARP table, read-only)               │
     │      • On-demand / queued IP intelligence (RDAP, rDNS, local GeoLite2, opt-in plugins)  │
     │      • Retention pruner + hard disk-budget & free-space guardrails (ADR-022)            │
     │      • Temporary block expiry check (Phase 7)                                           │
     │                                              │                                          │
     │                                              │ Batched WAL transactions (1 s / 500 rows)│
     │                                              ▼                                          │
     │  [3. Embedded Local Storage — SQLite 3 (/var/db/flowguard/flowguard.db, 0600)]          │
     │      • network_flows (raw paired conversations: default 7d AND <= 500 MB cap)           │
     │      • hourly_flow_aggregates (90d)  • daily_destination_aggregates (365d)              │
     │      • host_inventory  • destination_intelligence  • security_alerts  • audit_log       │
     │                                              ▲                                          │
     │                                              │ Direct local read-only / transactional   │
     │                                              │ queries (no TCP API, no bearer token)    │
     │                                              │                                          │
     │  [4. Native pfSense WebGUI & Firewall Control Plane (PHP-FPM, nginx, csrf-magic)]       │
     │      • Status > Dashboard widget: /usr/local/www/widgets/widgets/flowguard.widget.php   │
     │      • Services > FlowGuard pages (/usr/local/www/packages/flowguard/*.php):            │
     │          Dashboard | Live Flows | Hosts | Destinations | Timeline | Intelligence        │
     │          Block Manager (FLOWGUARD_BLOCKLIST) | Alerts | Audit | Settings                │
     │      • Privileges: /etc/inc/priv/flowguard.priv.inc                                     │
     │      • Block Executor (Phase 7): config.xml alias/rule + write_config()                 │
     │        + filter_configure_sync() + pfctl verification + snapshot rollback               │
     └─────────────────────────────────────────────────────────────────────────────────────────┘
                            ▲
                            │ Existing pfSense HTTPS Admin WebGUI (session + RBAC + CSRF)
                    Administrator Browser
```

---

## 2. Components

### 2.1 Package Control & Presentation Layer (pfSense WebGUI)

| Sub-component | Responsibility | pfSense mechanism |
|---|---|---|
| Package manifest | Name, version, description, configuration pointer. | `files/usr/local/share/pfSense-pkg-flowguard/info.xml` **[DOC, verified T2]** |
| Package GUI & service XML | Settings form, top tabs, `<service>` registration, install/deinstall/resync hooks. | `files/usr/local/pkg/flowguard.xml` **[DOC, tabs/form verified T2; `<service>` A-13]** |
| Core package hooks & firewall adapter | Install/uninstall/sync hooks, runtime interface discovery, alias/rule config adapter. | `files/usr/local/pkg/flowguard.inc` (`config_get_path`, `config_set_path`, `write_config`, `filter_configure_sync`) **[SRC]** |
| Dashboard widget | Summary counters, top hosts/destinations, interface selector, independent AJAX refresh. | `files/usr/local/www/widgets/widgets/flowguard.widget.php` **[SRC P5]** |
| Application pages & JSON endpoints | Full in-GUI Dashboard, Live Flow Explorer, Host Intelligence, Historical Destinations, Traffic Timeline, IP Intelligence modal, Block Manager, Alerts, Audit Log. | `files/usr/local/www/packages/flowguard/*.php` (`guiconfig.inc`, `head.inc`, `foot.inc`) **[SRC, verified T2]** |
| Privileges | Role-based access (`page-services-flowguard`, view/investigate/firewall/admin/audit). | `files/etc/inc/priv/flowguard.priv.inc` **[SRC P11, verified file placement T2; runtime enforcement T7]** |

Hard rules for the package:
- **Zero modifications to pfSense core files** (verified mechanism: `pfsense_snapshot.sh diff` + `pkg check -sa`).
- **No `pfctl` table or rule edits that bypass `config.xml`** (ADR-006).
- **No shell execution with unvalidated input;** prefer native PHP functions (`SQLite3`, `stream_socket_server`, `curl`, `dns_get_record`) and `escapeshellarg()` after strict `filter_var` IP validation where `pfctl` is required.

### 2.2 On-Box Collector & Background Daemon (`flowguardd`)

Implemented in pure PHP CLI under `/usr/local/pkg/flowguard/` with entry point `/usr/local/libexec/flowguardd.php` and RC script `/usr/local/etc/rc.d/flowguard.sh` (ADR-023):

| Module | Path under `/usr/local/pkg/flowguard/` | Responsibility |
|---|---|---|
| `netaddr.inc` | IP validation & classification | Strict IPv4/IPv6 parsing, canonicalization, private/reserved/CGNAT/pfSense-self classification (SEC-IN-01/02). |
| `netflow_decoder.inc` | Collector decoder | Stateful, bounds-checked NetFlow v9 & IPFIX decoder (ported from ADR-014; max 512 templates). |
| `normalizer.inc` | Attribution & pairing | Maps `input_if` via `softflowd` interface index (ADR-020), classifies client/remote & direction (ADR-011), deduplicates `event_id`, pairs reverse legs within 5 s window (ADR-016). |
| `storage_sqlite.inc` | Embedded DB layer | Opens `/var/db/flowguard/flowguard.db` in WAL mode, runs schema migrations, executes batched inserts + transactional hourly/daily/host upserts, enforces size & free-space caps (ADR-022), serves parameterized read queries to WebGUI. |
| `host_resolver.inc` | Local LAN metadata | Reads pfSense DHCP leases and ARP table (read-only) to attach MAC and hostname to `host_inventory` when available ("Unknown" otherwise). **[ASSUME — verify paths on 2.9.2]** |
| `intelligence.inc` | Destination enrichment | IANA RDAP (SSRF-guarded, SEC-SSRF-02), local MaxMind GeoLite2 `.mmdb` reader (pure PHP, zero native C extension), reverse DNS, opt-in AbuseIPDB/VirusTotal plugins. Cached in `destination_intelligence`. |
| `detection.inc` | Anomaly signals | Periodic evaluation of lightweight SQLite aggregate baselines (Phase 8). |
| `firewall_manager.inc` | Safe block engine | Simulation planner, protected-IP checks, `FLOWGUARD_BLOCKLIST` config writer, `pfctl` verifier, snapshot rollback, and temporary-block expiry (Phase 7). |

### 2.3 Data Stores on pfSense

| Store | Path | Purpose | Protection & Limits |
|---|---|---|---|
| SQLite 3 database | `/var/db/flowguard/flowguard.db` (+ `-wal`, `-shm`) | Flows, hourly/daily aggregates, host inventory, intelligence cache, alerts, audit log, health. | Dir `0700`, file `0600` `root:wheel`. Hard size cap (default 500 MB SSD / 50 MB RAM-disk) + 20% free-space floor (ADR-022). |
| pfSense `config.xml` | `installedpackages/flowguard/config/0` | Mode, interface role overrides, retention/disk caps, `FLOWGUARD_BLOCKLIST` alias & managed rule metadata. | Managed via `config_get_path`/`config_set_path`. **No API keys or secrets.** |
| Secret key directory | `/usr/local/etc/flowguard/` | Optional third-party API keys (`abuseipdb.key`, `virustotal.key`) and optional GeoLite2 `.mmdb` files. | Dir `0700`, key files `0600` `root:wheel`. Left intact on uninstall unless purged explicitly. |
| pfSense syslog | `logger()` / system log | Redundant local security audit trail alongside SQLite `audit_log`. | Standard pfSense system log rotation & remote syslog support. |

---

## 3. Data Flow

### 3.1 Steady-State Flow Ingestion (Loopback -> SQLite WAL)

1. `softflowd` captures packets on configured interfaces (LAN primary; optional WAN_FPT, WAN_VIETTEL) and exports NetFlow v9 datagrams to `127.0.0.1:2055`.
2. `flowguardd` receives datagrams on `udp://127.0.0.1:2055` (loopback-only check), decodes records, and maps `input_if` to the logical interface and role (`lan`, `wan`, `other`) discovered from pfSense's live `config.xml` and runtime interface state (automatically tracking DHCP/PPPoE WAN IP changes!).
3. `normalizer.inc` classifies legs (`c2r` / `r2c` / `lan_to_lan` / `other`), checks the in-memory `event_id` dedupe window, and pairs bidirectional legs within 5 seconds.
4. Every 1 second (or 500 ready conversations), `storage_sqlite.inc` checks filesystem free space and DB size, then executes **one SQLite WAL transaction** that:
   - Inserts conversations into `network_flows`.
   - Upserts LAN client conversations (`observation_role = 'lan'` and `direction IN ('outbound','inbound')`) into `hourly_flow_aggregates`, `daily_destination_aggregates`, and `host_inventory`.
5. Every 60 seconds, `flowguardd` updates `system_health`, refreshes DHCP/ARP host hints, and runs incremental retention/size pruning (`DELETE` bounded batch + `PRAGMA incremental_vacuum`).

### 3.2 Dashboard Widget & WebGUI Queries

1. Administrator opens pfSense *Status > Dashboard* or *Services > FlowGuard*.
2. PHP page verifies pfSense session (`guiconfig.inc`) and privilege (`page-services-flowguard` / sub-privileges).
3. PHP opens `/var/db/flowguard/flowguard.db` with `SQLITE3_OPEN_READONLY` (for read views), runs bounded parameterized queries with explicit `LIMIT` and time windows, and returns rendered HTML or JSON (for widget/table AJAX refresh).
4. Because SQLite is in WAL mode, WebGUI read queries never block `flowguardd` batch writes and vice versa.

### 3.3 Controlled Block / Unblock Request (Phase 7)

1. Operator clicks a public destination IP in FlowGuard -> WebGUI opens the confirmation modal, reading cached/live RDAP + GeoIP + local SQLite impact metrics (`active hosts`, `recent bytes`, `pfctl -vvss` matching states).
2. Operator explicitly confirms action and state-termination choice (`csrf-magic` token + short-lived preview confirmation token).
3. `firewall_manager.inc` re-validates IP (SEC-IN-01/02, protected-IP check including pfSense self IPs, gateways, DNS servers), snapshots the relevant `config.xml` subtree, updates `FLOWGUARD_BLOCKLIST` via `config_set_path()` + `write_config()`, calls `filter_configure_sync()`, and verifies via `pfctl -t FLOWGUARD_BLOCKLIST -T show`.
4. On verification failure, restores the snapshot immediately and logs `rollback_status = succeeded | failed` to both SQLite `audit_log` and pfSense `logger()`.

---

## 4. Resource Isolation and Failure Modes (Firewall-First Safety)

Because FlowGuard runs on the firewall itself, **firewall packet forwarding and WebGUI availability always take priority over analytics**:

| Condition / Failure | Designed Behavior |
|---|---|
| Disk usage exceeds `max_db_mb` (default 500 MB) | Oldest `network_flows` rows are pruned in small batches + `PRAGMA incremental_vacuum`; hourly/daily aggregates are preserved. |
| `/var/db` free disk drops below 20% or 512 MB | `flowguardd` stops inserting new rows immediately (`storage_paused`), prunes raw rows, and raises a banner in the widget/status page. Firewall `/var` is never filled. |
| pfSense RAM-disk (`/var` MFS) enabled | Detected from config; default cap drops to 50 MB with a clear UI warning that raw flows do not survive reboot unless backed up. |
| High traffic burst / CPU spike | `flowguardd` runs at `nice +10` with bounded UDP receive buffer and `memory_limit = 128M`; excess UDP packets on loopback drop harmlessly in kernel without blocking `pf` or `softflowd`. |
| `flowguardd` stopped or crashed | `softflowd` UDP packets to `127.0.0.1:2055` are dropped locally; firewall rules, routing, and existing `FLOWGUARD_BLOCKLIST` alias remain 100% active. WebGUI shows "Collector service stopped". |
| Corrupted SQLite DB (power loss) | If `PRAGMA quick_check` fails on startup, `flowguardd` renames the broken file to `flowguard.db.corrupt.<ts>` (preserving `audit_log` recovery forensics if readable) and initializes a fresh DB rather than crash-looping. |
| Intelligence provider unreachable | Lookup times out in <= 3 s; UI displays `"Unavailable"` — never blocks page load or fabricates data. |

---

## 5. Multi-WAN and Dynamic Interface Discovery

- FlowGuard reads pfSense's configured interfaces at runtime (`LAN`, `WAN_FPT`, `WAN_VIETTEL`, VLANs) and inspects `softflowd`'s selected interface list so `ifindex` (`1..N`) maps automatically without manual port numbers.
- Dynamic WAN addresses (DHCP / PPPoE on `WAN_FPT` or `WAN_VIETTEL`) are read dynamically on pfSense via interface helpers, eliminating stale static `local_addresses` files (solves R-32).
- Attribution invariant (ADR-011) is unchanged: **LAN observations are the sole source for LAN host byte totals**; WAN observations provide per-ISP path visibility only and are never summed into host totals.

---

## 6. Security Boundary Summary

Detailed controls are in `SECURITY.md`. With the external server removed, the boundary is strictly local:

```
 Operator Browser ──(HTTPS, pfSense session, RBAC, csrf-magic)──► pfSense WebGUI (FlowGuard PHP)
                                                                        │
      softflowd ──(udp://127.0.0.1:2055 loopback only)──► flowguardd ──►├─► /var/db/flowguard/flowguard.db (0600)
                                                               │        └─► config.xml + filter_configure_sync()
                                                               └──(HTTPS egress: RDAP / opt-in APIs only, SSRF-guarded)
```

**Zero new listening TCP or UDP ports are opened on any LAN or WAN interface.**
