# FlowGuard — Software Requirements Specification (All-in-One pfSense Edition)

Version: **2.0** (updated 2026-11-27 for the All-in-One pfSense Architecture, ADR-021..023).
Priority: **M** = MVP, **L** = later phase, **O** = optional / opt-in.

---

## 1. Introduction

### 1.1 Purpose
Define what FlowGuard must do, to what standard, and what it will not do, so that the architecture, tests, and delivery phases can be verified against it.

### 1.2 Product
FlowGuard is a **self-contained network flow intelligence, historical analytics, and firewall management package for pfSense CE 2.9.2**. All collection, storage (SQLite 3 WAL), intelligence lookups, dashboards, investigation views, and controlled firewall block operations run directly on the pfSense server inside the native pfSense WebGUI — **no additional Linux or VPS server is required**.

### 1.3 Definitions

| Term | Definition |
|---|---|
| Client | A LAN host that initiated or participated in a conversation on a `lan`-role interface. |
| Remote | The opposite endpoint of a conversation (external IP, or another internal host if LAN-to-LAN). |
| Conversation | A bidirectional flow built from one or two unidirectional NetFlow/IPFIX records within the pairing window. |
| Observed traffic | Traffic counted on any observation point (`LAN`, `WAN_FPT`, `WAN_VIETTEL`), not additive across interfaces. |
| Deduplicated traffic | LAN host totals computed strictly from `lan`-role interfaces (`direction IN ('outbound','inbound')`, ADR-011). |
| Simulation mode | All validation, intelligence preview, and rule/alias planning run and log to audit, with zero writes to `config.xml` or `pf`. |
| Enforce mode | Confirmed blocks write `FLOWGUARD_BLOCKLIST` in `config.xml`, reload `pf` safely, and verify runtime table state. |

### 1.4 Out of Scope (Explicit)
- External Linux/Docker/ClickHouse/FastAPI servers (retired by ADR-021).
- Packet payload inspection, DPI (`nDPI`), or TLS decryption.
- Automatic blocking of any kind (SAFE-02).
- Blocking private, reserved, CGNAT, loopback, link-local, or pfSense-owned/gateway/DNS addresses (SEC-IN-02, SAFE-08).
- pfSense Plus-only `pflow(4)` exporter.
- Multi-box / multi-tenant SaaS management.

---

## 2. Assumptions and Constraints

| ID | Statement | Impact if false |
|---|---|---|
| C-01 | Target is pfSense CE 2.9.2 on FreeBSD 16.0-CURRENT amd64 with PHP 8.5. | Re-validate runtime extensions (`php -m`, A-11). |
| C-02 | Interface names (`LAN`, `WAN_FPT`, `WAN_VIETTEL`, VLANs) are discovered dynamically from pfSense config; none are hard-coded. | Runtime discovery UI & config reader mandatory. |
| C-03 | Firewall boot disk and RAM are finite; `/var` may even be a RAM disk (`use_mfs_tmpvar`). | Hard `max_db_mb` cap + 20% free-space cutoff are mandatory (ADR-022). |
| C-04 | `softflowd` + `flowguardd` share CPU with `pf` packet forwarding. | `flowguardd` runs at `nice +10` with bounded memory; load measured in G1. |
| C-05 | Usage context is **non-commercial** (confirmed 2026-11-27, Q2). | Governs opt-in AbuseIPDB/VirusTotal free tiers and MaxMind attribution. |

---

## 3. Functional Requirements

### 3.1 Native Dashboard & Widget (Module 1)

| ID | Requirement | Pri |
|---|---|---|
| FR-DASH-01 | Provide a **pfSense Dashboard Widget** (`/usr/local/www/widgets/widgets/flowguard.widget.php`) on *Status > Dashboard* AND a full *Services > FlowGuard > Dashboard* tab showing active flows, active LAN hosts, outbound throughput, inbound throughput. | M |
| FR-DASH-02 | Show top LAN source devices and top external destination IPs. | M |
| FR-DASH-03 | Show suspicious destinations, blocked destinations (`FLOWGUARD_BLOCKLIST`), and recent alerts (honest empty state until Phases 7–8). | M |
| FR-DASH-04 | Show local `flowguardd` collector health, `softflowd` exporter status, and SQLite DB size vs `max_db_mb` cap. | M |
| FR-DASH-05 | Interface selector: `LAN`, `WAN_FPT`, `WAN_VIETTEL`, and per-interface observed summary (never summed across roles). | M |
| FR-DASH-06 | Widget and Dashboard tab refresh via local pfSense AJAX JSON endpoints without reloading the full pfSense page. | M |
| FR-DASH-07 | Show data freshness / exporter lag (`newest flow age`). | M |

### 3.2 Live Flow Explorer (Module 2)

| ID | Requirement | Pri |
|---|---|---|
| FR-FLOW-01 | List recent paired conversations: source IP, source port, destination IP, destination port, L4 protocol. | M |
| FR-FLOW-02 | Show observation interface, direction, start/end time, duration, packets and bytes sent/received. | M |
| FR-FLOW-03 | Show average conversation throughput (`bytes / duration`). | M |
| FR-FLOW-04 | Show TCP flags summary when present; otherwise `"Unknown"`. | M |
| FR-FLOW-05 | Show application protocol as port-based hint or `"Unknown"`. | M |
| FR-FLOW-06 | Show cached hostname, destination country, and ASN when available; otherwise `"Unknown"`. | M |
| FR-FLOW-07 | Search, allow-listed column sort, and pagination. | M |
| FR-FLOW-08 | Filter by time window, protocol, interface, source IP, destination IP, and country. | M |
| FR-FLOW-09 | Export filtered view as CSV. | M |
| FR-FLOW-10 | Display explicit NetFlow export latency banner. | M |
| FR-FLOW-11 | Display `"Unknown"` for every unavailable field; never fabricate values. | M |

### 3.3 Host Intelligence (Module 3)

| ID | Requirement | Pri |
|---|---|---|
| FR-HOST-01 | Searchable list of observed LAN hosts from `host_inventory`. | M |
| FR-HOST-02 | Show IP, MAC address and hostname (enriched read-only from pfSense DHCP leases / ARP table when available, `"Unknown"` otherwise), interface, first seen, last seen, active status. | M |
| FR-HOST-03 | Show deduplicated uploaded/downloaded bytes, unique destinations, and flow count. | M |
| FR-HOST-04 | Host detail tabs: Overview, Destinations, Recent Connections, Timeline, Security Events. | M |

### 3.4 Historical Destination Analytics (Module 4)

| ID | Requirement | Pri |
|---|---|---|
| FR-HIST-01 | Per LAN host (or all LAN hosts), list contacted external destinations with hostname, country, ASN, organization, first seen, last seen. | M |
| FR-HIST-02 | Per destination: total flows, packets sent/received, bytes sent/received, max rate. | M |
| FR-HIST-03 | Group by source IP, destination IP, protocol, destination port. | M |
| FR-HIST-04 | Time ranges: 1 h, 24 h, 7 d, 30 d, 90 d, 365 d, custom (`<= 365 d`), seamlessly choosing `network_flows`, `hourly_flow_aggregates`, or `daily_destination_aggregates`. | M |
| FR-HIST-05 | Built-in views: top uploaders, top downloads, top total, most frequent, newly observed, by country, by ASN, by protocol/port. | M |
| FR-HIST-06 | Drill-down to raw `network_flows` within the retained raw window (and clear notice when querying older than raw retention). | M |
| FR-HIST-07 | `bytes_sent` = client -> remote; `bytes_received` = remote -> client, explicitly labelled. | M |

### 3.5 Traffic Timeline (Module 5)

| ID | Requirement | Pri |
|---|---|---|
| FR-TL-01 | Upload and download time series inside the pfSense UI (lightweight SVG/Canvas, zero external CDN dependencies). | M |
| FR-TL-02 | Hourly (up to 90 d) and daily (up to 365 d) buckets. | M |
| FR-TL-03 | Top destination, protocol, and country breakdown for selected range. | M |
| FR-TL-04 | Alert markers and period comparison. | L |

### 3.6 IP Intelligence (Module 6)

| ID | Requirement | Pri |
|---|---|---|
| FR-INT-01 | Inspect any public IP: registry, country, CIDR range, org, ASN, ASN org, abuse contact, rDNS, reputation, freshness, source. | M |
| FR-INT-02 | Primary registration lookup via IANA-bootstrapped HTTPS RDAP (SSRF-guarded, SEC-SSRF-02). | M |
| FR-INT-03 | Local GeoLite2 Country & ASN `.mmdb` support (optional file upload/path in `/usr/local/etc/flowguard/`, pure-PHP reader, mandatory attribution). | M |
| FR-INT-04 | Opt-in AbuseIPDB & VirusTotal plugins (disabled by default; API keys stored `0600` in `/usr/local/etc/flowguard/`). | O |
| FR-INT-05 | SQLite caching + per-provider rate limits; failures displayed as `"Unavailable"`. | M |

### 3.7–3.11 Controlled Firewall Blocking, Impact Preview, States & Audit (Modules 7–11, Phase 7)

All requirements `FR-MOD-01..05`, `FR-IMP-01..04`, `FR-FW-01..11`, `FR-STATE-01..05`, and `FR-AUD-01..03` are unchanged and execute **100% natively on pfSense**:
- Managed alias `FLOWGUARD_BLOCKLIST` updated via `config_set_path()` + `write_config()` + `filter_configure_sync()`, verified via `pfctl -t FLOWGUARD_BLOCKLIST -T show`, with automatic snapshot rollback on failure.
- Active connection impact preview reads `pfctl -vvss` + recent SQLite `network_flows`.
- Temporary block expiration runs inside `flowguardd`'s 60-second maintenance tick on pfSense.
- Every preview, simulation, block, unblock, state-kill, expiry, and rollback writes to SQLite `audit_log` **and** pfSense `logger()`.

### 3.12 Anomaly Detection (Module 12, Phase 8)
Modular PHP rule runner inside `flowguardd` evaluating SQLite hourly/daily baselines (`FR-DET-01..07`); alerts labelled strictly as investigation signals, never triggering automatic blocks.

### 3.13 Settings, Operations & Packaging

| ID | Requirement | Pri |
|---|---|---|
| FR-SET-01 | Auto-discover pfSense interfaces + `softflowd` status, with one-click guidance if `softflowd` is not yet pointed at `127.0.0.1:2055`. | M |
| FR-SET-02 | Modes: `readonly` (default), `simulation`, `enforce` (Phase 7), plus Emergency Disable (SAFE-06). | M |
| FR-SET-03 | Configurable `max_db_mb` cap (50–4096 MB, default 500 MB) and retention days (raw 7d, hourly 90d, daily 365d). | M |
| FR-SET-04 | Service control in *Status > Services* (`flowguardd`) + online SQLite backup download from GUI. | M |
| FR-PKG-01..05 | Clean `pkg` install, upgrade, and uninstall with **zero core file modifications**; uninstall preserves `/var/db/flowguard` and `/usr/local/etc/flowguard` unless operator explicitly purges data. | M |

### 3.14 Telegram reports and confirmed block (Module 14, Phase 11)

Phase 8 watches LAN hosts. Phase 11 adds signals for a **public** address sending abnormal traffic **from the Internet into the LAN**, reports that address to an opt-in Telegram chat, and lets that chat block the address after an explicit confirmation. FlowGuard does not inspect payloads; "abnormal" means the behaviour in `FR-DET-08..10`. Specified in ADR-027. Implemented in v0.5.0 and tested offline. Staging T26 is not run.

| ID | Requirement | Pri |
|---|---|---|
| FR-DET-08 | `inbound_burst`: one public source delivered ≥ 50 MiB inbound to LAN hosts in the last hour, and either first seen in that hour or ≥ 5× its previous-hour average (multiplier only after 6+ hours of history). | L |
| FR-DET-09 | `inbound_host_fanout`: one public source contacted ≥ 20 distinct LAN hosts in the last hour. | L |
| FR-DET-10 | `inbound_port_sweep`: one public source hit ≥ 30 distinct destination ports on LAN hosts in the last hour. | L |
| FR-TG-01 | Telegram is off until an administrator stores a bot token and at least one chat id. The token is a 0600 file under `/usr/local/etc/flowguard/`, never in `config.xml`, never displayed except its last 4 characters. | L |
| FR-TG-02 | The collector reaches Telegram only by outbound HTTPS to `api.telegram.org` (URL guard). It long-polls `getUpdates`. It opens no listening port. | L |
| FR-TG-03 | A new `FR-DET-08..10` alert is sent once to each allowlisted private chat: public address, rule, severity, bytes in, distinct LAN hosts, distinct ports, top 3 ports, and an explicit statement that nothing was blocked. No hostnames, MAC addresses, or raw flows. The same rule and address is not sent again for 6 hours. | L |
| FR-TG-04 | If Telegram cannot be reached, the alert still appears on the Alerts tab. Delivery failure is recorded and does not change the firewall. | L |
| FR-TG-05 | Only an allowlisted private chat (and, if configured, an allowlisted Telegram user id) may send commands. Group chats and every other chat are ignored. | L |
| FR-TG-06 | `/block` (by alert id or by a single public address) does not block. The bot replies with a one-line impact summary and a single-use code that expires in 5 minutes. `/yes <code>` is what applies the block. | L |
| FR-TG-07 | A confirmed `/block` is a 24-hour block of that one public address, through the same block manager as the WebGUI (alias, rules, pf table check, audit, expiry). A permanent block requires the word `permanent` on `/block` and a matching `/yes`. | L |
| FR-TG-08 | `/unblock <public-ip>` uses the same confirmation and the same unblock path. Networks (CIDR) and Emergency Disable are refused from Telegram. | L |
| FR-TG-09 | The block manager's refusals apply unchanged (private, reserved, CGNAT, protected firewall addresses, caps). The chat is told the reason. A refused or unconfirmed command writes nothing to the firewall. | L |
| FR-TG-10 | Audit actor is `telegram:<chat id>`. Result is `success`, `failed`, or `verify_failed`, matching the WebGUI. The bot token never appears in the audit row, the database, or the system log. | L |
| FR-TG-11 | **Send test message** uses the chat ids and bot token already saved and sends one fixed sentence that the chat is connected and nothing was blocked. The button does not save the form and does not change the firewall. `/test` and `/start` in an allowlisted private chat reply with the same sentence. A failed send is shown on the settings page and does not change the firewall. | L |

---

## 4. Non-Functional Requirements

| ID | Category | Requirement | Verification |
|---|---|---|---|
| NFR-01 | Accuracy | Directional L3 byte counts match `tcpdump`/pcap ground truth within exporter timeout bounds. | Unit fixtures + Staging G2 |
| NFR-02 | Firewall Protection | `flowguardd` runs at `nice +10`, RSS `<= 128 MB`, and pauses writes if `/var/db` free space `< 20%` or `< 512 MB` (`128 MB` on RAM-disk). | Unit test + Staging G1/G5 |
| NFR-03 | Query Latency | WebGUI page & widget queries return in `<= 500 ms` p95 at 500 MB DB cap. | Benchmark on synthetic 500 MB SQLite DB |
| NFR-04 | Zero Network Exposure | FlowGuard opens **no** TCP/UDP ports on LAN or WAN (`127.0.0.1:2055` UDP only). | `sockstat -46l` check on staging |
| NFR-05 | Self-Contained UI | Zero external JS/CSS CDNs; works offline/air-gapped inside pfSense Bootstrap theme. | Static asset check |

---

## 5. Internal WebGUI Endpoints (Replaces Remote `/api/v1/*`)

Instead of an external FastAPI server on port `8443`, FlowGuard provides session-authenticated, privilege-checked PHP endpoints under `/packages/flowguard/`:

| Path | Method | Purpose | Privilege |
|---|---|---|---|
| `/packages/flowguard/dashboard.php` | GET | Full Dashboard + JSON AJAX data (`?ajax=1`) | `page-services-flowguard` |
| `/packages/flowguard/flows.php` | GET | Live & historical 5-tuple Explorer + CSV export | `page-services-flowguard` |
| `/packages/flowguard/hosts.php` | GET | LAN Host Inventory & per-host detail/timeline | `page-services-flowguard` |
| `/packages/flowguard/destinations.php` | GET | 30d/90d/365d Historical Destination Analytics | `page-services-flowguard` |
| `/packages/flowguard/intelligence.php` | GET / POST | Cached read (GET) / trigger RDAP & plugin lookup (POST, CSRF) | `flowguard-investigate` |
| `/packages/flowguard/firewall.php` | GET / POST | Block preview, confirm block/unblock, emergency disable (POST, CSRF) | `flowguard-firewall` / `flowguard-admin` |
| `/packages/flowguard/alerts.php` | GET / POST | View & acknowledge anomaly signals | `page-services-flowguard` |
| `/packages/flowguard/audit.php` | GET | Persistent audit log viewer & export | `flowguard-audit-read` |
| `/pkg_edit.php?xml=flowguard.xml` | GET / POST | Package settings | `flowguard-admin` |
| `/widgets/widgets/flowguard.widget.php` | GET | Native pfSense Dashboard widget + AJAX refresh | `page-services-flowguard` |
