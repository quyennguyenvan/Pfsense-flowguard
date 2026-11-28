# FlowGuard — Technical Feasibility Report (All-in-One pfSense Edition)

Status: **Revision 2.0** (updated 2026-11-27 for the All-in-One pfSense Architecture, ADR-021..023).
Scope: validate every mechanism against **pfSense CE 2.9.2 (FreeBSD 16.0-CURRENT amd64)** and state clearly what was changed when retiring the external Linux/ClickHouse server.

---

## 1. Method and Evidence Standard

| Tag | Meaning |
|-----|---------|
| **[DOC]** | Verified in official Netgate documentation (`docs.netgate.com`) or vendor documentation. |
| **[SRC]** | Verified by reading pfSense source (`github.com/pfsense/pfsense` `master` snapshot `9363ac5b`, or `pfsense/FreeBSD-ports` `devel` for `pfSense-pkg-Cron` and `pfSense-pkg-softflowd`). |
| **[OBS]** | Observed directly on pfSense CE 2.9.2 (`FreeBSD 16.0-CURRENT`) during 2026-11-27 session checks. |
| **[MAN]** | Verified in the FreeBSD `pfctl(8)` manual page. |
| **[PKG]** | Verified from the official pfSense package repository index. |
| **[ASSUME]** | Not yet verified on a running pfSense CE 2.9.2 instance; gated by staging tests (`STAGING_PFSENSE.md`). |

---

## 2. Platform Facts Verified on pfSense CE 2.9.2

| # | Fact | Evidence |
|---|------|----------|
| P1 | pfSense CE **2.9.2-RELEASE** runs on **FreeBSD 16.0-CURRENT amd64**, config revision 24.8. | **[DOC][OBS]** |
| P2 | Base runtime includes **PHP 8.5.13** (`php-fpm` + `php` CLI), **nginx 1.30.7**, **OpenSSH 10.3p1**, **OpenSSL 3.5.7**. Default `admin` interactive shell is **tcsh**. | **[DOC][OBS]** |
| P3 | pfSense packages install cleanly via `pkg add` (`pkg create -M +MANIFEST -r stage -p plist`), invoke `/etc/rc.packages <name> POST-INSTALL`, register menus and tabs in `config.xml`, and leave core files untouched (`UNEXPECTED differences: 0` across 20,225 system files). | **[OBS]** (2026-11-27 install & snapshot diff) |
| P4 | Package GUI `password` fields are stored in **clear text** in `config.xml`. Secrets must live in root-only files (`0600`) outside `config.xml`. | **[DOC]** |
| P5 | Dashboard widgets live in `/usr/local/www/widgets/widgets/*.widget.php` and refresh asynchronously via AJAX without reloading the full page. | **[SRC]** `gateways.widget.php`, `index.php` |
| P6 | Configuration is read/written via `config_get_path()`, `config_set_path()`, `config_del_path()`, and persisted with `write_config($desc, $backup = true)`. | **[SRC]** `config.lib.inc` |
| P7 | Firewall reload is synchronous via `filter_configure_sync()` or asynchronous via `filter_configure()`. | **[SRC]** `filter.inc` |
| P8 | `filter_configure_sync()` kills any `pf` table not declared in `config.xml` aliases (`pfctl -sT` diff -> `pfctl -t <name> -T kill`). Persistent blocks **must** be config-first (ADR-006). | **[SRC]** `filter.inc` |
| P9 | Normal rule reloads do **not** flush the state table (`pfctl -F states` is only called on WAN IP change or manual state reset). | **[SRC]** `filter.inc`, `rc.newwanip` |
| P10 | Privileges are registered by package-owned files in `/etc/inc/priv/*.priv.inc` (`$priv_list`). Both `pfSense-pkg-Cron` and `pfSense-pkg-softflowd` use this mechanism. | **[SRC][OBS]** |
| P11 | Admin GUI forms and POST endpoints are protected automatically by `csrf-magic` when including `guiconfig.inc`. | **[SRC]** `guiconfig.inc` |
| P12 | `pfSense-pkg-softflowd` exports all selected interfaces to **one Host and one Port**, starting one `softflowd` daemon per interface with `-i <index>:<realif>` (`1..N`). Default NetFlow version in its XML is `10` (IPFIX), and "Flow Timestamp Precision: None" (`omit`) exports boot time rather than flow timestamps. | **[SRC]** `pfsense/FreeBSD-ports` `pfSense-pkg-softflowd` |

---

## 3. All-in-One Stack Feasibility on pfSense CE 2.9.2 (Rule 17 Analysis)

When the administrator changed the requirement from a two-server split to an **all-in-one pfSense deployment**, each component from the original prompt was re-evaluated against FreeBSD 16 / pfSense CE 2.9.2:

| Layer | Original Prompt (§4–§7) | Feasible on pfSense Box? | All-in-One Replacement (ADR-021..023) | Conditions / Verification Gate |
|---|---|---|---|---|
| Container runtime | Docker Compose | **NO.** Linux containers do not run natively on FreeBSD. | Native pfSense `.pkg` + FreeBSD `rc.d` service (`flowguard.sh`). | Verify `<service>` start/stop in staging (**A-13**). |
| Historical database | ClickHouse | **NO.** Not in pfSense pkg repo; multi-GB RAM & background merges endanger firewall stability and boot SSD wear. | **Embedded SQLite 3 (WAL mode)** at `/var/db/flowguard/flowguard.db` with `auto_vacuum = INCREMENTAL`, transactional hourly/daily rollups, 500 MB default cap, and 20% free-disk cutoff. | Verify `sqlite3` / `pdo_sqlite` in `php -m` (**A-11**). Raw retention bounded by disk cap (default 7d / 500 MB). |
| Backend / API server | Python 3 + FastAPI + Uvicorn + Pydantic | **NO (as designed).** `pydantic-core` requires Rust FreeBSD wheels not in pfSense; loopback HTTP API adds unnecessary auth/TLS complexity. | **Pure PHP 8.5** (`flowguardd` CLI collector/worker + direct read-only SQLite queries from pfSense WebGUI PHP pages). | PHP 8.5 CLI & FPM confirmed present (**[OBS]**). Verify extensions `sqlite3`, `curl`, `openssl` (**A-11**). |
| Service-to-service auth | mTLS / Bearer token on port `8443` | **Unnecessary.** Cross-host link no longer exists. | Local filesystem permissions (`0600` `root:wheel`) + pfSense WebGUI session, RBAC (`flowguard.priv.inc`), and `csrf-magic`. | Zero network ports opened on LAN/WAN. |
| Flow exporter | `softflowd` -> remote UDP | **YES (improved).** `softflowd` -> **`127.0.0.1:2055`** loopback. | Keep `pfSense-pkg-softflowd` pointed at `127.0.0.1:2055` (NetFlow v9, full flow tracking). `flowguardd` reads `softflowd` interface list & WAN IPs directly from pfSense runtime. | Measure `softflowd` + `flowguardd` combined CPU/RAM in staging (**G1**). |
| GeoIP / ASN lookup | Python `geoip2` + MaxMind `.mmdb` | **YES.** Pure-PHP MaxMind DB reader (Apache-2.0) or pure-PHP binary `.mmdb` parser requires **no C extension**. | Read user-supplied GeoLite2 `.mmdb` files locally from `/usr/local/etc/flowguard/` with mandatory MaxMind attribution. | Verify reader throughput in PHP unit tests. |
| Hostname / MAC enrichment | Unavailable remotely | **YES (better on-box).** pfSense holds `/var/dhcpd/var/db/dhcpd.leases` and ARP table locally. | `flowguardd` reads DHCP leases & ARP table read-only to populate LAN hostnames and MACs when present ("Unknown" otherwise). | Confirm exact lease file path & readability on 2.9.2 (**[ASSUME]**). |

---

## 4. Traffic Collection Options — Evaluation (Unchanged Core Finding, Simplified Transport)

1. **Option A — Native `pflow(4)`:** **NOT AVAILABLE** on pfSense CE 2.9.2 (pfSense Plus 24.03+ only) **[DOC][SRC]**. Rejected (ADR-001).
2. **Option B — `pfSense-pkg-softflowd` -> Loopback `127.0.0.1:2055`:** **SELECTED (ADR-002, ADR-021, ADR-023).** Available in official CE package repo; captures pre-NAT on LAN and post-NAT on WANs; loopback transport eliminates network sniffing/spoofing (closes R-33 on LAN wire).
3. **Option C — `ntopng`:** Rejected as dependency (Community lacks historical flow explorer; Enterprise requires paid license; heavy daemon) (ADR-004).
4. **Option D — External SPAN/TAP:** Out of scope for the all-in-one appliance deployment; `tcpdump` on staging VM serves as ground truth for gate G2.
5. **Option E — `pfctl -vvss` state polling:** Retained as a read-only on-box helper for active-connection counts in Block Impact Analysis (Module 8), not primary history (misses short flows).

---

## 5. Directional Byte Accounting & Multi-WAN Rules

- **`bytes_sent`** = LAN client -> remote destination; **`bytes_received`** = remote destination -> LAN client.
- Unidirectional NetFlow v9 records are paired within a 5-second window by reversed 5-tuple; unpaired flows are stored with `pairing_status = 'single_direction'` and `0` for the unseen direction (never fabricated).
- **Offline verification evidence (`spike/offline/` & `tests/fixtures/softflowd110/`):** Exported octet counts equal exact IPv4 L3 total length (`7/7` v9 flows and `8/8` IPFIX counters matched pcap ground truth). The PHP port of the decoder/normalizer must pass the exact same binary fixtures before staging deployment.
- **Multi-WAN rule (ADR-011):** Only `observation_role = 'lan'` (`direction IN ('outbound','inbound')`) feeds LAN host and historical destination totals. WAN observations (`WAN_FPT`, `WAN_VIETTEL`) are stored for per-WAN path throughput only and never double-counted into host totals.

---

## 6. Proof-of-Concept & Staging Gates (Updated for All-in-One)

All gates execute on a **staging pfSense CE 2.9.2 VM** (`docs/STAGING_PFSENSE.md`), never on the production firewall first:

| Gate | Question | Pass Criteria |
|---|---|---|
| **G0** | PHP 8.5 extensions & 2.9.2 runtime checks | `php -m` confirms `sqlite3`/`pdo_sqlite`, `curl`, `openssl`; verify `softflowd` XML config path and DHCP lease file path on 2.9.2. |
| **G1** | Combined on-box CPU, RAM, and tail-latency budget | 24 h staging run of `softflowd` + `flowguardd`: `flowguardd` RSS <= 128 MB, combined CPU within agreed budget, check R-29 burst behavior on FreeBSD BPF. |
| **G2** | Directional byte accuracy on pfSense | Known transfer + staging `tcpdump` capture compared against SQLite `network_flows` and `hourly_flow_aggregates` within L3 tolerance. |
| **G3** | Multi-interface `ifindex` attribution | Selecting `LAN` + `WAN_FPT` in `softflowd` populates `input_if` matching the package's `-i <idx>:<if>` numbering (`unmapped_ifindex == 0`). |
| **G4** | Config-first alias persistence & rollback | Add/remove `FLOWGUARD_BLOCKLIST` entry via `config.xml` + `filter_configure_sync()`, verify `pfctl -t FLOWGUARD_BLOCKLIST -T show`, survive reboot, unrelated rules untouched. |
| **G5** | `pfctl -vvss` parser & SQLite disk-cap safety | Parse active state count for a target IP; verify SQLite auto-prunes raw flows cleanly at a low test cap (e.g., 10 MB) without locking WebGUI reads. |

---

## 7. Third-Party Licensing and Cost

Zero paid dependencies are required. Usage context confirmed by administrator: **non-commercial** (ADR-013).

| Component | Role in All-in-One FlowGuard | License / Terms | Cost |
|---|---|---|---|
| pfSense CE 2.9.2 + PHP 8.5 + SQLite 3 | Host OS, runtime, embedded database | Apache-2.0 (pfSense) / PHP License / Public Domain (SQLite) | Free |
| `pfSense-pkg-softflowd` | NetFlow v9 / IPFIX loopback exporter | Apache-2.0 (pkg wrapper) + BSD-2-Clause (`softflowd`) | Free |
| FlowGuard PHP collector, SQLite engine, WebGUI, widget | All application code | Project-owned (owner to select package license, TASK-P3-05) | Free |
| RDAP (IANA bootstrap + RIR servers) | Primary IP registration & abuse lookup | Public HTTPS protocol | Free |
| MaxMind GeoLite2 Country & ASN (`.mmdb`, optional local upload) | Country & ASN resolution | Free internal/non-commercial use; **UI & docs must display MaxMind attribution**; commercial redistribution prohibited without license | Free (with attribution) |
| AbuseIPDB / VirusTotal plugins (disabled by default) | Optional reputation | Free tiers restricted to **non-commercial** use within daily quotas | Free (non-commercial, opt-in) |

---

## 8. Explicit Statements of What Cannot Be Done in the All-in-One Edition

1. **Unbounded 30-day raw flow storage on high-bandwidth links** — bounded by `max_db_mb` (default 500 MB SSD / 50 MB RAM-disk) to protect the firewall's boot drive; 90-day hourly and 365-day daily aggregates remain intact.
2. **Native `pflow` on pfSense CE** — Plus-only; `softflowd` is required.
3. **Per-packet zero-latency live view** — NetFlow export latency is governed by `softflowd` active/inactive timeouts (typically 5–60 s), disclosed via UI latency banner.
4. **Runtime-only `pfctl` blocks without `config.xml`** — wiped by `filter_configure_sync()` (P8).
5. **Running ClickHouse, Docker, Redis, or `ntopng` on pfSense** — excluded by design (ADR-021).
