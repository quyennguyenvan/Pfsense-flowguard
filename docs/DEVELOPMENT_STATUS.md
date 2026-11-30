# FlowGuard — Development Status

Maintained per master prompt Rule 9. Last updated: **2026-11-30 (v0.5.0 — Phase 11 Telegram is implemented and tested offline; staging T26 is not run)**.

## Architecture (ADR-021..023)
softflowd (Netgate) → UDP `127.0.0.1:2055` → `flowguardd` (PHP CLI, `nice +10`, 128 MB) → SQLite WAL `/var/db/flowguard/flowguard.db` → native pfSense pages and dashboard widget. No external server.

## Phase status

| Phase | Scope | Status | Evidence / honest limits |
|---|---|---|---|
| 0–1 | Feasibility, architecture, data model, SRS, security | Done | docs, ADR-001..023 |
| 2 | PHP collector + SQLite engine | **Implemented, tested offline** | decoder == Python reference on real softflowd v9/IPFIX captures; 272 engine + 72 storage checks; live daemon test over a real UDP socket |
| 3 | pfSense package (settings, service, widget, priv) | **Implemented, tested offline** | 72 glue checks incl. static scan "cannot write config / reload filter / spawn shell"; XML and plist checked. **Never installed on real pfSense** (v0.1.0 skeleton was, with 0 unexpected core-file diffs) |
| 4 | Flows tab | Implemented, offline | 139 page checks (XSS, hostile parameters, CSV injection, missing DB) |
| 5 | Hosts, historical rollups (hourly 90 d, daily 365 d), ARP/DHCP names | Implemented, offline | ARP/DHCP formats are assumptions (staging T13) |
| 6 | IP intelligence | **Implemented offline (v0.3.0 + v0.4.0, ADR-025)**: reverse DNS, **RDAP** owner/country, **GeoIP (DB-IP Lite)**, **reputation (AbuseIPDB)**, Intelligence page | RDAP, DB-IP download/validation/swap/lookup, AbuseIPDB client and key-file handling proven on canned answers (99 + 125 checks). Real HTTPS from pfSense unverified (T16, T19, T20) |
| 7 | Firewall block manager | **Implemented offline (v0.3.0 immediate mode ADR-024; v0.4.0 network blocks, temporary blocks, impact preview)** | 187 firewall checks against a simulated pfSense + page checks (privileges, hostile input, failed save, Emergency Disable, expiry helper run end to end). **Never run on a real pfSense** (T15-T18, T21, T22). No simulation mode (owner decision) |
| 8 | Detection | Implemented, offline: `volume_spike`, `destination_fanout` | Thresholds are untuned; `scripts/staging/tune_thresholds.php` suggests values from real history; 61 daemon checks |
| 9 | 24 h burn-in | **Tools delivered, run NOT done** | `burnin_monitor.sh` + `burnin_report.php` (85 tool checks on synthetic data). The real 24 h run on a staging pfSense is the administrator's (T24) |
| 10 | Release | **Tooling and checklist delivered, release NOT done** | `scripts/release/build_release.sh`, `docs/RELEASE_CHECKLIST.md`; sign-off needs the staging evidence and the licence decision (TASK-P3-05) |
| 11 | Telegram: report abnormal Internet→LAN addresses; block that address from an allowlisted chat | **Implemented offline (v0.5.0, ADR-027)** | `telegram.inc`, three inbound rules, 71 telegram checks + inbound cases in the daemon suite. Canned Bot API only. **Not run on a real pfSense (T26).** An alert still does not block; `/yes` does |

Test totals (v0.5.0): engine 272, storage 107, glue 92, intelligence 99, reputation 125, firewall 187, daemon 73, pages 382, tools 85, telegram 71, live daemon 15 (1508 checks, PHP 8.3). Run: `scripts/pkg_test.sh`. The tests were also mutation-checked once (disabling the public-address safeguard makes them fail).

## Bugs found by the tests this round (fixed)
- (v0.4.0) Tests of the new pages flagged an over-strict assertion only (a preview leaves the config unchanged; the alias exists but is empty): the test was wrong, not the code. Other fixes while building v0.4.0: a remote text cleaner glued words together when removing control characters; a corrupt GeoIP file raised a PHP warning instead of a clean error; `resolver.inc`'s existing `proc_open` use had to be added to the static allowlist (array form, asserted). An upgrade test from a 0.3.0-shaped database (blocks kept, schema 3) was added.
- (v0.3.0) The audit entry for a block was silently lost: `blocklist.inc` used `FlowGuardUuid` without loading `engine.inc` and the failure was swallowed. Fixed (explicit requires; a failure is now logged); the tests caught it because they check the audit rows.
- (v0.3.0) A missing pf table (what pf reports once no rule uses it, e.g. after Emergency Disable) was treated as "pfctl unavailable", so a successful Emergency Disable would have said "not confirmed". It is now "empty".
- Two daemons could bind the same UDP port (PHP sets SO_REUSEADDR) and split datagrams. Fixed with a `flock` single-instance lock (exit code 4).
- Widget raised undefined-key warnings when `widgetkey`/`ajax` were absent.

## Unverified on a real pfSense (staging tests)
**New in v0.4.0:** that the web server can start the GeoIP job through `daemon(8)` (A-17); that the firewall can reach `download.db-ip.com` and `api.abuseipdb.com` (A-18); `VACUUM INTO` on pfSense's SQLite (A-19); the collector-started expiry helper and a real unblock on real pf (A-20, T22); network blocks on real pf (T21); the upgrade from 0.3.0 (T25); the 24 h burn-in (T24).

**New in v0.3.0:** that pfSense loads the alias and the two floating rules as written and that blocked traffic and open connections really stop (T15); that `isAllowedPage()` honours the page patterns of the new privilege (T15 step 10); that `write_config()`/`filter_configure()` called from a web request behave like the stock Firewall pages (T15); that the firewall's PHP can do HTTPS to IANA and the registries (openssl, CA bundle, DNS) (T16); that blocking does not disturb the admin path (T17); time to block many addresses (T18). The `pfctl` output format and exit code for a missing table are assumptions ("Table does not exist" is treated as empty).
PHP `sqlite3` / `pcntl` availability (T1); `daemon(8)` flags, `<service>` status command, widget privileges and ajax (T2, T5); softflowd `input_if` semantics on multi-WAN (T12 — the captured fixture has `input_if=0`, so without a correct index every flow is counted as `unmapped_ifindex`, never guessed); ARP/DHCP formats and readability by the web server user (T13); WAL database readable by the web server user (A-15); CPU/RAM under load; graceful SIGTERM path (not testable in the offline image, no `pcntl`).

## Repository map
| Path | Role |
|---|---|
| `pfsense-package/pfSense-pkg-flowguard/` | **The product** (v0.4.1) |
| `tests/php/`, `scripts/pkg_test.sh` | Offline suite (Docker, no network) |
| `scripts/staging/` | Bundle, build, snapshot/diff helpers, burn-in monitor/report, threshold tuning (run on pfSense) |
| `scripts/release/build_release.sh`, `docs/RELEASE_CHECKLIST.md` | Release candidate build and sign-off (run on the workstation) |
| `tests/fixtures/` | Real softflowd captures, ground truth, and the oracle output (generated by the retired Revision 1.0 Python reference, not included) used to cross-check PHP |
| *(not in this repository since 2026-11-28)* `analytics/`, `deployment/`, `database/`, `scripts/lab_*.sh`, `scripts/prod_*.sh`, `docs/DOCKER_LAB.md` | **Retired Revision 1.0 external stack** (ADR-021). Not part of the package. Kept only as the reference implementation behind the oracle; safe to delete once you no longer need it (TASK-P2-44) |

## Open owner items
TASK-P3-06 remove v0.1.0 from production; TASK-P3-05 choose a license; build a staging pfSense VM; run T1 (`php -m`).
