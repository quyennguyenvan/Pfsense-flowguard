# FlowGuard — Tasks (Revision 2.2 — All-in-One pfSense Edition)

Status: `[x]` done with evidence, `[ ]` pending, `[~]` partial, `[!]` waiting on owner.

## Owner actions
- [!] **TASK-P3-06** Remove the v0.1.0 pre-release skeleton from any firewall that still has it (`ROLLBACK.md` §0).
- [x] **TASK-P3-05** Package license chosen: Apache-2.0 (2026-11-28). See `LICENSE` and `NOTICE`.
- [!] **TASK-P3-02** Build a staging pfSense CE 2.9.2 VM (`STAGING_PFSENSE.md`).
- [ ] **TASK-P0-19 / A-11** Run `php -m` on pfSense (T1, read-only).

## Delivered offline (Docker `php:8.3-cli`, about 1,400 checks)
- [x] **P2-40** `netaddr.inc` strict address parser/classifier (Python vectors).
- [x] **P2-41** `netflow_decoder.inc` + `engine.inc`: v9/IPFIX decode, interface-index attribution, dedupe, pairing; identical to the Python oracle on real softflowd captures.
- [x] **P2-42** `storage.inc`: SQLite WAL, schema, idempotent inserts, rollups, retention, size cap, disk guard.
- [x] **P2-43** `flowguardd.php` + rc script + `daemon.inc` + `resolver.inc`; single-instance lock; live UDP test.
- [x] **P3-10..14** Package glue, `flowguard.xml` (service, settings, tabs), priv file, widget, plist/Makefile/bundle.
- [x] **P4-01** Flows tab (filters, sort, pagination, CSV). **P5-01** Hosts + Destinations + rollups + ARP/DHCP names.
- [x] **P6-01** On-demand reverse DNS and **RDAP owner/country** (v0.3.0, `intelligence.inc`, 99 checks).
- [x] **P6-02** GeoIP (DB-IP Lite, `geoip.inc`) and AbuseIPDB reputation (`reputation.inc`), Intelligence page, background jobs (`jobs.inc`, `flowguard_job.php`), shared URL guard (`netguard.inc`), 125 checks (v0.4.0, ADR-025). Not run on a real pfSense.
- [x] **P7-02** Block manager (v0.3.0, ADR-024): `blocklist.inc`, Destinations/Hosts selection, Blocked tab, Unblock, Re-apply, Emergency Disable, privilege split, schema 2. 130 firewall checks + page checks against a simulated pfSense. **Not run on a real pfSense.**
- [x] **P7-03** Network (CIDR) blocks, temporary blocks with an automatic expiry helper, impact preview, database snapshot download (v0.4.0). Not run on a real pfSense.
- [x] **P9-02** Burn-in monitor + report and threshold-tuning helper (`scripts/staging/`), tested on synthetic data. **P10-01** `docs/RELEASE_CHECKLIST.md`, `scripts/release/build_release.sh`.
- [x] **P8-01** Alerts tab, `volume_spike` and `destination_fanout`.
- [x] Page security tests (XSS, hostile parameters, CSV injection, no-DB behaviour).

## Pending (needs a real pfSense)
- [ ] Staging T1–T13 (`STAGING_PFSENSE.md`), especially T12 (softflowd interface index) and T13 (ARP/DHCP).
- [ ] **P9-01** Run the 24 h burn-in (`burnin_monitor.sh`, T24) and tune the detection thresholds (`tune_thresholds.php`) on real traffic. Tools are ready; the run is yours.
- [ ] **P7-01** Staging evidence for the block manager: T15-T18 (`STAGING_PFSENSE.md`). Owner has already authorised immediate mode (ADR-024); this task is now *verification*, not permission.
- [ ] Staging evidence for v0.4.0: T19-T23, T25 (`STAGING_PFSENSE.md`).
- [ ] **P10-02** Fill in and sign `docs/RELEASE_CHECKLIST.md` with the staging results, then publish.

## Phase 11 — Telegram (v0.5.0, ADR-027)

Spec: `docs/IMPLEMENTATION_ROADMAP.md` §4. Offline checks are in `tests/php/telegram_test.php` (71) and the inbound cases in `daemon_test.php`. Staging T26 is still yours.

- [x] **TASK-P11-01** Inbound signals `inbound_burst`, `inbound_host_fanout`, `inbound_port_sweep`. Public remote address only. 6-hour suppression per rule and address. The detector does not block and does not call Telegram.
- [x] **TASK-P11-02** Opt-in Telegram notifier. Token in `/usr/local/etc/flowguard/telegram.token` (0600, blanked out of `config.xml`). The collector starts `flowguard_job.php telegram`, which polls `api.telegram.org` through the URL guard. The message has the public IP, rule, bytes, host count, port count, top 3 ports, and the line that nothing was blocked.
- [x] **TASK-P11-03** Commands `/block`, `/yes`, `/unblock` from an allowlisted private chat only. One-time 5-minute confirmation. Default block is 24 hours; a permanent block needs the word `permanent` and `/yes`. Same `blocklist.inc` path, refusals, pf table check, and audit actor `telegram:<chat id>`. No network blocks and no Emergency Disable from Telegram.
- [x] **TASK-P11-04** Offline tests on canned Bot API replies: replayed updates, a chat that is not allowlisted, a missing confirmation, protected and private addresses, the token absent from health, audit and replies.
- [ ] **TASK-P11-05** Staging T26: token file mode, one report delivered, one harmless public address blocked and unblocked from Telegram, a second chat ignored.
- [x] **P2-44** The retired Revision 1.0 stack (`analytics/`, `deployment/`, `database/`, lab/prod scripts, Python tests, `docs/DOCKER_LAB.md`) is no longer part of the public repository. It was kept privately; the PHP port is tested against the captured fixtures.

## History
- [x] P0 feasibility; P0-17 softflowd pcap ground truth (v9 7/7, IPFIX 8/8); P2-01..13, P2-35 Revision 1.0 reference; P3-01 skeleton v0.1.0 (0 unexpected core diffs on pfSense 2.9.2); P1-10 Revision 2.0 architecture.
