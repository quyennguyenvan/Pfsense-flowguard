# FlowGuard — Risk Register and Firewall Recovery Mechanisms

Scoring: Likelihood (L) and Impact (I) on 1–5. Score = L × I. Scores ≥ 15 are **High** and
must have an owner and a mitigation gate before the phase that depends on them.

Status values: Open, Mitigating, Accepted, Closed.

---

## 1. Risk Register

| ID | Risk | L | I | Score | Mitigation | Gate / Phase | Status |
|---|---|---|---|---|---|---|---|
| R-01 | Native `pflow` assumed available but not on CE. | 5 | 4 | 20 | Removed from design (ADR-001). | Phase 0 | Closed |
| R-02 | softflowd load exceeds firewall CPU budget, causing packet drops or firewall instability. | 3 | 5 | 15 | Measure on staging (G1). Fallback to SPAN sensor (ADR-002). | G1 / Phase 2 | Open |
| R-03 | softflowd exports cannot be paired into directional conversations reliably. | 3 | 4 | 12 | Validate with ground truth (G2). Store unpaired with `pairing_status`. | G2 / Phase 2 | Open |
| R-04 | Observation interface not recoverable from a single softflowd instance. | 3 | 3 | 9 | One instance per observed interface (ADR-002). | G3 / Phase 2 | Open |
| R-05 | Duplicate exported records double-count totals (materialized views fire on insert). | 4 | 4 | 16 | Deterministic `event_id` and ingest dedupe before insert (DATA_MODEL §3.1). Test in Phase 2. | Phase 2 | Mitigating |
| R-06 | Runtime-only pf table edits lost on reload or reboot. | 5 | 4 | 20 | Config-first changes (ADR-006). Verified in G4. | G4 / Phase 7 | Mitigating |
| R-07 | Block rule placed above existing rules disrupts production traffic (self-lockout, service outage). | 3 | 5 | 15 | SAFE-03 explicit position confirmation; protected address list (SAFE-08); simulation default (ADR-012); emergency disable (SAFE-06). | Phase 7 | Mitigating |
| R-08 | pfSense package API changes in later releases break FlowGuard. | 4 | 3 | 12 | Pin tested pfSense version. Re-verify source on each release. Keep core calls behind one adapter module. | Every release | Open |
| R-09 | 2.9.2 source not verified directly (RELENG_2_9_2 branch not in public repo). | 3 | 3 | 9 | G0: re-verify against 2.9.2 package set. | G0 / before Phase 1 | Open |
| R-10 | FreeBSD 16.0-CURRENT base is a development line; kernel or pf behavior may change between builds. | 3 | 4 | 12 | Lock to tested build (`4bdcff554368`). Test upgrades on staging. | Phase 9 | Open |
| R-11 | Secrets in `config.xml` (clear-text password fields) leaked through backups. | 4 | 4 | 16 | Keys outside config (ADR-008, SEC-SEC-01/02). | Phase 3 | Mitigating |
| R-12 | SSRF via RDAP or provider redirects reaches internal services. | 3 | 4 | 12 | SEC-SSRF-01..04. | Phase 6 | Open |
| R-13 | Commercial use of free provider tiers violates terms. | 4 | 4 | 16 | Provider plugins disabled by default; usage-context declaration (ADR-013, Q2). | Phase 6 | Open |
| R-14 | Source behavior verified on `master` snapshot differs from 2.9.2 release. | 3 | 3 | 9 | G0 (same as R-09). | G0 | Open |
| R-15 | Live view perceived as real-time but NetFlow export latency is seconds to minutes. | 4 | 2 | 8 | Latency banner (FR-FLOW-10). Document exporter timeouts. | Phase 4 | Mitigating |
| R-16 | Single-host analytics is a single point of failure. | 3 | 3 | 9 | Documented backup/restore (NFR-08). HA is out of MVP scope. | Phase 9 | Accepted |
| R-17 | ClickHouse disk fills; retention misconfigured. | 3 | 4 | 12 | TTL policies; disk-usage alert in `system_health`; spool cap. | Phase 2 | Open |
| R-18 | Alerts treated as proof of compromise by operators. | 3 | 4 | 12 | Labelled as signals (FR-DET-06). Recommended steps shown. | Phase 8 | Open |
| R-19 | Misattributed direction produces wrong upload/download numbers, which mislead exfiltration decisions. | 3 | 5 | 15 | G2 accuracy gate; UI labels direction; unpaired shown separately. | G2 / Phase 5 | Open |
| R-20 | Unverified assumption that pf state counters are usable for WAN NAT correlation. | 3 | 3 | 9 | G5 gate. If it fails, WAN correlation is dropped from MVP. | G5 / Phase 4 | Open |
| R-21 | MAC address unavailable for most hosts, so host identity is IP-only and changes with DHCP. | 4 | 2 | 8 | Show "Unknown" MAC; key hosts by IP and observation interface; document limitation. | Phase 3 | Accepted |
| R-22 | Inter-VLAN traffic double-counted across sub-interfaces. | 4 | 4 | 16 | Ingress-only counting rule (ADR-011). Test with two VLANs in staging. | Phase 2 | Mitigating |
| R-23 | Operator confirms a block without understanding impact (CDN/shared hosting). | 4 | 3 | 12 | Impact analysis and warnings (Module 8). Shared-hosting list is "Unknown" when not curated. | Phase 7 | Open |
| R-24 | Analytics API exposed beyond management network. | 2 | 5 | 10 | SEC-NET-01 and port scan test. | Phase 9 | Open |
| R-25 | GeoLite2 attribution and redistribution terms not met in shipped UI or docs. | 3 | 3 | 9 | Attribution text in footer and docs. Licensing check before any distribution. | Phase 6 / 10 | Open |
| R-26 | Lack of staging environment forces testing on production firewall. **Materialized:** Q1 answered "no" (2026-11-27). | 5 | 5 | 25 | Production testing is forbidden (master Rules 14–15). Pfsense-side gates stay blocked. Offline spike covers collector and schema only (TASKS.md "Plan without staging"). Revisit when a staging instance exists. | Before pfSense-side gates | Open (blocking) |
| R-27 | Aggregates computed on wrong direction for LAN-to-LAN traffic. | 3 | 3 | 9 | `lan_to_lan` direction excluded from client-to-remote totals; separate report. | Phase 2 | Open |
| R-28 | Expiry scheduler misses a temporary block; host stays blocked. | 3 | 4 | 12 | Overdue detection in UI; scheduler retries; audit shows expiry. | Phase 7 | Open |
| R-29 | **softflowd 1.0.0 tail loss/latency.** It calls `pcap_open_live(..., to_ms=0)`. On Linux libpcap 1.10.3 the last packets of a burst are not delivered until more traffic fills the ring: reproduced in the lab (56 packets and 2 flows missing from export, exact ground-truth mismatch; they appeared only after a later burst). **Not verified on FreeBSD/BPF**, which the target uses. Effects if present: real-time views lag on quiet links, and a flow can be exported in pieces. Stored totals stay exact, but rows split. | 3 | 4 | 12 | Measure on pfSense at G1 (send a short burst, compare `softflowctl statistics` processed vs received). Lab keeps a switch to reproduce it. If it occurs: patched softflowd (immediate mode) or raise expiry slack in the UI. Never present live numbers as complete. | G1 | Open (unverified on target) |
| R-30 | Lab fidelity: Docker lab is Linux/iptables, so lab-green does not imply pf/FreeBSD-green. | 4 | 3 | 12 | ADR-015 limits stated in every report. pfSense gates stay blocked until staging exists (R-26). | All | Accepted |
| R-31 | ICMP echo request/reply likely do not pair, because the decoder presents type/code as the port and the two legs differ. **Untested** (lab scenario is TCP/UDP only). Totals unaffected. | 3 | 2 | 6 | Add ICMP scenario and a pairing key that ignores type/code. TASK-P2-20. | Phase 2 | Open |
| R-32 | **Dynamic WAN address.** WAN exporters need `local_addresses` set to the interface's current public address. FPT/Viettel links are often DHCP/PPPoE; when the address changes, WAN rows are stored with direction `other` until the config is edited. Host totals are unaffected (WAN rows never feed them). | 4 | 2 | 8 | Start LAN-only (INSTALLATION §7). Document the manual update. Automatic discovery from the pfSense package (Phase 3). | Phase 3 | Open |
| R-33 | **NetFlow is unauthenticated, unencrypted UDP.** | 1 | 2 | 2 | **Closed by architecture (ADR-021):** `softflowd` exports to `127.0.0.1:2055` loopback only, and `flowguardd` rejects non-loopback peers. Traffic never touches a physical NIC. | Phase 2 | Closed (by ADR-021) |
| R-34 | **Secrets in `.env` / container env.** | 1 | 1 | 1 | **Closed (retired, ADR-021):** Docker deployment retired. Optional reputation keys live in `0600` files in `/usr/local/etc/flowguard/`. | — | Closed |
| R-35 | **Docker-published ports bypass `ufw`.** | 1 | 1 | 1 | **Closed (retired, ADR-021):** No Docker host or network listener exists. | — | Closed |
| R-36 | **Single shared bearer token for external dashboard.** | 1 | 1 | 1 | **Closed (ADR-021):** Dashboard runs natively inside pfSense WebGUI with per-user pfSense authentication and RBAC. | — | Closed |
| R-37 | **Interface attribution through the softflowd package.** The package exports every selected interface to one host/port (`127.0.0.1:2055`) and distinguishes them by interface index (`-i <idx>:<if>`). | 3 | 3 | 9 | `flowguardd` reads `softflowd` interface selection directly from pfSense `config.xml` and attributes by `input_if` (ADR-020/023); unmapped indexes are dropped and counted. Confirm `input_if` on staging (G3 / T12). | Phase 2/3 | Open (verify on staging) |
| R-38 | **Package not yet verified end-to-end on a staging pfSense VM.** Basic install & core-file diff passed (`UNEXPECTED differences: 0`), but `<service>`, SQLite runtime extensions (`A-11`), widget, privileges, upgrade, and uninstall remain unverified on staging. | 4 | 3 | 12 | Execute updated `docs/STAGING_PFSENSE.md` on a staging VM; never on production first (Rule 14). | Phase 3 | Open |
| R-39 | **The pre-release v0.1.0 skeleton is left installed on a firewall that later gets a newer version.** | 4 | 3 | 12 | Administrator backs up config, removes package via GUI, and verifies clean snapshot diff from home (TASK-P3-06). | Before prod deploy | Open |
| R-40 | **SQLite database fills `/var` (or `/var` RAM-disk) on pfSense, disrupting DHCP/logging/WebGUI.** | 3 | 5 | 15 | Hard `max_db_mb` cap (500 MB SSD / 50 MB RAM-disk), `auto_vacuum = INCREMENTAL`, 60 s batch pruning of oldest raw flows, and immediate write pause if `/var/db` free space `< 20%` or `< 512 MB` (ADR-022, SEC-RES-01). Test in unit suite and staging G5. | Phase 2 | Mitigating |
| R-41 | **`flowguardd` CPU or RAM spike degrades firewall forwarding under heavy traffic.** | 3 | 4 | 12 | Run `flowguardd` at `nice +10`, PHP `memory_limit = 128M`, bounded in-memory maps (`<= 50k` entries), 1 s batched WAL commits. Measure alongside `softflowd` in staging G1. | Phase 2 / G1 | Mitigating |
| R-43 | **A Block locks the administrator out or cuts the firewall's own dependencies (self-lockout, DNS, gateway monitoring).** | 2 | 5 | 10 | The firewall's interface addresses, gateways and monitor IPs, DNS servers and the requester's own address are refused in code; only public addresses are accepted; Unblock and Emergency Disable; console option 15 as last resort. Untested on real pfSense. | Phase 7 / T17 | Mitigating |
| R-44 | **Immediate blocking (no simulation, no preview) blocks a CDN, shared-hosting or cloud address that legitimate services use.** | 4 | 3 | 12 | Owner accepted immediate mode (ADR-024). Browser confirmation, owner/organisation shown before blocking, one-click Unblock, history and audit. No impact preview exists. | Phase 7 | **Accepted by owner** |
| R-45 | **The alias or rules are not loaded as intended by a real pfSense, so the Block button reports success while traffic still flows (or the reverse).** | 3 | 4 | 12 | Success is claimed only after the address appears in the live pf table; otherwise `verify_failed` and a warning. Blocked tab compares record, alias, rules and table. Structure copied from pfSense's own firewall_aliases_edit.php / firewall_rules_edit.php. Staging T15. | Phase 7 / T15 | Open |
| R-46 | **RDAP look-up fails or leaks: no HTTPS/DNS from the firewall's PHP, a hostile registry answer, or SSRF through a poisoned bootstrap file.** | 3 | 2 | 6 | On demand only; HTTPS with verification; port 443; host names only; every address must be public (re-checked per redirect); 256 KiB cap; text cleaned and escaped. Failure shows a reason and is cached for an hour. Staging T16. | Phase 6 / T16 | Mitigating |
| R-47 | **A network block (up to a /16) cuts far more than intended**, e.g. a cloud or CDN range that a needed service shares. | 3 | 4 | 12 | Minimum /16 and /48; must be public and must not contain a protected address; impact preview before blocking; confirmation; durations (temporary blocks); Unblock and Emergency Disable. Staging T21. | Phase 7 / T21 | Mitigating |
| R-48 | **Temporary blocks never expire or expire wrongly** (collector down, helper cannot start, helper cannot load pfSense's PHP environment). | 3 | 3 | 9 | Fail closed (overdue blocks stay and are marked "due"); helper logged to the system log; expiry uses the same audited `unblock()`; tested end to end offline; the daemon retries every 30 s. Staging T22. | Phase 7 / T22 | Mitigating |
| R-49 | **GeoIP or reputation data is wrong or over-trusted** (a CDN address with a high abuse score, a country that is only statistical). | 4 | 2 | 8 | Labelled "signal, not a verdict" / "statistical location"; never triggers an action; attribution shown; reputation cached 24 h and only on demand. | Phase 6 | Accepted |
| R-50 | **The AbuseIPDB key leaks, or the free quota is exhausted.** | 2 | 3 | 6 | Root-only file (0600, symlink/permission checks), never in `config.xml`/HTML/logs/audit, last 4 characters only; excluded from config backups (documented); local 900/day limit; 429 handled. | Phase 6 / T20 | Mitigating |
| R-51 | **The web server starts background processes** (GeoIP job): a bug could spawn many or run attacker-chosen commands. | 2 | 4 | 8 | `proc_open` array form, fixed command and an allowlisted job name (never from the request); `flock` single instance; static test restricts `proc_open` to three files. Unverified on real pfSense (A-17). | Phase 6 / T19 | Mitigating |
| R-52 | **A bad GeoIP download corrupts or empties the database.** | 2 | 2 | 4 | Built beside the live file, validated (size, bad lines, `integrity_check`), atomic rename; separate file from the flow database. | Phase 6 | Mitigating |
| R-53 | **Burn-in not done before relying on FlowGuard on the production firewall** (memory growth, CPU peaks, DB growth unknown on real hardware). | 3 | 4 | 12 | Tools provided (`burnin_monitor.sh`, `burnin_report.php`); must be run by the administrator on staging (T24); thresholds unknown until `tune_thresholds.php` has run on real data. | Phase 9 / T24 | **Open** |
| R-42 | **SSD write wear from continuous flow logging on small firewall boot drives.** | 3 | 3 | 9 | Batched WAL commits (1 write tx/sec instead of per-flow commits), `synchronous = NORMAL`, bounded raw retention. Disclose SSD wear consideration in docs. | Phase 2 | Mitigating |
| R-54 | **A Telegram chat blocks the wrong public address** (stolen phone, forwarded command, operator taps confirm on a CDN). Phase 11 is specified, not built. | 3 | 4 | 12 | Feature off by default. Allowlisted private chat and optional user id. `/block` does nothing until a 5-minute single-use `/yes`. Default duration 24 h. Same protected-address refusals as the WebGUI. No CIDR and no Emergency Disable from Telegram. Audit actor `telegram:<chat id>`. WebGUI Unblock and Emergency Disable remain. Staging T26. | Phase 11 | Open |
| R-55 | **The bot token leaks, or a report sent to Telegram exposes more than the public address** (LAN hostnames, a flow dump, the token in a log). | 3 | 4 | 12 | Token file 0600, not in `config.xml`, last 4 characters only, absent from logs and audit (tested). Message is the public IP plus counts and top 3 ports. No hostnames, MACs, or raw flows. Host allowlist `api.telegram.org` only. | Phase 11 | Open |

Current High-scoring open/mitigating items: R-40 (mitigating), R-02, R-05 (mitigating), R-06 (mitigating), R-07 (mitigating), R-11 (mitigating), R-13, R-19, R-22 (mitigating), R-26.

---

## 2. Firewall Recovery Mechanisms

Recovery is designed in layers. Each layer must be tested (TASK-P7 items) before Phase 7 exit.

### Layer 0 — Prevention
- Read-only default (ADR-012). No writes until the operator enables enforce mode.
- Simulation mode shows the full plan and diff before any write.
- Protected addresses cannot be blocked (SEC-IN-02).

### Layer 1 — Pre-change snapshot
- Before any change, FlowGuard stores a copy of the relevant config subtree (aliases, filter rules managed by FlowGuard, and a hash of the full config) and the current content of the target pf table.
- The snapshot is stored with the audit record (`previous_state`, `config_revision_hash`).
- pfSense itself also keeps config history. Confirm the backup mechanism used by `write_config(..., $backup = true)` on the target build (A-07 / TASK-P3-xx). **[SRC]** The function accepts a `$backup` flag, so the backup path exists; its location must be confirmed on the staging system.

### Layer 2 — Atomic-as-possible apply
- Config change is written, then `filter_configure_sync()` is called. Failures are read from its return value and from the pfSense filter reload status.
- pfSense already keeps the last working ruleset: on a successful load it copies `rules.debug` to `rules.debug.old`, and on a load error it attempts `pfctl -o basic -f rules.debug.old` **[SRC `filter.inc`]**. FlowGuard relies on this and does not reimplement it.

### Layer 3 — Runtime verification
- Table: `pfctl -t FLOWGUARD_BLOCKLIST -T show` must contain the expected addresses (added) or not contain them (removed).
- Rule: loaded ruleset (`pfctl -sr`) must contain the FlowGuard rule marker, or not, as expected.
- Only after both checks pass is the operation marked `success`.

### Layer 4 — Automatic rollback
- If Layer 2 or 3 fails, FlowGuard restores the pre-change snapshot to config, calls `write_config()`, calls `filter_configure_sync()`, and re-runs Layer 3 against the snapshot.
- Result is recorded as `rollback_status = succeeded | failed`.
- If rollback fails, the UI shows a critical banner, FlowGuard switches to read-only mode automatically, and an alert is written locally and to analytics.

### Layer 5 — Manual recovery
- Emergency disable (SAFE-06): removes FlowGuard-managed block rules only. Aliases remain as data with no effect. Executed from GUI or CLI.
- pfSense config restore from a known-good backup, performed by the administrator through the standard pfSense GUI. Documented in ROLLBACK.md (planned).
- Console recovery: if the GUI is unreachable, the administrator uses the pfSense console menu. FlowGuard does not depend on the GUI for connectivity.

### Layer 6 — State recovery
- Block without state kill: existing connections remain until they end naturally. This is the default (FR-STATE-01).
- State kill: only specific IP scope, with confirmation (SAFE-05). Verified with `pfctl -k <ip>` [MAN].
- A global state flush (`pfctl -F states`) is **not** used by FlowGuard. pfSense itself calls it only on WAN IP change or from its diagnostics page [SRC].

### Layer 7 — Audit trail for recovery
Every recovery action writes the audit fields in DATA_MODEL §8, including `rollback_status` and `config_revision_hash` before and after.

### Recovery test matrix (planned, Phase 7 / Phase 9)

| Test | Injected fault | Expected result |
|---|---|---|
| RT-01 | `filter_configure_sync()` returns error | Rollback to snapshot; audit `rollback_status = succeeded`. |
| RT-02 | Table verify fails after apply | Rollback; operation `verify_failed`. |
| RT-03 | Reboot after block | Block present after boot (G4). |
| RT-04 | Analytics down during block | Block refused with explicit message, or permitted only with an operator-acknowledged override in enforce mode (decision Q8). No silent partial change. |
| RT-05 | Expiry scheduler stopped | Overdue entries shown; resume removes them. |
| RT-06 | Emergency disable | FlowGuard rules removed; aliases retained; traffic returns to pre-block behavior. |
| RT-07 | Duplicate block request | Idempotent; second request is a no-op with audit entry. |
| RT-08 | Concurrent block requests | Serialized by FlowGuard lock; no lost update. |
| RT-09 | Block of a protected address | Refused (SAFE-08). |
| RT-10 | Rollback itself fails | Read-only mode and critical banner. |

---

## 3. Known Limitations to Disclose to Users

1. Live view latency equals exporter timeouts (seconds to minutes), not packet-level.
2. Byte counts are L3 bytes as reported by the exporter (exact accounting method confirmed in G2).
3. Flows from short-lived connections may be split or merged according to exporter timeouts.
4. Host identity is IP-based unless a MAC source is available.
5. Application protocol is a port-based hint in MVP.
6. Intelligence reputation fields show "Disabled" until a provider is enabled under an appropriate license.
7. Block does not terminate existing connections unless the operator chooses to.
