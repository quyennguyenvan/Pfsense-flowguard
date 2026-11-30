# FlowGuard — Security Architecture (All-in-One pfSense Edition)

Status: **Revision 2.0**, as built through **v0.4.1** (updated 2026-11-28; ADR-021..025). Sections 8 and 9 describe what is actually implemented and tested; sections 1-7 are the original design and still the reference for anything not covered there.
Each control has a stable ID referenced by automated PHP unit/security tests in `tests/php/`.

---

## 1. Threat Model Summary (On-Box Appliance)

Moving everything onto pfSense eliminates cross-network API exposure, bearer tokens, and Docker port-bypass risks, while making **local privilege enforcement, XSS/CSRF prevention inside the pfSense WebGUI, SSRF safety, and disk/CPU exhaustion defense** paramount:

| # | Threat | Likelihood | Impact | Primary Controls |
|---|---|---|---|---|
| T1 | Unauthorized or low-privilege user views flows or modifies firewall rules | Medium | Critical | SEC-AUTHZ-01..03, SEC-FW-01..06 |
| T2 | LAN/WAN host spoofs NetFlow packets to poison flow analytics | Low | Medium | SEC-NET-01 (`127.0.0.1` loopback bind + peer check) |
| T3 | Command injection via IP, hostname, RDAP text, or settings | Medium | Critical | SEC-IN-01..03 (no shell for data; strict IP validation) |
| T4 | Stored XSS inside pfSense Admin WebGUI via crafted DHCP hostname or RDAP/WHOIS text | Medium | Critical | SEC-IN-05 (`htmlspecialchars` + `textContent` only) |
| T5 | SQL injection against `/var/db/flowguard/flowguard.db` | Medium | High | SEC-IN-04 (parameterized `SQLite3Stmt` + whitelist sort) |
| T6 | SSRF via RDAP redirects reaching pfSense loopback or internal LAN devices | Medium | High | SEC-SSRF-01..04 |
| T7 | CSRF against pfSense admin browser triggering a block/unblock or settings change | Medium | High | SEC-CSRF-01..03 (`csrf-magic` + preview confirmation token) |
| T8 | Third-party API keys leaked in `config.xml` backups or HTML source | Medium | High | SEC-SEC-01..05 |
| T9 | Traffic flood fills `/var` on pfSense, breaking DHCP/WebGUI/logging | Medium | Critical | SEC-RES-01..03 (ADR-022 disk cap + 20% free-space cutoff) |
| T10 | Accidental self-lockout blocking admin IP, gateway, or DNS server | Medium | Critical | SAFE-01..08 |

---

## 2. Authentication and Authorization

### SEC-AUTHZ-01 — Native pfSense Session Authentication
Every FlowGuard PHP page, JSON AJAX endpoint, and Dashboard widget includes `guiconfig.inc`, inheriting pfSense's session authentication. FlowGuard implements **no separate login, no separate web server, and no bearer tokens**.

### SEC-AUTHZ-02 — Privilege Separation (`/etc/inc/priv/flowguard.priv.inc`)
- `page-services-flowguard`: View Dashboard widget, flows, hosts, destinations, and alerts.
- `flowguard-investigate`: Trigger outbound RDAP / reputation lookups and block previews.
- `flowguard-firewall`: Execute block, unblock, or scoped state termination in `enforce` mode.
- `flowguard-admin`: Change settings, mode (`readonly`/`simulation`/`enforce`), retention caps, or run Emergency Disable.
- `flowguard-audit-read`: View and export `audit_log`.

### SEC-AUTHZ-03 — Server-Side Privilege Re-Check
Every POST handler and AJAX action explicitly verifies `isAllowedPage()` / user privilege server-side before acting (full `admin` group satisfies all privileges per pfSense convention).

---

## 3. Input Validation, SQL Safety, and XSS Defense

### SEC-IN-01 — Strict IP Validation
Accept only canonical IPv4 dotted-quad (rejecting octal/leading-zero ambiguity and numeric shorthand) or RFC 4291 IPv6 via `filter_var($ip, FILTER_VALIDATE_IP)` + `inet_pton` round-trip.

### SEC-IN-02 — Address Classification & Protected IP List
- **Eligible for public intelligence & blocking:** Global public unicast IPs only.
- **Never blocked (hard-refused in code, including simulation):** RFC 1918 private, RFC 6598 CGNAT (`100.64.0.0/10`), loopback, link-local, RFC 4193 ULA, multicast, documentation/reserved ranges, **plus** all pfSense interface IPs, configured gateway IPs, configured DNS servers, and the administrator's current `$_SERVER['REMOTE_ADDR']`.

### SEC-IN-03 — Zero Shell Execution on Untrusted Data
- Collector, decoder, SQLite queries, DHCP/ARP parsing, and RDAP/GeoIP run in pure PHP with **zero shell calls**.
- **As built (v0.3.0, ADR-024; see section 9 for the v0.4.0 background processes):** `pfctl -t FLOWGUARD_BLOCKLIST -T show` and `pfctl -k <ip>` are the only shell commands (`exec` in `flowguard.inc`, every argument through `escapeshellarg()`; `blocklist.inc` passes only fixed flags and addresses that already passed `SEC-IN-01` and `SEC-IN-02`). A static test fails if `write_config`, `filter_configure`, `config_set_path`, `config_del_path`, `exec`, `shell_exec`, `system`, `popen`, `eval` or `mwexec` appear anywhere else, if `flowguard.inc` has other than two `exec` calls, or if `blocklist.inc` calls pfctl in other than two places.

### SEC-IN-04 — SQLite Injection Prevention
- Every dynamic value uses `SQLite3Stmt::bindValue()` with explicit `SQLITE3_INTEGER` or `SQLITE3_TEXT` types.
- `ORDER BY` columns and directions map through hard-coded PHP `match`/`switch` allowlists.
- Read-only pages open the database with `SQLITE3_OPEN_READONLY` so a read query cannot mutate tables even under logic bugs.

### SEC-IN-05 — Stored XSS Prevention in pfSense WebGUI (Critical)
Because pfSense WebGUI runs with root-equivalent firewall privileges, XSS inside a FlowGuard page is equivalent to full firewall compromise:
- Server-rendered PHP values always pass through `htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`.
- Client-side JavaScript DOM updates use `document.createElement` and `.textContent` exclusively (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` are banned by automated static test).
- Zero external scripts, fonts, or stylesheets (`script-src 'self'`).

---

## 4. Outbound Intelligence & SSRF Controls

- **SEC-SSRF-01:** No user-supplied URLs exist anywhere in FlowGuard.
- **SEC-SSRF-02 (RDAP):** Query IANA RDAP bootstrap over HTTPS (`CURLOPT_PROTOCOLS = CURLPROTO_HTTPS`, `CURLOPT_SSL_VERIFYPEER = true`, `CURLOPT_SSL_VERIFYHOST = 2`, TLS >= 1.2). Resolve target hostname, verify all resolved IPs are **public global unicast** (`SEC-IN-02` — blocks DNS rebinding to `127.0.0.1` or LAN hosts), pin resolution via `CURLOPT_RESOLVE`, cap redirects to `<= 2` re-validated hops.
- **SEC-SSRF-04:** Connect timeout `3 s`, total timeout `8 s`, hard response cap `256 KB`.

---

## 5. Network & Local Filesystem Isolation

- **SEC-NET-01 (Loopback Collector Only):** `flowguardd` binds exclusively to `udp://127.0.0.1:2055` and verifies the peer address is `127.0.0.1`. Zero network ports are opened on LAN, VLAN, VPN, or WAN interfaces.
- **SEC-SEC-01..05 (Secrets & DB Permissions):**
  - Optional third-party API keys (`abuseipdb.key`, `virustotal.key`) live in `/usr/local/etc/flowguard/` (`0700` dir, `0600` files, `root:wheel`, non-symlink check). Never stored in `config.xml` and never echoed to HTML/JS/logs.
  - SQLite database `/var/db/flowguard/flowguard.db` lives in a `0700` `root:wheel` directory with `0600` file permissions.

---

## 6. Appliance Resource Protection (DoS / Disk-Full Defense)

- **SEC-RES-01 (Disk Cap & Free-Space Floor):** Enforced per ADR-022 (`max_db_mb` default 500 MB SSD / 50 MB RAM-disk; hard write pause if `/var/db` free space `< 20%` or `< 512 MB`).
- **SEC-RES-02 (CPU & Memory Bounds):** `flowguardd` runs under `nice +10`, `memory_limit = 128M`, bounded template table (`<= 512` templates), and bounded dedupe/pairing maps (`<= 50,000` entries, oldest evicted) so a UDP flood on loopback cannot exhaust firewall RAM.
- **SEC-RES-03 (Query Bounds):** WebGUI queries enforce bounded time ranges, `LIMIT <= 500`, and `busy_timeout = 5000 ms`.

---

## 7. Firewall Safety (`SAFE-01..08`), CSRF (`SEC-CSRF-01..03`), and Audit (`SEC-AUD-01..04`)

All firewall safety rules from Revision 1.0 remain strictly in force:
- Default mode is `readonly`; `simulation` precedes `enforce`; **zero automatic blocking** (`SAFE-02`).
- Every block/unblock requires `csrf-magic` (`SEC-CSRF-01`) **plus** a single-use 5-minute preview confirmation token (`SEC-CSRF-02`), snapshots `config.xml` before writing, verifies `pfctl` runtime state, rolls back automatically on mismatch, and writes an append-only record to both SQLite `audit_log` and pfSense `logger()` (`SEC-AUD-01..04`).

---

## 8. As built: Phase 7 block list and RDAP (v0.3.0, ADR-024)

**Deviations from the earlier design, by owner decision (2026-11-28):** blocking is immediate (no `simulation` mode, no single-use 5-minute preview token, no separate `config.xml` snapshot file, no expiring blocks); owner/country comes from RDAP on demand. Kept: CSRF (pfSense), browser confirmation, protected-address refusals (SEC-IN-02), audit (SEC-AUD), Emergency Disable (SAFE-06).

| Control | As built | Test |
|---|---|---|
| Only public unicast blockable | `FlowGuardNet::isBlockable` + protected map (interfaces, gateways, monitor IPs, DNS servers, requester) | firewall_test "never blockable", "real protected list" |
| Authorisation | privilege `page-services-flowguard-firewall` for `blocked.php`; Block/Unblock handlers call `isAllowedPage()` server-side | pages_test with `FG_DENY` (hand-made POST refused, nothing written) |
| CSRF / method | POST only (GET `action=block` does nothing); pfSense csrf-magic on forms | pages_test "GET with action=block does nothing" |
| Input | `ips[]`/`ip` through `fg_ip_param`; reason stripped of control characters, 200 chars; at most 50 per request, 2000 total | pages_test hostile requests; firewall_test limits |
| Failure | failed `write_config` restores the in-memory config, no record, audited `failed`; alias of another type, disabled rules, no interfaces: refuse | firewall_test |
| Concurrency | lock file `/var/run/flowguard-firewall.lock`, 15 s wait | firewall_test serialisation |
| Truthfulness | success only when the address is seen in the pf table; otherwise `verify_failed` and a visible warning | firewall_test slow reload / no pfctl |
| Audit | every block, unblock, re-apply, Emergency Disable: actor, actor IP, address, result (append-only table) | firewall_test, pages_test |
| Output | all stored text (reason, organisation, country) escaped on output | pages_test hostile organisation / reason |
| RDAP SSRF | HTTPS, verified certificates, port 443, host names only, all resolved addresses public (re-checked on each of at most 3 hand-followed redirects), 256 KiB cap, 6 s timeout, response text cleaned; the bootstrap list is cached 0600 and an empty or corrupt one is refused | intelligence_test (about 100 checks) |

**Residual risks:** the alias and rules have never been loaded by a real pfSense (T15); a legitimate shared-hosting or CDN address can be blocked by a mistaken click (mitigated by confirmation, Unblock, Emergency Disable; no impact preview exists); `isAllowedPage` semantics for the page patterns are taken from the pfSense source but unverified at runtime (T15 step 10); the RDAP request needs working DNS and TLS in the firewall's PHP (T16) and reveals to IANA and the registry which address you asked about.

---

## 9. As built: v0.4.0 (ADR-025): GeoIP, reputation, network and temporary blocks, background jobs, snapshot

**New privilege:** `page-services-flowguard-admin` ("WebCfg - Services: FlowGuard administration", pattern `packages/flowguard/intel.php*`). It guards the Intelligence page (GeoIP update, AbuseIPDB key, database download) and the *Check reputation* action. The three FlowGuard privileges are independent: viewing (`page-services-flowguard`, explicit page list), blocking (`page-services-flowguard-firewall`, `blocked.php`), administration (above). *Preview impact* changes nothing and needs only the viewing privilege.

| Control | As built | Test |
|---|---|---|
| Network blocks | `FlowGuardBlocklist::entry()` parses address or CIDR strictly; /16 (IPv4) or /48 (IPv6) minimum; host bits must be zero; the network must be entirely public (`FlowGuardNet::networkIsPublic`) and must not contain a protected address (interfaces, gateways, monitors, DNS, requester); no overlap with an already blocked larger network; at most 200 networks | firewall_test (networks section), pages_test |
| Temporary blocks | expiry timestamp must be in the future and at most 365 days; the web form accepts only fixed keys (1h, 24h, 7d, 30d); expiry goes through the same `unblock()` path with the same lock, audit and verification, as actor "FlowGuard (expiry)" | firewall_test, daemon_test (hook), pages_test (helper run end to end) |
| Background processes | the web page starts the GeoIP job and the collector starts the expiry helper with `proc_open(array(...))` (**no shell**, every argument a fixed constant or a fixed job name from an allowlist; the job name is never taken from a request). A static test restricts `proc_open` to `flowguard.inc`, `flowguardd.php` and `resolver.inc` and asserts the array form. The helper loads pfSense's own PHP environment and uses the same single function path to change the firewall | glue_test, pages_test |
| Single instance | each job holds an exclusive `flock` (`job_<name>.lock`); a second start exits with code 5; a stale "running" status without a live lock is reported as an error, never as running | reputation_test |
| Outbound HTTPS (GeoIP, AbuseIPDB) | one URL guard (`netguard.inc`) for RDAP, DB-IP and AbuseIPDB: https only, port 443, no credentials, DNS name only (no IP literals), exact host allowlist (`download.db-ip.com`, `api.abuseipdb.com`), every resolved address public, redirects never followed for AbuseIPDB and at most 3 hand-checked hops for the DB-IP download, timeouts and size caps (32 MiB download, 64 KiB reply) | reputation_test (about 125 checks) |
| GeoIP file integrity | built as `geoip.db.new`, rejected unless at least 100,000 ranges, a low ratio of malformed lines and `PRAGMA integrity_check` is ok, then renamed over the live file; any failure leaves the old file in place | reputation_test |
| AbuseIPDB key | lives in `/usr/local/etc/flowguard/abuseipdb.key`: directory 0700, file 0600, written atomically; a symlink, wrong permissions or junk content is refused; never written to `config.xml`, HTML, logs or audit; only the last 4 characters are shown; sent only in the `Key` header to the allowlisted host | reputation_test, pages_test, glue_test (deinstall log) |
| Only public single addresses go to a third party | `check()` re-validates the address (public, not protected); at most 10 per click; 900 per UTC day (local counter, `system_health`); a 429 answer stops the batch and honours Retry-After | reputation_test, pages_test |
| Reputation is a signal | the page labels it "a signal, not a verdict"; no automatic action ever follows a score | pages_test |
| Output | every remote text (organisation, ISP, domain, usage type) is cleaned (control characters replaced) and escaped on output | reputation_test, pages_test |
| Database download | POST only, administrator only, consistent copy via `VACUUM INTO` into a 0600 temp file in the 0700 database directory, free-space check first, streamed, temp file always deleted, the download is audited | pages_test |
| Impact preview | read-only queries over the hourly aggregates (a network scan is bounded to 50,000 rows); nothing is written | firewall_test, pages_test |

**Honest limits / residual risks**
- Everything above is proven offline against a simulated pfSense and canned network answers. Not proven on a real firewall: that `daemon(8)` and `proc_open` behave as assumed (T19, T21), that the firewall can reach `download.db-ip.com` and `api.abuseipdb.com` (T19, T20), that expiry really lifts a block on a real pf (T22).
- The AbuseIPDB key is a secret on the firewall's disk readable by root only. Anyone with root on the firewall (or a user with the administration privilege who can press *Check reputation*, but not read it) can use it; the page never reveals it. A config backup does **not** contain it.
- Using AbuseIPDB discloses to that service which public addresses you investigated (never your LAN addresses). GeoIP discloses nothing (local look-ups).
- A temporary block only expires while the collector runs. If the collector is down, the block simply stays (fail closed), and the Blocked tab marks it as overdue.
- A wrongly blocked large network (up to a /16 = 65,536 addresses) can be much more disruptive than a single address. Mitigations: the impact preview, the protected-address refusal, the confirmation dialog, temporary durations, Unblock and Emergency Disable. There is no second approver.
- Country data is statistical (DB-IP Lite) or registry-based (RDAP): never use either as proof of location or intent.

---

## 10. Telegram (Phase 11, ADR-027, v0.5.0)

Implemented in `telegram.inc` and `flowguard_job.php`. The collector starts the helper; it does not read the token. Offline tests cover the rows below. A real chat and a real `pfctl` table are staging T26.

| Control | Required behaviour |
|---|---|
| Off by default | No token and no chat id means no outbound call and no command handling. |
| Secret | Bot token in `/usr/local/etc/flowguard/telegram.token`, mode 0600, atomic write, symlink refused, never in `config.xml`, HTML, logs, or `audit_log`. Settings page shows the last 4 characters only. |
| Network | Outbound HTTPS to `api.telegram.org` only, through `netguard.inc`. Long polling. No listening socket (NFR-04). No webhook. |
| Who can block | Allowlisted private chat ids. If a user-id list is set, that user must match too. Group chats and unknown chats are dropped. |
| No automatic block | `inbound_burst`, `inbound_host_fanout`, and `inbound_port_sweep` only write `security_alerts` (SAFE-02). |
| Confirmation | `/block` stores a single-use code for 5 minutes. `/yes <code>` is the only Telegram action that calls `blocklist.inc`. |
| Scope | One public address. Default 24 hours. Permanent only with the word `permanent`. CIDR and Emergency Disable refused. Protected-address refusals unchanged (SEC-IN-02). |
| Audit | Actor `telegram:<chat id>`. Same result values as a WebGUI block. |
| Report text | Public address, rule, byte and host and port counts, top 3 ports. No LAN hostname, no MAC, no raw flow, no token. |
