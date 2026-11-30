# FlowGuard — Staging pfSense Guide (All-in-One Edition)

Last updated: 2026-11-28 (package v0.4.1; tests T1-T25 and the burn-in). Report results in the table of `RELEASE_CHECKLIST.md`.
Purpose: verify every pfSense package, `flowguardd` service, SQLite guardrail, widget, and firewall check on a **disposable pfSense CE 2.9.2 VM** before anything touches production (Rules 14 & 15).

**Never run staging scripts on the production firewall.**

---

## 1. Build the Staging VM (No Second Analytics VM Needed!)

With the all-in-one architecture, **you only need the pfSense CE 2.9.2 VM** (plus any lightweight test client or ping/curl traffic across it):

| Item | Value |
|---|---|
| Image | pfSense CE **2.9.2** amd64 (same release as production). |
| Resources | 2 vCPU, 2 GB RAM, 16 GB disk. |
| Interfaces | NIC 1 = `WAN_FPT` (NAT/bridged), NIC 2 = `LAN` (internal/host-only), optional NIC 3 = `WAN_VIETTEL`. |
| Snapshot | Take a clean hypervisor snapshot **before** installing FlowGuard. |

> Note: pfSense's default `admin` shell is **tcsh**, which rejects `> file 2>&1`. Wrap combined redirects in `sh -c '...'` as shown below.

---

## 2. Copy Bundle to Staging VM

On your Mac:
```sh
scripts/staging/make_bundle.sh
scp dist/flowguard-staging-*.tar.gz admin@<staging-pfsense-lan-ip>:/tmp/
```

On the staging VM shell (option `8`):
```sh
mv /tmp/flowguard-staging-*.tar.gz /root/ && cd /root && tar xzf flowguard-staging-*.tar.gz && cd flowguard-staging
```

---

## 3. Verification Matrix (G0–G5 & Package Lifecycle)

### T1. Runtime & Baseline Check (Closes G0 & A-11)
```sh
php -v
php -m | grep -i -E 'sqlite|pdo|curl|openssl|pcntl|posix|sockets'
df -h /var/db
./pfsense_snapshot.sh take before
sh -c 'pkg check -sa > /root/flowguard-staging/pkgcheck-before.txt 2>&1'
```
Pass: `sqlite3` (or `pdo_sqlite`), `curl`, and `openssl` are present.

### T2. Install & Service Registration (Closes A-13)
```sh
./pfsense_build_pkg.sh install ./pfSense-pkg-flowguard
```
Pass: `flowguard` appears in *Installed Packages*, *Services > FlowGuard*, *Status > Services* (`flowguardd` running), `/var/db/flowguard` exists (`0700` `root:wheel`), and `sockstat -46l | grep 2055` shows `127.0.0.1:2055` **only** (never `*` or LAN/WAN IPs).

### T3. Core Files Unchanged
```sh
./pfsense_snapshot.sh take after
./pfsense_snapshot.sh diff before after
sh -c 'pkg check -sa > /root/flowguard-staging/pkgcheck-after.txt 2>&1'
diff /root/flowguard-staging/pkgcheck-before.txt /root/flowguard-staging/pkgcheck-after.txt
```
Pass: `UNEXPECTED differences: 0` and empty `pkg check` diff *(mechanism already proven in 2026-11-27 T2/T3 run)*.

### T4. Loopback Flow Ingestion & Multi-Interface `ifindex` (Closes G2 & G3)
1. Install `pfSense-pkg-softflowd`, point it at `127.0.0.1` port `2055` (NetFlow v9, Full tracking, Millisecond timestamps), enable `LAN` (+ `WAN_FPT`).
2. Generate known HTTP/TCP traffic from a LAN client.
3. Confirm in *Services > FlowGuard > Dashboard* and *Live Flows*:
   - 5-tuple flows appear within exporter timeout.
   - `unmapped_ifindex == 0`.
   - LAN `bytes_sent` / `bytes_received` match transfer size within L3 header overhead, and WAN flows do **not** double-count LAN host totals.

### T5. Dashboard Widget & WebGUI Security (Closes A-07, CSRF, XSS)
1. Add the **FlowGuard** widget on *Status > Dashboard*; confirm live AJAX refresh without full page reload.
2. Submit a POST without CSRF token -> rejected by `csrf-magic`.
3. Create an unprivileged user -> denied access; grant `page-services-flowguard` -> allowed view access only (the Blocked page stays closed to it: that needs `page-services-flowguard-firewall`, T15 step 10).

### T12. softflowd interface-index semantics (decides whether multi-interface attribution works)
With softflowd on LAN + WAN_FPT + WAN_VIETTEL, generate one known download from a LAN client, then on *Services > FlowGuard > Status* check `unmapped_ifindex` and the Interface mapping table. Pass: LAN flows are attributed to LAN, WAN flows to the right WAN, `unmapped_ifindex` stays 0. The captured softflowd fixture has `input_if=0`; if the real exporter also sends 0, every flow is dropped and counted (never guessed). Then report it: the fix is a different attribution method, not a workaround in the GUI.

### T13. Host names (ARP / DHCP)
On a box with DHCP clients: `ls -l /var/dhcpd/var/db/dhcpd.leases; arp -an | head`. Pass: Hosts tab shows DHCP hostnames and MACs; if empty, send me the first lines of both outputs (formats are assumptions) and check the web server user can read the lease file.

### T14. Service integration
`sockstat -46l | grep 2055` shows 127.0.0.1 only; *Status > Services* shows flowguard running and the stop/start buttons work; `ps` shows `nice` 10; kill -TERM the daemon and confirm it restarts (daemon `-r`) and the Status tab recovers within 45 s; reboot and confirm it starts by itself; confirm the web server user can open the WAL database (pages show data, not "No data yet").

### T15. Block / Unblock on a real pfSense (v0.3.0, ADR-024) — run on STAGING only
Use a disposable VM with a LAN client and a WAN. Pick a harmless public test address (a web server you control). Before: `pfctl -sr | wc -l`, `grep -c FLOWGUARD /conf/config.xml`, save *Diagnostics > Backup & Restore* XML.
1. Open the address in *Destinations*, tick it, **Block selected**. Pass: success message without "not confirmed"; `pfctl -t FLOWGUARD_BLOCKLIST -T show` lists it; *Firewall > Aliases* shows `FLOWGUARD_BLOCKLIST` (type Host); *Firewall > Rules > Floating* shows two "FlowGuard block list" rules at the top; *Diagnostics > Backup & Restore > Config History* has a "FlowGuard: block 1 address(es)" revision.
2. From the LAN client with an **already open** connection to that address (for example `curl` in a loop, or `nc` held open): the connection ends and new ones fail (A-06; if the old connection survives, report it: `pfctl -ss | grep <ip>`). `pfctl -sr | grep -i flowguard` shows the two rules loaded.
3. Reboot the VM: the table and rules are still there (config-first).
4. **Unblock selected**: traffic works again within seconds; table empty; history row on the Blocked tab.
5. Block two addresses at once (tick two). Pass: both in the alias and table.
6. Safeguards: try to block a LAN host, the VM's WAN IP, its gateway, its DNS server and your own browser address (type them on the Blocked tab). Pass: every one refused with a reason, nothing written (the config revision list does not grow).
7. Edit the alias by hand (add an address), reload the Blocked tab. Pass: reported as "in the firewall alias but not in FlowGuard's record". Disable one of the floating rules by hand: Blocked tab warns "NOT being blocked" and a new Block refuses.
8. Restore an older config backup (from before step 1), open Blocked. Pass: warns the alias is missing; **Re-apply** brings alias, rules and table back.
9. **Emergency Disable**: both rules and the alias contents gone, `pfctl -t FLOWGUARD_BLOCKLIST -T show` empty or "Table does not exist", admin's own rules unchanged (`diff` of `pfctl -sr` before/after step 1 apart from the FlowGuard lines).
10. User Manager: create a user with only "WebCfg - Services: FlowGuard package". Pass: no Block buttons; a hand-made POST is refused; the Blocked page is not reachable.
11. Failure path: make the config unwritable is hard to simulate; instead confirm that a user with *User - Config: Deny Config Write* gets the "could not save" message and nothing changes.
12. Remove the package with the block list non-empty: confirm the rules and alias remain (documented) and that Emergency Disable beforehand removes them.
Report any step that differs, with the exact message and `pfctl -sr | grep -i flowguard`.

### T16. Owner / country look-up (RDAP) on a real pfSense
From the Destinations tab select 3 public addresses (one Google 8.8.8.8, one European, one Asian) and press *Look up owner / country of selected*. Pass: country and organisation appear; *Unknown* is acceptable for ARIN records without a country. If it fails with "Refused URL" or "no HTTPS connection": run on the shell `php -r 'var_dump(file_get_contents("https://data.iana.org/rdap/ipv4.json", false, null, 0, 50));'` and `php -m | grep -i openssl` and `ls /usr/local/share/certs/ca-root-nss.crt /etc/ssl/cert.pem` and send the output. Also confirm `/var/db/flowguard/cache/rdap_ipv4.json` is created with mode 0600 and a second look-up does not fetch it again (watch `tcpdump -ni <wan> host data.iana.org`).

### T17. Blocking does not break the admin path
With the VM reachable only through the WAN or a management VLAN, block a public address on the same path as an unrelated service, then confirm the GUI session is unaffected. Try to block the address you are browsing from (refused). This closes the self-lockout risk R-43.

### T18. Many blocks
Block 50 addresses in one request and then 200 in several, watching `time` of the click-to-result and `pfctl -t FLOWGUARD_BLOCKLIST -T show | wc -l`. Pass: under 30 s per request; the filter reload does not drop the GUI session.

### T19. GeoIP database (DB-IP Lite) on a real pfSense (v0.4.0)
As an administrator open *Services > FlowGuard > Intelligence*, press **Update GeoIP database**. Pass: the page returns at once (the job runs in the background) and refreshes to "ok ... N ranges" within about a minute; `ls -l /var/db/flowguard/geoip.db` exists (0600); the *Destinations* tab now has a **GeoIP** column with sensible countries for 8.8.8.8 (US), a European and an Asian address; the DB-IP attribution is visible. Failure checks: `ps aux | grep flowguard_job` shows no leftover process; pressing the button twice quickly gives "already running", not two jobs; with the WAN unplugged the update ends with a readable error and the old `geoip.db` (if any) is untouched (`md5` before/after). If the job cannot start or never finishes: `tail /var/log/system.log | grep -i flowguard`, then `php -r 'var_dump(file_get_contents("https://download.db-ip.com/free/", false, null, 0, 50));'` and send me the output (this proves or disproves `daemon(8)` flags and HTTPS reachability, assumptions A-17, A-18).

### T20. AbuseIPDB on a real pfSense (v0.4.0)
Create a free AbuseIPDB key. On *Intelligence* **Save key**: only the last 4 characters are shown afterwards; `ls -l /usr/local/etc/flowguard/abuseipdb.key` is `-rw-------` root; `grep -c <part of the key> /conf/config.xml` is 0. On *Destinations* tick 2 public addresses, **Check reputation of selected**. Pass: a score band and totals appear; the daily counter on *Intelligence* goes up by 2; a second click within 24 h does not increase it (cached). With a wrong key the page says "key rejected" and counts nothing. **Delete key** removes the file. A user without the administration privilege has no Intelligence tab and a hand-made POST is refused.

### T21. Network (CIDR) block (v0.4.0) — STAGING only
On *Blocked* type a /24 that belongs to a harmless server you control (for example `203.0.113.0/24` is documentation space and is refused; use a real one), press **Preview impact**: it must list your hosts that talked to it and say "would be blocked", changing nothing (`grep -c FLOWGUARD /conf/config.xml` unchanged). Then **Block**. Pass: `FLOWGUARD_BLOCKNETS` (type Network) exists in *Firewall > Aliases*, two more "FlowGuard block list" floating rules exist, `pfctl -t FLOWGUARD_BLOCKNETS -T show` lists the network, a client inside the network can no longer be reached and an **already open** connection to it ends. Refusals (nothing written): `/8`, a network with host bits set (the page suggests the right one), `10.0.0.0/16`, a network that contains the VM's WAN address or gateway, an address inside the network you just blocked. **Unblock** it: traffic resumes. **Emergency Disable** removes both pairs of rules and both alias contents.

### T22. Temporary block and automatic expiry (v0.4.0) — STAGING only
Block one harmless address for **1 hour**. Pass: *Blocked* shows its expiry time. Shorten the wait for the test: stop `flowguard`, change the expiry in the database (`sqlite3 /var/db/flowguard/flowguard.db "update blocked_ips set expires_at_ms = strftime('%s','now')*1000-1000 where state='active' and expires_at_ms is not null"` on the **staging** box only), start `flowguard`. Within about 90 s: the entry moves to the history with reason "Expired", the address leaves the alias and `pfctl` table, the Audit tab has an "unblock" entry by "FlowGuard (expiry)", and `ps aux | grep flowguard_job` shows no leftover process. With the collector stopped, an overdue block stays and is marked "due" (fail closed). Check `/var/log/system.log` for the lines `FlowGuard: ... expired: started the expiry helper`.

### T23. Database copy and privileges (v0.4.0)
On *Intelligence* press **Download a copy of the database**. Pass: a `.db` file downloads; `sqlite3 copy.db "pragma integrity_check; select count(*) from network_flows"` says ok and a plausible count; no `snapshot-*.db` is left in `/var/db/flowguard/`; the Audit tab has a "database_download" entry. User Manager: a user with only "FlowGuard package" has no Intelligence tab and cannot download; a user with "FlowGuard administration" can open it.

### T24. 24-hour burn-in and threshold tuning (v0.4.0 tools; you run them)
With real traffic on the staging box (or a lab client generating a mix of browsing, a large download and a port scan of a lab host): `sh burnin_monitor.sh -d 60 -i 30` first (one hour), then the full `sh burnin_monitor.sh` (24 h) inside `tmux`. Pass: the report says PASS (or PASS with warnings that you accept). Afterwards `php tune_thresholds.php` on the data of at least a week; confirm that your deliberate scan or large upload appears under "would fire now" for the setting you adopt. Keep `report.txt` and `burnin.csv` as evidence.

### T26. Telegram report and confirmed block (v0.5.0) — STAGING only
Create a bot with BotFather. On *Services > FlowGuard > Settings* enter your private chat id and the token, save, and confirm the box is empty afterwards. Pass: `ls -l /usr/local/etc/flowguard/telegram.token` is `-rw-------`; `grep -c <part of the token> /conf/config.xml` is 0. Generate one inbound alert (a lab host, or a row you insert only on the staging box) and confirm the chat receives the public address and the sentence that nothing was blocked. From that chat, `/block` the address and do **not** send `/yes`: `pfctl -t FLOWGUARD_BLOCKLIST -T show` is unchanged. Then `/yes` with the code: the address appears in that table and on the Blocked tab, the Audit tab actor is `telegram:<chat id>`, and the block expires in 24 hours. `/unblock` plus `/yes` removes it. A second chat, and `/block 10.1.1.1`, change nothing. If the message never arrives: `tail /var/log/system.log | grep -i flowguard`, then from the shell `php -r 'var_dump(@file_get_contents("https://api.telegram.org/", false, null, 0, 40));'` (this checks DNS and TLS only; do not put the token in the command).

### T25. Upgrade 0.3.0 -> 0.4.1 keeps blocks and history
On a staging box running 0.3.0 with two blocked addresses: install 0.4.1 over it (`pfsense_build_pkg.sh install`). Pass: both blocks are still listed on *Blocked* (without expiry), the alias and rules are unchanged, `sqlite3 ... "select value from schema_meta where key='schema_version'"` (or the Status tab) shows 3, the collector restarted by itself and no data was lost. Then block a network (T21) and confirm the old entries are untouched.

### T6. SQLite Disk-Cap & RAM-Disk Safety (Closes G5 / R-40)
Set `max_db_mb = 10` in *Settings*, replay burst flows, and confirm DB file stays bounded near 10 MB via incremental pruning while hourly/daily aggregates remain intact and WebGUI stays responsive.

### T7. Upgrade, Uninstall & Clean Revert
Upgrade in place (`0.1.x -> 0.1.y`) keeping `/var/db/flowguard/flowguard.db`; then run `./pfsense_build_pkg.sh remove` and confirm `UNEXPECTED differences: 0` against `before` (while `/var/db/flowguard` is preserved until manually deleted).
