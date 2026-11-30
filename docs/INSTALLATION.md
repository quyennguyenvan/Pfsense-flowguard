# FlowGuard — Installation Guide (All-in-One pfSense Edition)

Last updated: 2026-11-28 (package v0.5.1). Companion documents: [ROLLBACK.md](ROLLBACK.md), [OPERATIONS.md](OPERATIONS.md), [STAGING_PFSENSE.md](STAGING_PFSENSE.md).

## 1. Read this first — what is and is not proven

FlowGuard v0.5.1 runs **entirely on the pfSense box**: Netgate's `softflowd` exports flows to `127.0.0.1:2055`, the PHP daemon `flowguardd` stores them in SQLite (`/var/db/flowguard/flowguard.db`), and the pages and widget live inside the pfSense WebGUI. There is no other server, no Docker, no token and no remote API.

| Proven offline (Docker `php:8.3-cli`, no network, about 1,400 automated checks) | NOT proven — has never run on a real pfSense |
|---|---|
| NetFlow v9 / IPFIX decoding identical to the reference on real softflowd captures | That the pfSense PHP has `sqlite3` (and `pcntl`) — checked by step 0 below |
| Pairing, de-duplication, LAN/WAN attribution by interface index | That `daemon(8)` flags, the Status > Services entry and the widget behave as written |
| SQLite storage, retention, size cap, disk guard, read-only pages | What softflowd really puts in the interface-index field on your multi-WAN box (staging T12) |
| Every page and the widget escape hostile data; CSV export is formula-safe | ARP / DHCP file formats on your box (T13) |
| Only one function in the package can write `config.xml` or reload the filter; a static scan enforces it | Memory and CPU on your hardware under real load |
| Block / Unblock logic against a simulated pfSense: safeguards, rollback of a failed save, audit, Emergency Disable | **That pfSense accepts the alias and the two floating rules exactly as written, and that blocked traffic really stops (staging T15-T18)** |
| Registry (RDAP) parsing and the SSRF guard on canned answers | **That the firewall's PHP can make HTTPS requests to IANA and the registries (openssl, CA bundle, DNS): staging T16** |
| GeoIP (DB-IP Lite) download, validation, atomic swap and lookup, on a canned file; AbuseIPDB request/response handling and key-file safety, on canned answers | **That the firewall can reach `download.db-ip.com` and `api.abuseipdb.com` over HTTPS (staging T19, T20)** |
| Network (CIDR) blocks, temporary blocks and their automatic expiry, impact preview, against the simulated pfSense | **That the web server can start the GeoIP job through `daemon(8)`, that the collector can start the expiry helper, and that expiry really lifts a block on a real pf (T19, T21, T22)** |

**What FlowGuard never does:** change NAT, DHCP, DNS, gateways or `softflowd`'s own settings; write secrets to `config.xml`; block anything by itself.

**What changed in v0.3.0 (read this before installing):** FlowGuard can now **block** public Internet addresses, but only when an administrator presses **Block** (ADR-024). The first block creates **one alias** `FLOWGUARD_BLOCKLIST` and **two floating block rules** (traffic to and from the alias, all interfaces, quick, at the top of the floating rules) and reloads the packet filter. Nothing is blocked until you do that. The collector, the pages and the owner look-up never touch the firewall. Section 6 describes the safeguards and how to undo everything.

**What changed in v0.4.0:** (a) *networks* (CIDR, /16 or smaller for IPv4, /48 for IPv6, public only) can be blocked, in a second alias `FLOWGUARD_BLOCKNETS` with its own two floating rules (created the first time you block a network); (b) a block can be **temporary** (1 hour, 24 hours, 7 days, 30 days): a small helper process started by the collector lifts it; (c) **Preview impact** shows which of your hosts talked to the target, and how much, before you block; (d) an **Intelligence** page (administrators only) to download the free **DB-IP Lite** country database, to store an optional **AbuseIPDB** API key, and to download a consistent **copy of the database**. All of that is on-demand: nothing is downloaded or looked up until you press a button, and the collector still never touches the firewall.

### Recommended: test on a staging pfSense first
Your rule (Rule 14) is to never install untested software on the production firewall. A disposable pfSense CE 2.9.2 VM costs nothing and takes 15 minutes: see [STAGING_PFSENSE.md](STAGING_PFSENSE.md). If you decide to install on production anyway, section 3 is built so that every step is reversible and nothing in it touches routing, NAT or firewall rules, but it is **your risk decision**: the first run on real pfSense will reveal anything the offline tests could not.

## 2. Before you start (production or staging)

1. Back up `config.xml` off the box: *Diagnostics > Backup & Restore > Download configuration as XML*.
2. If the old **v0.1.0** skeleton is still installed (TASK-P3-06), remove it first: *System > Package Manager > Installed Packages*, delete `flowguard`, then `rmdir /usr/local/etc/flowguard` if empty. v0.4.0 replaces its settings form completely.
3. Disk: `df -h /var/db` should show at least 2 GB free for the default 500 MB database cap.
4. Console or SSH access to option `8` (shell), plus the ability to reach the console if the GUI becomes unreachable (it should not, nothing here touches the firewall).

## 3. Install

### Step 0 — read-only checks (30 seconds, changes nothing)
On the pfSense shell (option `8`):
```sh
php -v
php -m | grep -i -E 'sqlite|pcntl|posix|sockets'
df -h /var/db
```
- `sqlite3` **must** be listed. If it is not, **stop**: FlowGuard cannot store anything (tell me the output; the storage layer would need a different engine).
- `pcntl` and `posix` are optional. Without them the daemon cannot flush its last 5 seconds on stop and ignores HUP; the GUI already shows a stopped collector as "down" after 45 s.

### Step 1 — install Netgate's softflowd (official package)
*System > Package Manager > Available Packages* → install **softflowd**. Then *Services > softflowd*:

| Setting | Value |
|---|---|
| Enable | checked |
| Interfaces | `LAN` first; then `WAN_FPT` and `WAN_VIETTEL` if you want path views (order matters: FlowGuard maps interface index 1,2,3… in the order listed, skipping empty entries) |
| Host / Port | `127.0.0.1` / `2055` — loopback only |
| NetFlow version | `9` (or `10` = IPFIX) |
| Bi-flows / Track level | bi-flows **off**; full tracking |
| Max flows | `8192` (16384 on busy LANs) |
| Timestamp precision | milliseconds (never "None") |

FlowGuard only reads these settings; it warns you on its Status page if they do not match.

### Step 2 — build and install FlowGuard
On your Mac:
```sh
scripts/staging/make_bundle.sh
shasum -a 256 dist/flowguard-staging-0.5.1.tar.gz
scp dist/flowguard-staging-0.5.1.tar.gz admin@<pfsense-ip>:/tmp/
```
On the pfSense shell (option `8`; it is tcsh, so wrap redirects in `sh -c`):
```sh
mv /tmp/flowguard-staging-0.5.1.tar.gz /root/ && cd /root && tar xzf flowguard-staging-0.5.1.tar.gz && cd flowguard-staging
sh -c 'pkg check -sa > /root/flowguard-staging/pkgcheck-before.txt 2>&1'
./pfsense_snapshot.sh take before
./pfsense_build_pkg.sh install ./pfSense-pkg-flowguard
```
(If macOS `tar` warns about extended attributes when extracting, it is harmless; the bundle script already strips them.)

### Step 3 — configure and start
1. *Services > FlowGuard > Settings*: check **Enable**, choose the **LAN interface(s)** and the **WAN interface(s)** that softflowd exports, add any extra LAN subnets (for example VLANs routed through other interfaces), keep port `2055`, **Save**. Saving writes only FlowGuard's own settings and `/usr/local/etc/flowguard/runtime.json`.
2. *Status > Services*: `flowguard` should be running. From the shell:
   ```sh
   sockstat -46l | grep 2055      # must show 127.0.0.1:2055 only
   ps aux | grep flowguardd
   ```
3. *Services > FlowGuard > Status*: read the warnings (softflowd not enabled, wrong host, interface not exported, …) and fix them in the softflowd page, never in FlowGuard.
4. Generate some traffic from a LAN client, wait about 1 minute, open *Services > FlowGuard > Dashboard*.
5. Optional: *Status > Dashboard* → **+** → **FlowGuard** widget.

### Step 4 — verify nothing else changed
```sh
./pfsense_snapshot.sh take after
./pfsense_snapshot.sh diff before after       # expect the package's own files only
sh -c 'pkg check -sa > /root/flowguard-staging/pkgcheck-after.txt 2>&1'
diff /root/flowguard-staging/pkgcheck-before.txt /root/flowguard-staging/pkgcheck-after.txt
grep -n -i flowguard /conf/config.xml          # settings only, no secrets
```

## 4. What you get (pages under *Services > FlowGuard*)

| Tab | Content |
|---|---|
| Dashboard | LAN totals, per-interface totals (never add LAN and WAN rows together), hourly chart, top hosts and destinations |
| Flows | Filterable, sortable, paginated conversations; CSV export (max 5000 rows, spreadsheet-formula safe) |
| Hosts | Per-LAN-host totals and destinations; names from DHCP leases / ARP when readable, otherwise "Unknown" |
| Destinations | Per-destination totals with **country and organisation** (once looked up), a **GeoIP country** column (once the DB-IP database is installed), a **Reputation** column (once an AbuseIPDB key is stored), tick boxes for **single or multiple selection**, and the buttons *Look up owner / country*, *Check reputation of selected*, *Preview impact of selected*, *Block selected* (with a duration) and *Unblock selected*. Reverse DNS on demand. Destination detail shows the full registry record (country, region, organisation, range, registry, abuse contact) |
| Blocked | What is blocked (address or network, owner, reason, who, when, **expiry**), **Unblock selected**, block an address **or a network (CIDR)** by typing it, with a duration and **Preview impact**, firewall status (both aliases, rules, live pf tables), history, **Re-apply**, **Emergency Disable** |
| Alerts | Two rules: `volume_spike` and `destination_fanout` (thresholds in OPERATIONS.md). They are signals to investigate; nothing is blocked |
| Audit | Append-only log; every block, unblock, re-apply and Emergency Disable is recorded with user, address and result |
| Status | Collector, storage, softflowd checks, interface mapping, counters |
| Intelligence | *(administrators only)* GeoIP database status and **Update GeoIP database**; AbuseIPDB key (**Save key** / **Delete key**) and today's local request counter; **Download a copy of the database** |
| Settings | enable, port, interfaces, extra LAN networks, retention, size cap |

Still not implemented: automatic (scheduled) GeoIP updates or reputation checks (deliberately: everything is on-demand), a "simulation mode" for blocks, per-user block quotas. The alert thresholds are constants (`detection.inc`), not a form; `scripts/staging/tune_thresholds.php` suggests values from your own traffic for the two LAN-host rules.

**v0.5.1** adds Telegram (opt-in, *Services > FlowGuard > Settings*). Three new alerts name a public address that sent a lot of traffic into the LAN, touched many LAN hosts, or hit many LAN ports. If you store a bot token and a private chat id, that chat is told. Press Save, then **Send test message**: the chat should receive "FlowGuard test: Telegram is connected." The button uses the settings already saved and does not block anything. `/test` in that chat replies with the same sentence. Neither one blocks anything. `/block` does nothing until `/yes`. The token is not kept in the configuration. This has not been tried on a real pfSense (staging T26).

## 4b. GeoIP (DB-IP Lite) and reputation (AbuseIPDB) — Services > FlowGuard > Intelligence

- **GeoIP.** *Update GeoIP database* starts a background job that downloads the free *DB-IP Lite country* file from `download.db-ip.com` (the current month, or the previous one if the new file is not out yet; about 5 MB), checks it (at least 100,000 ranges, no broken lines, SQLite integrity check) and only then replaces the old one. A failed update leaves the old database untouched. Look-ups are then **local**: no address leaves the firewall. Data: *IP Geolocation by DB-IP* (CC BY 4.0; the attribution is shown on the pages that use it). The country is a statistical location of the address, not proof of where a server or a person is.
- **Reputation.** Create a free account at abuseipdb.com, create an API key, paste it into *Save key*. It is stored in `/usr/local/etc/flowguard/abuseipdb.key` (mode 0600, root only; **never** in `config.xml`, never shown again except its last 4 characters). *Check reputation* sends **only the one public address** you selected (max 10 at a time) to AbuseIPDB and caches the answer for 24 hours. FlowGuard stops at 900 requests per UTC day (the free plan allows 1,000). The *abuse confidence score* (0-100%) is a **signal from other people's reports**, not a verdict: a high score on a CDN or a shared address is common. Nothing is ever blocked because of a score.
- **Privacy.** Using AbuseIPDB tells that service which addresses you are interested in. Do not press *Check reputation* for addresses you do not want to disclose. GeoIP does not send anything.
- **Copy of the database.** *Download a copy of the database* creates a consistent snapshot (`VACUUM INTO`, needs free space about the size of the database) and streams it to your browser; the temporary file is deleted afterwards. The copy contains your flow history: treat it like your logs.

## 4a. Owner / country look-up (RDAP)

Press *Look up owner / country* (for one address on its detail page, or for up to 10 selected addresses in the list). FlowGuard asks IANA's official RDAP bootstrap file (`data.iana.org/rdap/ipv4.json`, `ipv6.json`, cached 7 days under `/var/db/flowguard/cache/`) which registry holds the address, then asks that registry (ARIN, RIPE NCC, APNIC, LACNIC or AFRINIC) about **that one address** over HTTPS. The answer is cached for 30 days.
- The **country is where the registry says the address block is registered**, not where the server physically is. A company often uses a block outside its registration country, and some registries (ARIN) often leave the country out: then it shows *Unknown*.
- Nothing is looked up automatically. Only public addresses are accepted. If the box has no Internet DNS/HTTPS, the lookup fails with a reason and is not retried for an hour.
- Needs the firewall to resolve DNS and reach TCP 443 from the shell user's PHP. If your outbound rules or DNS block this, the button reports the failure; nothing else breaks.

## 6. Blocking: how it works and how to undo it

| Item | Detail |
|---|---|
| Aliases | `FLOWGUARD_BLOCKLIST`, type *Host(s)*, one entry per blocked address; and `FLOWGUARD_BLOCKNETS`, type *Network(s)*, created with the first network block (*Firewall > Aliases*). Entry detail "FlowGuard YYYY-MM-DD" |
| Rules | Two floating rules per alias in use (*Firewall > Rules > Floating*): block, quick, any direction, IPv4+IPv6, on every assigned interface: `any -> FLOWGUARD_BLOCKLIST` and `FLOWGUARD_BLOCKLIST -> any` (and the same for `FLOWGUARD_BLOCKNETS`). Descriptions start with "FlowGuard block list" |
| Persistence | They are in `config.xml`, so they survive reboot and appear in backups and in *Diagnostics > Backup & Restore* history (config-first, ADR-006) |
| Immediate | Press Block and the configuration is saved and the filter reloaded (a few seconds). FlowGuard then confirms the address is in the live pf table (`pfctl -t FLOWGUARD_BLOCKLIST -T show`) and ends existing connections with `pfctl -k` (a block rule alone does not end connections that are already open). If the reload is slow the page says "saved but not confirmed": check the Blocked tab |
| Networks | Typed as CIDR (`203.0.113.0/24`). Minimum size /16 (IPv4) or /48 (IPv6); host bits must be zero (a "did you mean" suggestion is shown); the whole network must be public and must **not contain** any protected address (your own interfaces, gateways, DNS servers, your own address); an address or network already covered by a blocked larger network is refused. At most 200 networks |
| Temporary | Choose a duration (1 h, 24 h, 7 d, 30 d). The collector checks every 30 s and starts a short helper (`flowguard_job.php expire`) that removes the entry exactly like *Unblock* (audited as "FlowGuard (expiry)"). **Expiry only happens while the collector is running**; after an outage the overdue entries are lifted at the next start. The Blocked tab shows the expiry and marks overdue entries |
| Preview | *Preview impact* changes nothing: it lists, per target, how many of your hosts talked to it in the last 7 days, how much data, and whether it **would be blocked** or **would be refused** (and why). Any FlowGuard user may preview; only block-privileged users may block |
| Never blocked | Private (RFC 1918), loopback, link-local, multicast, CGNAT (100.64.0.0/10, e.g. Tailscale or ISP CGNAT), documentation and reserved ranges; the firewall's **own interface addresses**, **gateways and their monitor addresses**, **DNS servers** from *System > General Setup*, and **your own address** (the browser you are using). At most 50 per request, 2000 in total |
| Permission | A new privilege **"WebCfg - Services: FlowGuard block list"** (*System > User Manager*). The admin account has it. Users with only "WebCfg - Services: FlowGuard package" see no Block buttons and are refused on the server |
| Safe failures | A failed save restores the in-memory configuration and records nothing. An alias named `FLOWGUARD_BLOCKLIST` of another type, or FlowGuard's rules disabled by hand, stop the operation with an explanation |
| Undo one | *Blocked* tab, tick, **Unblock selected** |
| Undo all | *Blocked* tab, **Emergency Disable**: removes both rules and empties the alias (history and audit kept). Or by hand: delete the two "FlowGuard block list" floating rules and the alias, then *Apply changes* |
| After a config restore | If you restore an older backup the alias and rules vanish but FlowGuard still lists the blocks: the Blocked tab says so and **Re-apply** writes them back |
| **Uninstalling** | Uninstall removes nothing from the firewall (rule 6: the admin owns it). **Use Emergency Disable first** if you do not want the rules to stay. Likewise **delete the AbuseIPDB key on the Intelligence page first**, or delete `/usr/local/etc/flowguard/abuseipdb.key` yourself: uninstall never touches it. `/var/db/flowguard/` (database, `geoip.db`, job files) is kept too |

**Production warning.** Blocking is the first FlowGuard feature that changes the running firewall and it has only been tested against a simulation. Try it on a staging pfSense first (STAGING_PFSENSE.md T15-T18). If you use it on production anyway: start by blocking one harmless test address (for example one you control that is not your admin path), confirm with `pfctl -t FLOWGUARD_BLOCKLIST -T show` and a test connection, then unblock it and try Emergency Disable, before relying on it.

## 5. If something goes wrong
See [ROLLBACK.md](ROLLBACK.md). The short version: *Status > Services* → stop `flowguard` (zero effect on traffic), or *Package Manager* → delete `flowguard` (keeps your database), or `./pfsense_build_pkg.sh remove`. Report the exact error text of the first failing step; the first real run will teach us things.
