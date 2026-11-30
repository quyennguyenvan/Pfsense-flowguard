# FlowGuard — Operations Guide (All-in-One pfSense Edition)

Last updated: 2026-11-28 (package v0.4.1, ADR-021..025).

---

## 1. Day-to-Day Operations Inside pfSense WebGUI

All FlowGuard operations take place inside the pfSense WebGUI (*Status > Dashboard*, *Status > Services*, and *Services > FlowGuard*):

| Task | Where in pfSense |
|---|---|
| View summary & live throughput | *Status > Dashboard* (`FlowGuard` widget) or *Services > FlowGuard > Dashboard* |
| Start / stop / restart `flowguardd` | *Status > Services* (`flowguard`) or `/usr/local/etc/rc.d/flowguard.sh {start|stop|restart|status}` |
| Check collector & SQLite health | *Services > FlowGuard > Status* (datagrams, paired flows, `unmapped_ifindex`, DB MB used vs `max_db_mb`, `/var/db` free %) |
| Adjust DB disk cap & retention | *Services > FlowGuard > Settings* (`max_db_mb` default 500 MB; raw 7d, hourly 90d, daily 365d) |
| See who owns an address / country | *Services > FlowGuard > Destinations*: tick addresses, **Look up owner / country of selected** (RDAP, on demand, cached 30 days; registration country, not physical location) |
| Block or unblock addresses / networks | *Destinations* or *Hosts* detail: tick, choose a duration, **Preview impact**, **Block selected** / **Unblock selected**; *Blocked* tab for the list (type an address or a CIDR network), status, **Re-apply** and **Emergency Disable** (needs the "FlowGuard block list" privilege) |
| Country (GeoIP) / reputation / key / snapshot | *Services > FlowGuard > Intelligence* (needs the "FlowGuard administration" privilege): **Update GeoIP database**, **Save key** / **Delete key** (AbuseIPDB), **Download a copy of the database** |
| Consistent SQLite backup | *Intelligence* > **Download a copy of the database** (a `VACUUM INTO` snapshot; needs free space about the size of the DB). CLI alternative: `sqlite3 /var/db/flowguard/flowguard.db ".backup '/root/flowguard-backup.db'"` |
| Burn-in, threshold tuning (staging) | `scripts/staging/burnin_monitor.sh`, `burnin_report.php`, `tune_thresholds.php`: see section 5 |

---

## 2. Key Telemetry Counters (`system_health` / Status Tab)

| Metric | Healthy Expectation | Action If Abnormal |
|---|---|---|
| `datagrams` / `paired_rows` | Incrementing while LAN traffic is active | Check *Services > softflowd* is enabled and pointed at `127.0.0.1:2055`. |
| `unmapped_ifindex` | `0` | Refresh interface mapping in *Services > FlowGuard > Settings* after changing `softflowd` interfaces. |
| `db_size_mb` / `max_db_mb` | `< max_db_mb` (auto-pruned at 90%) | Increase `max_db_mb` if `/var/db` has ample SSD space, or shorten raw retention days. |
| `storage_paused` | `false` (`0`) | `/var/db` free space dropped below 20% or 512 MB; check non-FlowGuard logs in `/var/log` or raise disk space. |

---

## 2b. Detection rules (Alerts tab; signals, nothing is blocked)
| Rule | Fires when | Severity |
|---|---|---|
| `volume_spike` | a LAN host sent >= 50 MiB in the last hour AND >= 5x its average of the previous hours (needs 6+ hours of history) | high at >= 10x, else medium |
| `destination_fanout` | a LAN host contacted >= 200 distinct destinations in the last hour AND >= 5x its average | medium |
Thresholds are constants in `detection.inc`; they are untuned until you run `scripts/staging/tune_thresholds.php` on real traffic (section 5) and a 24 h burn-in (TASK-P9-01).

**Phase 11 (v0.5.0)** adds three signals for a public address sending traffic **into** the LAN: `inbound_burst` (≥ 50 MiB in the hour), `inbound_host_fanout` (≥ 20 LAN hosts), `inbound_port_sweep` (≥ 30 ports on LAN hosts). They are signals. Nothing is blocked because an alert fired.

Telegram is off until *Services > FlowGuard > Settings* has at least one private chat id and a bot token. Press Save, then **Send test message**. That button reads the chat ids and token already stored and the chat receives "FlowGuard test: Telegram is connected. This chat can receive alerts. Nothing was blocked." The same sentence is the reply to `/test`. The button does not save the form, and the test never blocks. The token is stored in `/usr/local/etc/flowguard/telegram.token` (mode 0600) and the settings box is cleared; it is not in `config.xml`. The collector then polls `api.telegram.org` (outbound only). A report names the public address, the counts and the top ports, and says that nothing was blocked. `/block` does not block. `/yes` plus the code does, for 24 hours, through the same block list as the web page. Add the word `permanent` only for a block with no expiry. `/unblock` uses the same confirmation. Networks and Emergency Disable are refused in the chat; use the Blocked tab for those. A second chat, a group, a private address and a protected address are refused. Staging T26 has not been run.

## 3. Backups and Configuration History

1. **pfSense configuration (`config.xml`):** Standard *Diagnostics > Backup & Restore* backs up FlowGuard settings, `FLOWGUARD_BLOCKLIST` alias, and managed rules. It contains **no** API keys (the AbuseIPDB key lives in `/usr/local/etc/flowguard/abuseipdb.key`, mode 0600, and is **not** in any config backup: re-enter it after restoring on a new machine).
2. **Historical flow & audit database (`/var/db/flowguard/flowguard.db`):** Downloadable from the *Intelligence* page (consistent snapshot), or copied safely via CLI using `sqlite3 /var/db/flowguard/flowguard.db ".backup '/root/flowguard-backup.db'"`.

---

## 4. Block list operations (v0.3.0, extended in v0.4.0)

- **Where it lives:** alias `FLOWGUARD_BLOCKLIST` (addresses), alias `FLOWGUARD_BLOCKNETS` (networks, created with the first network block) and two "FlowGuard block list" floating rules for each alias in use, all in `config.xml` (so in every config backup). The record (who, why, when, history) is in the SQLite table `blocked_ips`; every action is also in the Audit tab.
- **Check it any time:** `pfctl -t FLOWGUARD_BLOCKLIST -T show` and `pfctl -t FLOWGUARD_BLOCKNETS -T show` (live tables), `pfctl -sr | grep -i flowguard` (rules loaded), the *Blocked* tab (compares record, alias, rules and table and says what differs).
- **After restoring a configuration backup or an upgrade of pfSense:** open *Blocked*; if it says the alias or rules are missing press **Re-apply**.
- **If a site you need stops working:** *Blocked* -> **Unblock**, or **Emergency Disable** to drop everything at once. Do not edit the alias by hand unless you must; if you do, the Blocked tab will show the difference.
- **What is never offered for blocking:** private/CGNAT/loopback/multicast/reserved addresses, the firewall's own addresses, gateways, DNS servers and your own address.
- **Limits:** 50 entries per click, 2000 active entries, 200 networks (each at least /16 IPv4 or /48 IPv6, public only, never covering a protected address). Temporary blocks: 1 h, 24 h, 7 d, 30 d.
- **Expiry:** every 30 s the collector looks for expired temporary blocks and, if there are any, starts `flowguard_job.php expire` (a separate short process, at most one per minute) which unblocks them as "FlowGuard (expiry)" and writes the audit entry. If the collector is stopped, nothing expires until it runs again; the Blocked tab marks overdue entries. Look in *Status > System Logs > General* for `FlowGuard` lines if an expired block stays.
- **Housekeeping:** unblocked entries are kept 365 days in the history, then pruned; the audit log is never pruned.
- **Cache:** `/var/db/flowguard/cache/rdap_ipv4.json` and `rdap_ipv6.json` (IANA bootstrap, refreshed weekly); safe to delete.

## 4b. Files FlowGuard keeps (what you may delete, what you must not)

| Path | What | Retention |
|---|---|---|
| `/var/db/flowguard/flowguard.db` (+ `-wal`, `-shm`) | flows, aggregates, blocks, audit, cached owner/reputation answers | raw 7 d, hourly 90 d, daily 365 d (Settings), size cap `max_db_mb`; owner answers 30 d, reputation 24 h, expired answers pruned; the audit log is never pruned |
| `/var/db/flowguard/geoip.db` | DB-IP Lite country database (replaced atomically by *Update GeoIP database*; tens of MB, size not yet measured on pfSense) | until you delete it; delete it to switch GeoIP off (the column disappears) |
| `/var/db/flowguard/job_geoip.json`, `job_*.lock` | state of background jobs | tiny; safe to delete when no job is running |
| `/var/db/flowguard/cache/` | IANA bootstrap files | safe to delete |
| `/usr/local/etc/flowguard/runtime.json` | generated from Settings | regenerated on Save |
| `/usr/local/etc/flowguard/abuseipdb.key` | the AbuseIPDB key, 0600 | yours; remove with *Delete key* |

A temporary copy `snapshot-<pid>-<random>.db` may appear in `/var/db/flowguard/` while a database download runs; it is deleted afterwards (and a leftover from a crash is safe to delete).

## 5. Burn-in and threshold tuning (staging; you run these)

All three tools only READ (processes, disk, the FlowGuard database opened read-only); none changes the firewall. They are in the staging bundle next to `pfsense_snapshot.sh`.

1. **24 h burn-in.** In `tmux`/`screen` (or `nohup ... &`) on the staging box, with real traffic flowing:
   ```sh
   sh burnin_monitor.sh                # 1440 minutes, one sample per minute -> /root/flowguard-burnin/
   sh burnin_monitor.sh -d 60 -i 30    # a one-hour trial first is a good idea
   ```
   When it ends (or on Ctrl-C) it prints a **PASS / PASS with warnings / FAIL** report (`report.txt`). Criteria: at least 95% of the samples present; run at least 24 h; daemon alive and never restarted; rows written grow and the health record stays fresh; no write errors; collector `ok` and never paused; peak memory <= 100 MiB; average CPU <= 10% of one core; free space on /var/db >= 200 MiB. Warnings: CPU p95 > 25%, memory growing > 20% between the first and last quarter (possible leak), naive 7-day database projection above the cap, load > 2. Re-run the report on a copy: `php burnin_report.php burnin.csv --interval 60 --max-db-mb 500`.
   A PASS covers resource use and health over time. **It does not replace the staging tests T1-T22.**
2. **Threshold tuning.** After at least a week of collection (it works with less, and says so):
   ```sh
   php tune_thresholds.php                       # database in /var/db/flowguard, last 14 days, target 3 alerts per day
   php tune_thresholds.php /path/to/copy.db --days 30 --target 1
   ```
   It replays the two rules over your own hourly history for a grid of thresholds, shows the alerts per day each would have produced and names the most sensitive setting within the target. Adopt a value by editing the constants in `/usr/local/pkg/flowguard/detection.inc` and restarting the service; a package update will overwrite that file, so record your values here when you change them. If your history already contains the incident you want to catch, the suggestion is too lax: look at the "would fire now" lines.
