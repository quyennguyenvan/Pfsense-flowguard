# FlowGuard — Rollback & Removal Guide (All-in-One pfSense Edition)

Last updated: 2026-11-28 (v0.4.0: network blocks, temporary blocks, Intelligence page).

---

## 0. If the v0.1.0 Pre-release Skeleton Is Installed (TASK-P3-06)

The v0.1.0 pre-release skeleton (an early remote-client form) was never meant for real firewalls. If it is still installed anywhere, remove it before installing a later version:

1. **Back up config first:** *Diagnostics > Backup & Restore* -> Download configuration XML off the firewall.
2. **Check saved config:** `grep -n -i flowguard /conf/config.xml` (confirm no unexpected changes).
3. **Remove package:** *System > Package Manager > Installed Packages* -> remove `flowguard` (or `/root/flowguard-staging/pfsense_build_pkg.sh remove`).
4. **Remove empty secret dir (only if empty):** `ls -la /usr/local/etc/flowguard && rmdir /usr/local/etc/flowguard`
5. **Verify clean state:**
   ```sh
   grep -n -i flowguard /conf/config.xml
   cd /root/flowguard-staging && ./pfsense_snapshot.sh take reverted && ./pfsense_snapshot.sh diff before reverted
   ```
   Expected: `UNEXPECTED differences: 0`.

---

## 1. Operational Rollback Levels (All-in-One Edition)

| Level | Situation | Action | Effect on Firewall |
|---|---|---|---|
| **1 — Pause collection** | High load investigation or maintenance | *Status > Services* -> stop `flowguard` (and optionally `softflowd`) | Immediate. Zero impact on routing, NAT, or firewall rules. |
| **2 — Undo blocking (v0.3.0, v0.4.0)** | A block hurts (a site or service stopped working) or you no longer want FlowGuard's firewall objects | One address: *Services > FlowGuard > Blocked* -> tick -> **Unblock selected**. Everything: **Emergency Disable** on the same page (removes the "FlowGuard block list" floating rules of both aliases and empties `FLOWGUARD_BLOCKLIST` and `FLOWGUARD_BLOCKNETS`; history and audit kept). By hand if the FlowGuard pages are unavailable: *Firewall > Rules > Floating* delete the "FlowGuard block list" rules, *Firewall > Aliases* delete `FLOWGUARD_BLOCKLIST` and `FLOWGUARD_BLOCKNETS`, *Apply Changes*. Console fallback: option `15` (restore a recent configuration) picks the revision from before "FlowGuard: block ..." in *Diagnostics > Backup & Restore > Config History* | Traffic to/from the addresses resumes after the filter reload (seconds). Established connections that were ended are not restored; clients reconnect |
| **3 — Uninstall FlowGuard** | Remove package while keeping historical DB. **If you used Block, run Emergency Disable first**: uninstalling deliberately leaves the aliases and the floating rules in the firewall (you own them). **If you stored an AbuseIPDB key, delete it on the Intelligence page first** (uninstall never touches `/usr/local/etc/flowguard/abuseipdb.key`). Temporary blocks stop expiring once the collector is gone | *System > Package Manager > Installed Packages* -> Delete `flowguard` | Stops `flowguardd`, removes GUI/widget/package files; leaves `/var/db/flowguard` and `/usr/local/etc/flowguard` untouched until manually deleted. |
| **4 — Full Purge** | Remove package **and** all stored SQLite data | Uninstall package (Level 3), then `rm -rf /var/db/flowguard /usr/local/etc/flowguard` as root (this also removes `geoip.db` and the key file) | Complete removal from disk. |
| **5 — Console Config Restore** | WebGUI unreachable after any change | pfSense console option `15) Restore recent configuration` | Restores prior `config.xml` revision and reloads `pf`. |
