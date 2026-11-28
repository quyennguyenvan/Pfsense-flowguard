# FlowGuard — Implementation Roadmap (All-in-One pfSense Edition)

Status: **Revision 2.0** (updated 2026-11-27 for the All-in-One pfSense Architecture, ADR-021..023).
Each phase builds incrementally inside `pfsense-package/pfSense-pkg-flowguard/`, verified first by offline PHP/SQLite tests (`scripts/pkg_test.sh`) and then on a **staging pfSense CE 2.9.2 VM** (`docs/STAGING_PFSENSE.md`).

---

## 1. Phase Summary

| Phase | Name | Scope (All-in-One on pfSense) | Exit Gate |
|---|---|---|---|
| **0–1** | Feasibility, Architecture & Specs | All-in-one architecture, SQLite data model, security & SRS specs (ADR-021..023). | **Complete** (this revision). |
| **2** | Embedded Engine: PHP Collector + SQLite WAL | Port NetFlow v9/IPFIX decoder, normalizer, pairing, `ifindex` attribution to PHP; build SQLite WAL schema, transactional hourly/daily rollups, disk/RAM-disk guardrails, and `flowguardd` RC service. | 100% match against `softflowd` pcap ground-truth fixtures + SQLite disk-cap & concurrency tests pass. |
| **3** | pfSense Package Foundation & Dashboard Widget | Update package settings (no remote URL/tokens; local DB cap, retention, interface discovery, `softflowd` helper), register `flowguardd` in *Status > Services*, and ship the native **pfSense Dashboard Widget** + in-GUI Dashboard tab. | Clean install/upgrade/uninstall on staging VM (`UNEXPECTED differences: 0`); widget refreshes live via AJAX. |
| **4** | Live Flow Explorer | Native *Services > FlowGuard > Live Flows* tab: 5-tuple table, search, sort, interface/IP/port/protocol filters, CSV export, latency banner. | Staging traffic visible end-to-end (`softflowd -> 127.0.0.1:2055 -> SQLite -> WebGUI`). |
| **5** | Host Intelligence & Historical Analytics | *Hosts*, *Destinations*, and *Timeline* tabs: DHCP/ARP hostname & MAC enrichment, 24h/7d/30d/90d/365d rollups, SVG timeline charts, raw drill-down. | Aggregate totals equal raw LAN totals; p95 query `<= 500 ms` on 500 MB synthetic DB. |
| **6** | On-Box IP Intelligence | Pure-PHP SSRF-guarded RDAP client, local GeoLite2 `.mmdb` reader (with attribution), reverse DNS, opt-in AbuseIPDB/VirusTotal plugins, SQLite cache. | SSRF, timeout, and secret-isolation tests pass; modal renders real/cached data cleanly. |
| **7** | Firewall Block Manager (Simulation -> Enforce) | Impact preview (`pfctl -vvss` + SQLite), confirmation modal, `FLOWGUARD_BLOCKLIST` config-first writer, `pfctl` verification, snapshot rollback, temporary block expiry in `flowguardd`, Emergency Disable, persistent `audit_log`. | Simulation verified first; RT-01..RT-10 + reboot persistence (G4) pass on staging VM. |
| **8** | Anomaly Detection Signals | Lightweight periodic baseline checks inside `flowguardd` (upload spikes, new destinations, high-frequency connections, unusual ports); *Alerts* tab. | Synthetic baseline tests pass; alerts clearly labelled as investigation signals. |
| **9–10** | Hardening, Staging Burn-In & Release | 24 h staging burn-in (G1 CPU/RAM/disk check), security test matrix (`SEC-TEST-*`), package upgrade/uninstall/backup drills, final operator guide. | All staging gates G0–G5 green; production install approved by administrator. |

---

## 2. Critical Path

```
Phase 1 (Specs) ──► Phase 2 (PHP Decoder + SQLite WAL + flowguardd)
                         │
                         ▼
                    Phase 3 (Package Settings + Service + pfSense Dashboard Widget)
                         │
                         ├──► Phase 4 (Live Flow Explorer) ──► Phase 5 (Hosts, 365d History, Timeline)
                         │                                           │
                         │                                           ├──► Phase 6 (RDAP / GeoLite2 / rDNS)
                         │                                           │          │
                         │                                           │          ▼
                         │                                           ├──► Phase 7 (Firewall Block Manager)
                         │                                           └──► Phase 8 (Anomaly Signals)
                         ▼
                    Phase 9–10 (Staging Burn-In G0–G5 -> Production Release)
```

---

## 3. Immediate Next Step

1. **Cleanup (TASK-P3-06):** Remove the old v0.1.0 pre-release skeleton package from any firewall that still has it, and confirm a clean snapshot diff.
2. **Phase 2 (offline, ready now):** Implement the pure-PHP NetFlow v9/IPFIX decoder, normalizer/pairing engine, SQLite WAL storage layer (with 500 MB / free-space guardrails and transactional hourly/daily rollups), and `flowguardd` daemon, verified in `scripts/pkg_test.sh` against real `softflowd` binary fixtures.
3. **Phase 3 (right after Phase 2):** Replace the remote-URL settings form with local all-in-one settings and add the **pfSense Dashboard Widget** (`flowguard.widget.php`) + *Dashboard* tab so you get immediate visual visibility inside pfSense!
