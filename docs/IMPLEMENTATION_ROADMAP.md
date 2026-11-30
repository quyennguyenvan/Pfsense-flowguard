# FlowGuard — Implementation Roadmap (All-in-One pfSense Edition)

Status: **Revision 2.1** (Phase 11 specified 2026-11-30, ADR-027; earlier revision 2026-11-27 for the All-in-One pfSense Architecture, ADR-021..023).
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
| **11** | Telegram: inbound bad-traffic reports and operator block | Opt-in Telegram bot. New alerts for a **public** address sending abnormal traffic **from the Internet into the LAN**. The bot reports that address. An allowlisted chat can **block that one address** after a one-time confirmation. Same block path, refusals, audit and temporary expiry as the WebGUI. Detection never blocks by itself. | Offline tests on canned Bot API replies pass (auth, confirmation, refusals, no secret in logs). Staging: one report delivered and one harmless public address blocked then unblocked from Telegram (T26). |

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
                         │
                         ▼
                    Phase 11 (Telegram reports + confirmed block of the reported public IP)
```

Phase 11 starts only after the Phase 7 block manager has staging evidence (T15–T18). It does not replace the Phase 9–10 burn-in.

---

## 3. Immediate Next Step

1. **Cleanup (TASK-P3-06):** Remove the old v0.1.0 pre-release skeleton package from any firewall that still has it, and confirm a clean snapshot diff.
2. **Phase 2 (offline, ready now):** Implement the pure-PHP NetFlow v9/IPFIX decoder, normalizer/pairing engine, SQLite WAL storage layer (with 500 MB / free-space guardrails and transactional hourly/daily rollups), and `flowguardd` daemon, verified in `scripts/pkg_test.sh` against real `softflowd` binary fixtures.
3. **Phase 3 (right after Phase 2):** Replace the remote-URL settings form with local all-in-one settings and add the **pfSense Dashboard Widget** (`flowguard.widget.php`) + *Dashboard* tab so you get immediate visual visibility inside pfSense!

Phases 2–8 are implemented and tested offline (v0.4.1). Phases 9–10 still need a real staging run. The next **feature** milestone is Phase 11 below.

---

## 4. Phase 11 — Telegram integration (implemented offline in v0.5.0, 2026-11-30; staging T26 not run)

Decision: **ADR-027**. Requirements: **FR-TG-01..10** and **FR-DET-08..10** in `docs/SRS.md`. Tasks: **TASK-P11-01..05** in `docs/TASKS.md`.

### 4.1 What the operator gets

1. **Report.** When a public address shows abnormal traffic **from the Internet toward the LAN**, FlowGuard writes an alert (as today: a signal to investigate) and, if Telegram is enabled, sends one message to the allowlisted chat. The message names the public address, the rule, how much came in, how many LAN hosts and ports were hit, and states that nothing has been blocked.
2. **Block from Telegram.** From that chat the operator can block **that one public address**. The bot asks for a one-time confirmation. Only the confirmed command changes the firewall, through the existing block manager (`FLOWGUARD_BLOCKLIST`, audit, `pfctl` check, temporary expiry). Emergency Disable stays on the WebGUI only.

FlowGuard does not inspect packet payloads. "Bad traffic" here means the inbound behaviour in §4.2, not a malware verdict.

### 4.2 New inbound signals (Internet → LAN)

These sit beside `volume_spike` and `destination_fanout`. Those two watch **LAN hosts**. These three watch **public sources** whose flows are inbound on a LAN-role interface (remote → client).

| Rule | Fires when (starting thresholds, constants, tuned later the same way as Phase 8) | What it suggests |
|---|---|---|
| `inbound_burst` | One public address delivered ≥ 50 MiB to the LAN in the last hour, and either it was first seen in that hour or that volume is ≥ 5× its own previous-hour average (needs 6+ hours of history for the multiplier). | A remote host pushing a lot of data into the LAN. |
| `inbound_host_fanout` | One public address contacted ≥ 20 distinct LAN hosts in the last hour. | One remote host touching many internal machines. |
| `inbound_port_sweep` | One public address hit ≥ 30 distinct destination ports on LAN hosts in the last hour. | A port sweep against the LAN. |

Severity: high when the count or the multiplier is at least double the threshold, otherwise medium. Each rule writes `security_alerts` with the **public address in `source_ip`**. The same `(rule, source_ip)` is not reported again for 6 hours. Nothing in this table blocks, scores, or calls Telegram by itself; the notifier only reads open alerts.

### 4.3 How Telegram is allowed to block

| Step | Behaviour |
|---|---|
| Enable | Off until an administrator saves a bot token and at least one chat id on *Services > FlowGuard > Settings*. Token file `/usr/local/etc/flowguard/telegram.token`, mode 0600, never in `config.xml`, never shown again except its last 4 characters. |
| Transport | Outbound HTTPS only, to `api.telegram.org`, through the existing URL guard. Long polling (`getUpdates`). FlowGuard still opens no listening port. |
| Who may command | Private chats whose id is on the allowlist, and optionally a list of Telegram user ids. Every other update is dropped. Group chats are refused. |
| Report | One message per new inbound alert: rule, public IP, bytes in, distinct LAN hosts, distinct ports, top 3 destination ports, time. No hostnames, no MAC addresses, no flow table dump. |
| Block | `/block` on the reported address (the bot offers the command with the alert id, so the address is taken from the stored alert) or `/block <public-ip>`. The bot replies with a short impact line and a 5-minute single-use code. `/yes <code>` applies a **24-hour** block. `/block <public-ip> permanent` plus `/yes` is required for a block with no expiry. |
| Unblock | `/unblock <public-ip>` with the same confirmation. |
| Refusal | Same hard refusals as the WebGUI: not a single public unicast address, protected addresses (interfaces, gateways, DNS, the firewall itself), over the active-entry cap. Networks and Emergency Disable are not accepted from Telegram. The reply says why. |
| Audit | Actor `telegram:<chat id>`, action `block` or `unblock`, result `success`, `failed`, or `verify_failed`, same as a WebGUI block. A rejected command is audited as rejected and does not change the firewall. |
| Failure | If Telegram is unreachable, alerts still appear on the Alerts tab. A block is reported back only after the live pf table check; otherwise the chat is told "saved but not confirmed". |

### 4.4 Exit gate

- Offline: canned Bot API replies. A chat that is not allowlisted cannot block. A `/block` without `/yes` writes nothing. A protected or private address is refused. The token is absent from logs, audit text, and the database. Replay of an old update does nothing. An inbound alert is created from fixture flows and the outgoing message contains that public address and the sentence that nothing was blocked.
- Staging **T26**: token file mode 0600; one synthetic or real inbound alert arrives in the allowlisted chat; a harmless public address the operator controls is blocked from Telegram, visible in `pfctl -t FLOWGUARD_BLOCKLIST -T show` and on the Blocked tab, then unblocked from Telegram. A second chat is ignored.

### 4.5 Explicitly not in this milestone

- No automatic block from an alert, a reputation score, or a country.
- No webhook (that would listen on a port).
- No blocking of networks (CIDR) from Telegram.
- No Emergency Disable from Telegram.
- No sending of LAN hostnames, MAC addresses, or raw flows to Telegram.
