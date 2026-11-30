# FlowGuard — Architecture Decision Records

Format per decision: Status, Context, Decision, Consequences.
Status values: **Accepted** (verified, may be built on), **Proposed** (awaiting PoC or approval),
**Rejected**, **Deferred**.

---

## ADR-001 — Do not use native `pflow(4)` as the primary flow exporter

- **Status:** Accepted
- **Context:** The master prompt lists NetFlow/IPFIX exported from pfSense as the first option. pfSense `pflow(4)` export is the native mechanism.
- **Evidence:** Netgate documentation states the Packet Flow Data feature requires pfSense Plus 24.03 or later and "is not available on pfSense CE Software." `pflow` does not appear in the `pfsense/pfsense` source tree.
- **Decision:** `pflow` is not a dependency. It is not used in any FlowGuard design for the CE target.
- **Consequences:** Collection relies on a package-based exporter (softflowd) or external hardware (SPAN/TAP). A future Plus-only deployment may revisit this as an optional adapter. The collector interface must therefore be source-agnostic (see ADR-003).

---

## ADR-002 — Primary LAN collection via softflowd package; SPAN sensor as validation and fallback

- **Status:** Accepted as the MVP collection path (owner decision 2026-11-27). Validation gates G1, G3, G4, G5 are **blocked** because no pfSense staging instance is available (Q1 = no). Until they pass, the design is provisional.
- **Context:** softflowd is installable on CE from the package manager and exports NetFlow. It runs on the firewall, which conflicts with the "do not overload pfSense" principle, but it is the only CE-native option that is not polling-based.
- **Decision:**
  1. MVP collection point is **LAN (and LAN VLAN sub-interfaces) only**, because LAN is the source of truth for client attribution.
  2. Use **one softflowd instance per observed interface** on distinct export ports, unless G3 proves that a single instance can label the observation interface.
  3. Use a **SPAN/TAP sensor on the Linux host** as ground truth for G2 validation. If hardware allows and G1 fails, the SPAN sensor becomes the production collector.
- **Alternatives considered:**
  - *pf state polling only (Option E):* rejected as primary because it misses short flows. Kept as complement (ADR-011).
  - *SPAN only:* accurate but requires hardware that may not exist on every site. Kept as fallback.
- **Consequences:** Firewall CPU impact must be measured (G1). The analytics collector must accept NetFlow from multiple exporter ports and tag each one with its observation interface.

---

## ADR-003 — Two-plane architecture: pfSense control plane, external analytics plane

- **Status:** **Superseded by ADR-021 (2026-11-27)** — administrator changed product direction to an **all-in-one deployment on pfSense** with no external server. Kept for historical context.
- **Context:** Master prompt §4 originally required the separation because ClickHouse and heavy enrichment do not belong on pfSense.
- **Decision:**
  - pfSense hosts only the GUI, widgets, config, alias/rule management, audit log entries that must be local, and a thin API client.
  - The Linux host runs collectors, normalization, ClickHouse, the FastAPI service, enrichment, and detection.
  - The collector is behind an interface so that the exporter source (softflowd, SPAN sensor, future Plus pflow) can be replaced without changing storage.
- **Consequences:** Two deployables. Requires authenticated API between them (ADR-008). If the analytics plane is down, pfSense must still show a "service unavailable" state and must keep existing firewall rules working.

---

## ADR-004 — ntopng is not a dependency; Community not used for history; Enterprise not adopted in MVP

- **Status:** Accepted
- **Context:** Master prompt says "Do not depend on paid ntopng historical-flow features." Verified: ClickHouse export needs Enterprise M or higher; the Historical Flow Explorer needs Enterprise L. Community has RRD timeseries only.
- **Decision:** No ntopng component in the MVP. Historical analytics are FlowGuard-owned. Optional live cross-check with ntopng Community may be added later as a separate, non-essential component.
- **Consequences:** FlowGuard uses port-based application hints only in MVP. Deep packet inspection (for example nDPI) is out of MVP scope and would be a separate ADR if adopted. Application protocol fields may be "Unknown" for many flows in MVP — displayed as Unknown, not guessed.

---

## ADR-005 — Firewall enforcement happens only on pfSense; the analytics plane never changes firewall state

- **Status:** Accepted
- **Context:** Master prompt §14 requires that firewall management credentials are never exposed to the analytics server, and that unauthorized modifications are prevented.
- **Decision:**
  - All alias, rule, and state operations are executed by pfSense-side PHP using pfSense's own config and `filter_*` functions.
  - The analytics plane only *recommends* actions (intelligence, impact preview). It holds no pfSense credentials and has no firewall API.
  - Expiry of temporary blocks is executed by a pfSense-side scheduled task, not by the analytics plane.
- **Consequences:** A compromised analytics host cannot change firewall state. Block execution depends on pfSense-side availability.

---

## ADR-006 — Configuration-first firewall changes (no runtime-only table edits)

- **Status:** Accepted
- **Context:** `filter_configure_sync()` kills pf tables that are not declared in `config.xml` aliases (verified in `filter.inc`, P8). A `pfctl -t ... -T add` runtime change would be removed on the next reload and would not survive a reboot.
- **Decision:** Every block or unblock writes the change into `config.xml` (`aliases/alias` for the address list, and a managed rule where needed), calls `write_config()`, then applies with `filter_configure_sync()`. Runtime verification uses `pfctl -t <name> -T show`. Direct `pfctl -T add` is used only as a diagnostic, never as the persistence mechanism.
- **Consequences:** Each change is a full config write, so changes are batched and rate-limited. Concurrency is serialized by a FlowGuard lock.

---

## ADR-007 — Use only documented pfSense package mechanisms; no core modifications

- **Status:** Accepted
- **Context:** Master prompt §4.1 and Phase 3 require no core file changes.
- **Decision:** FlowGuard uses the package system: `info.xml`, package GUI XML under `usr/local/pkg/`, `.inc` logic, widgets under `usr/local/www/widgets/widgets/`, privileges under `/etc/inc/priv/` as a package-provided file, and `$config` access via `config_get_path()` / `config_set_path()`. Install and uninstall hooks use the documented `custom_php_install_command` and `custom_php_deinstall_command` fields.
- **Consequences:** Some package-to-core API stability risk (R-08). Privilege file placement for packages must be verified during Phase 3 (open item).

---

## ADR-008 — Mutual TLS between pfSense and the analytics API; secrets outside `config.xml`

- **Status:** **Superseded by ADR-021 (2026-11-27)** for internal communication (there is no remote analytics API in the all-in-one architecture). **Retained in part:** optional third-party reputation API keys (AbuseIPDB, VirusTotal) still live in root-only files under `/usr/local/etc/flowguard/` (mode `0600`), never in `config.xml` (SEC-SEC-01/02).
- **Context:** pfSense stores `password` fields in clear text in `config.xml` (verified, P4). Config backups therefore carry any secret placed there.
- **Decision:**
  - pfSense authenticates to the analytics API with a client certificate; the analytics API presents a server certificate. Both are issued by a FlowGuard-dedicated internal CA.
  - Private keys are stored in a root-only file on pfSense (mode 0600) and on the Linux host in a Docker secret. They are **not** placed in `config.xml`.
  - Analytics API is bound to the internal management interface only.
- **Consequences:** Certificate rotation procedure is required (see OPERATIONS.md, planned). A simpler HMAC scheme is an acceptable fallback if mTLS proves too costly on FreeBSD; that choice is recorded as an open question (Q6).

---

## ADR-009 — ClickHouse with MergeTree family, daily partitions, projections for destination queries

- **Status:** **Superseded by ADR-021 and ADR-022 (2026-11-27)** — ClickHouse cannot run safely or natively on pfSense CE 2.9.2; replaced by embedded SQLite 3 (WAL mode) with transactional hourly/daily rollup tables and hard disk-budget pruning.
- **Context:** Host history queries filter on `client_ip` first. Block impact queries filter on `remote_ip` first. A single sort order cannot serve both efficiently.
- **Decision:**
  - Raw `network_flows`: `MergeTree`, partitioned by day, ordered by `(client_ip, remote_ip, protocol, destination_port, flow_start)`, with a projection ordered by `(remote_ip, flow_start)`.
  - Aggregates: `AggregatingMergeTree` tables fed by materialized views, using `SimpleAggregateFunction(sum, ...)`, `min`, `max`.
  - TTL policies enforce the retention defaults (30 d raw, 90 d hourly, 365 d daily).
- **Consequences:** Ingestion must deduplicate before insert, because materialized views fire on insert and would double-count duplicates (R-05). Schema detail in `DATA_MODEL.md`.

---

## ADR-010 — Redis deferred

- **Status:** Deferred
- **Context:** Master prompt lists Redis "where justified." For a single analytics host with one API worker, ClickHouse plus in-process caches cover caching and short-lived state.
- **Decision:** No Redis in MVP. Reconsider when there are multiple API workers needing shared rate-limit state or when the ingest dedupe window (ADR-009) exceeds in-process memory.
- **Licensing note if adopted:** Redis 8+ is tri-licensed (RSALv2 / SSPLv1 / AGPLv3). Redis 7.2 and earlier are BSD-3-Clause. Choice must be made when adopted; see TECHNICAL_FEASIBILITY.md §8.
- **Consequences:** Fewer moving parts and no licensing decision now.

---

## ADR-011 — Attribution rules: LAN primary, WAN for path only, ingress-only counting for inter-VLAN

- **Status:** Accepted
- **Context:** Master prompt §4.3 requires that LAN is the primary observation point, WAN is for path correlation, and traffic is not double-counted.
- **Decision:**
  - Host totals use LAN-observed records only.
  - WAN records are stored with `observation_role = 'wan'` and excluded from deduplicated host totals. They appear in observed totals and in WAN path views.
  - Inter-VLAN flows are counted once, at the ingress interface.
  - pf state polling (Option E) may be used to confirm NAT mapping for WAN-side records; it does not supply host totals.
- **Consequences:** WAN-only traffic from the firewall itself and inbound port-forward traffic is shown separately. Documented in the UI.

---

## ADR-012 — Simulation mode is the default for all firewall changes

- **Status:** Accepted
- **Context:** Master prompt Phase 7 and §14: "Never enable automatic production blocking during initial deployment." Provide a read-only mode and a simulation mode.
- **Decision:** Three modes: `read_only` (no firewall writes anywhere), `simulation` (validates and produces the full plan and diff, writes nothing to config), `enforce` (writes config and applies). Default on install is `read_only`. Moving to `enforce` requires an explicit administrator action recorded in the audit log. There is no automatic blocking path in any mode.
- **Consequences:** Phase 7 can be tested end-to-end before any real block.

---

## ADR-013 — Intelligence providers: RDAP and local GeoLite2 for MVP; reputation providers behind a licensing gate

- **Status:** Proposed. Usage context recorded as **non-commercial** (2026-11-27). Free tiers of AbuseIPDB and VirusTotal Public API are permitted for non-commercial use within their limits. Both plugins remain disabled by default. Enabling needs an explicit admin action. GeoLite2 attribution is mandatory.
- **Context:** Provider terms (TECHNICAL_FEASIBILITY.md §8) restrict commercial use of AbuseIPDB free tier and VirusTotal Public API. MaxMind GeoLite2 requires attribution and restricts redistribution.
- **Decision:**
  - MVP providers: RDAP (primary registration source), GeoLite2 Country and ASN loaded locally (no per-IP outbound query to MaxMind, which avoids leaking investigated IPs), reverse DNS.
  - AbuseIPDB and VirusTotal are plugins disabled by default. Enabling one requires a recorded usage-context declaration by the administrator.
  - Provider keys live in the analytics host's secret store, never in frontend JavaScript and never in the pfSense GUI response.
- **Consequences:** Reputation fields are "Unavailable (provider disabled)" in MVP, not fabricated.

---

## ADR-014 — FlowGuard-owned NetFlow v9 / IPFIX decoder

- **Status:** Accepted (2026-11-27). Resolves TASK-P1-06.
- **Context:** The PyPI `netflow` library (MIT) failed on real softflowd output: an `IndexError` on template handling, and after a workaround a `struct.error` on data flowsets. `nfcapd`/`nfdump` would add a binary-file hop and a second process. The collector receives untrusted UDP.
- **Decision:** Implement a small bounds-checked decoder (`analytics/flowguard/collectors/netflow_decoder.py`), standard library only. Scope: v9 and IPFIX; templates and options templates; variable-length IPFIX fields; templates keyed per `(exporter_id, version, domain, template_id)` and capped at 512 per exporter; IPFIX init time from options data (IE 160); sanity fallback for implausible times (`time_approx=true`, export time used, lag bound 6 h).
- **Evidence:** real softflowd 1.1.0 datagrams in `tests/fixtures/softflowd110/` decode to byte/packet values equal to independent pcap ground truth (v9 7/7, IPFIX 7/7); every truncation and every single-byte corruption of both fixtures either decodes or raises `DecodeError`; synthetic v9 datagrams cover exact uptime math and the 32-bit uptime wrap.
- **Consequences:** FlowGuard owns the parsing risk. Only softflowd output has been tested. Other exporters (pflow, other vendors) are unsupported until fixtures exist. Not yet fuzzed with a coverage-guided fuzzer.

---

## ADR-015 — Docker lab: a Linux router that mirrors the documented interface layout

- **Status:** Accepted (2026-11-27) for analytics-plane verification only.
- **Context:** No pfSense staging (Q1). The administrator asked for a Docker simulation whose interfaces match the documents.
- **Decision:** `deployment/docker-compose.lab.yml` runs a router container whose NICs are found by IP and **renamed `LAN`, `WAN_FPT`, `WAN_VIETTEL`**, with iptables MASQUERADE on both WANs, softflowd **1.0.0** (pinned to commit `9cf249eb`, what Netgate packages) built from source with one instance per interface, tcpdump as exact ground truth, two clients, two simulated ISP servers, and the real collector, ClickHouse and API. `scripts/lab_test.sh` builds, runs a fixed traffic scenario, stops the capture, flushes softflowd, and runs the integration tests inside the lab network.
- **Rules that came out of building it:**
  1. Data-plane networks **cannot be `internal: true`**: Docker drops bridged packets whose destination is outside the subnet, which blocks client→router forwarding. They are ordinary bridges, so every container's default route is removed (clients point at the router), and `lab_test.sh` **asserts this** before generating traffic.
  2. softflowd's daemon mode needs `/var/empty` (privsep chroot). Without it the daemon exits silently after forking.
  3. softflowd 1.0.0 opens capture with a zero read timeout, which loses the tail of traffic on Linux libpcap 1.10.3 (see R-29). The lab preloads a shim (`pcap_immediate.c`) for deterministic runs; `LAB_PCAP_IMMEDIATE=0` runs the shipped behaviour unmodified and the tests fail as expected.
  4. Interface names are mapped by IP, never by Docker attach order (observed: Docker attached `WAN_VIETTEL` before `LAN`).
- **Limits (must be stated wherever results are quoted):** Linux/iptables is **not** FreeBSD/pf. The lab does not validate pf, the pfSense package, FreeBSD libpcap/BPF behaviour, or load. It validates the analytics plane against real softflowd 1.0.0 exports.

---

## ADR-016 — Store paired, client-oriented conversation rows; do not retain raw legs (v1)

- **Status:** Accepted for v1, **deviates from master prompt §7 "preserve raw historical flow records"**. Needs the administrator's explicit acceptance.
- **Context:** Exporters send one record per direction. Materialized views fire on insert, so duplicate or double-oriented rows would corrupt aggregates (R-05).
- **Decision:** Normalize at ingest: classify each leg (client/remote, direction), drop duplicate legs by deterministic id, pair legs into one conversation row with `bytes_sent` (client→remote) and `bytes_received`. Unpaired legs after the pairing window are stored as `single_direction`. Missing directions are zero, never invented.
- **Consequences:** Smaller and simpler tables, exact totals (proven against pcap). Lost: the original leg orientation, per-leg timestamps, and the exporter's raw record. A flow split by an exporter expiry becomes several rows for the same 5-tuple (totals remain exact).
- **Upgrade path:** add a `network_flow_legs` table (short TTL) written before pairing if auditors need raw records.

---

## ADR-017 — Production deployment profile for the analytics host

- **Status:** **Superseded by ADR-021 (2026-11-27)** — external Docker/ClickHouse/FastAPI deployment is retired in favor of the all-in-one pfSense package.
- **Context:** The lab compose file is deliberately insecure (known tokens, no TLS, router/clients). A real deployment needs a separate, fail-closed profile, and the pfSense package that would provide per-user access does not exist.
- **Decision:**
  1. `deployment/docker-compose.prod.yml` is a separate file; the lab file is never used in production.
  2. **Fail closed:** `FLOWGUARD_PRODUCTION=1` (set by the compose file, not the TOML) makes the services refuse to start with an empty `allowed_sources`, secrets shorter than 32/16 characters or equal to known lab values, lab-only flags, no `lan_subnets` or no exporters. Scripts additionally refuse an unedited template, placeholders and wildcard binds.
  3. **TLS in uvicorn** with a certificate from `prod_init.sh` (self-signed) or the operator's CA. No reverse-proxy dependency is added. The collector speaks UDP and cannot use TLS (R-33).
  4. **Exposure:** ClickHouse on an `internal` network with no port; collector/API ports bound to explicit addresses; hardening (non-root, read-only rootfs, cap_drop ALL, no-new-privileges); images pinned by digest.
  5. **Secrets** in a 0600 `.env` outside version control (deviation from SEC-SEC-03's preference, R-34).
  6. **Backups** use ClickHouse native `BACKUP` to a transient volume and copy to an operator-owned directory (no new dependency; closes the tool choice in TASK-P2-08 for now).
  7. **Read-only deployment:** no firewall-changing capability exists in this profile; the only firewall change is the stock `softflowd` package.
- **Consequences:** Single shared token, no per-user identity (R-36). Image digests need deliberate refreshes. Docker-on-Linux exposure rules are written but unverified (R-35). Revisit when the pfSense package (mTLS/HMAC, ADR-008) exists.

---

## ADR-018 — pfSense package foundation: read-only client, secrets as files, staging-built

- **Status:** **Partially superseded by ADR-021 (2026-11-27).** Decisions 1 (Netgate package layout), 2 (read-only firewall posture until Phase 7), 3 (secrets in root-only files outside `config.xml`), 5 (non-destructive uninstall), 6 (`pkg create` staging build), and the `softflowd` single-port/`ifindex` finding remain **Active**. Decision 4 (remote HTTPS API client) is **Superseded** because analytics now runs locally via SQLite on pfSense.
- **Context:** Phase 3 needs a package that adds a menu entry and settings without changing core files, and a safe client to the analytics API. No pfSense instance existed; the administrator has now chosen to build a staging VM (answer to Q1 changed to "will provide", not yet done).
- **Decisions:**
  1. **Layout copies Netgate's:** `usr/local/pkg/flowguard.xml` (+ `.inc`), pages under `usr/local/www/packages/flowguard/`, privilege file `etc/inc/priv/flowguard.priv.inc`, `usr/local/share/pfSense-pkg-flowguard/info.xml`, install/deinstall through `/etc/rc.packages` (as `pkg-install.in`/`pkg-deinstall.in`). This resolves the *source* part of A-07: both reference packages ship their privilege file in `/etc/inc/priv/`. Runtime confirmation is still pending.
  2. **Read-only toward the firewall.** Only one mode exists (`readonly`). The package never writes the configuration itself, never reloads the filter, and runs no shell commands; a test fails if such constructs are added (`tests/php/unit_test.php`).
  3. **Config holds only file paths and a URL.** Settings live at `installedpackages/flowguard/config/0`. Secrets (CA, token, client key) are files in `/usr/local/etc/flowguard/` (root, 0700 dir; secrets 0600) and are refused if they are symlinks, not root-owned, or readable by group/other. This keeps secrets out of `config.xml` backups (R-11); the price is that a restored config needs the files re-placed.
  4. **TLS client rules:** HTTPS only, verification always on, trust only the configured CA file, TLS >= 1.2, no redirects, 1 MB response cap, a fixed allowlist of two read-only API paths, public IP literals refused. Each rule has a test; sabotaging verification, hostname checking, credential scoping or the permission check each makes the suite fail.
  5. **Uninstall deletes nothing the administrator owns:** the credential directory is left in place and the hook says so.
  6. **Builds happen on the staging pfSense with `pkg create`** (`scripts/staging/pfsense_build_pkg.sh`) rather than the FreeBSD ports framework. The `Makefile` is a reference for a later ports build and has no `LICENSE` until the owner chooses one. **Unverified.**
- **Finding that changes earlier guidance (softflowd package):** it has **one Host and one Port for all interfaces**, starts one process per selected interface and distinguishes them only by interface index (1, 2, ...), default NetFlow version is 10, and "Flow Timestamp Precision: None" stamps boot time. So the per-interface-port design used in the lab (and the INSTALLATION WAN-exporter plan) is not reproducible through the package GUI. Consequence: the collector must attribute by interface index (TASK-P2-35, R-37) and the mapping should come from the package at runtime; until then only a single LAN exporter is supported.
- **Consequences:** Phase 3 exit ("install, upgrade-in-place and uninstall verified on staging; core diff clean") is **not met** until `docs/STAGING_PFSENSE.md` is executed. The offline suite proves our logic against stubs of pfSense functions, not pfSense itself.

---

## ADR-019 — Tailscale address exemption for the analytics API URL

- **Status:** **Superseded by ADR-021 (2026-11-27)** — no remote analytics server URL exists in the all-in-one architecture.
- **Context:** The analytics host is a VPS (`webvps-103-1-236-7`, Linux 5.4) that joins the administrator's tailnet. Its Tailscale address (`100.64.95.119`) is in `100.64.0.0/10`, which PHP's filter treats as public, so the package refused it. The VPS also has a public address (`103.1.236.7`), which must never be used.
- **Decision:** the package accepts IPv4 addresses in `100.64.0.0/10` and keeps refusing every other non-private address. Tests cover the boundaries (100.63.255.255 and 100.128.0.1 refused; 100.64.0.1 and 100.127.255.254 accepted; 103.1.236.7 refused).
- **Consequences and limits:**
  - `100.64.0.0/10` is also carrier-grade NAT space. Some ISPs use it internally, and WAN_VIETTEL's address (`100.100.0.216`) is in it, so the validator will accept an ISP-internal address too. This does not expose the API, because the token is still required, but it means the validator no longer proves "private management network" for this range.
  - Protection now depends on: (1) the tailnet ACL allowing only the pfSense node to reach the analytics ports, (2) the VPS firewall denying the public interface, (3) the API and collector binding to the Tailscale address (`FLOWGUARD_API_BIND`, `FLOWGUARD_COLLECTOR_BIND`), because Docker publishes ports around ufw, and (4) the server certificate naming the Tailscale address.
  - Hostnames are not checked by the validator (existing gap, unchanged). Option B (MagicDNS names) was not chosen.
  - Mirrors the analytics-side rule: the API must not be reachable from the public internet. This ADR does not weaken that rule; it extends the validator's definition of "private" to the tailnet.

---

## ADR-020 — Attribute flows on a shared exporter by interface index (TASK-P2-35)

- **Status:** Accepted for the code (2026-11-27). **Unverified on a real pfSense**: the mapping depends on softflowd writing the package's interface index into `input_if`, which this repo has not yet observed (see below).
- **Context:** The softflowd package sends every selected interface to one host and port and tells them apart only by interface index (ADR-018). The collector attributed each flow by UDP port, so a shared port could not be attributed at all. The softflowd fixture in `tests/fixtures/softflowd110/` has `input_if = 0` on every record, so it gives no evidence about the index.
- **Decision:**
  1. An exporter may list `interfaces`: each entry has `ifindex` (1 or more), `interface`, `role` and `local_addresses`. The exporter-level role must be `other` when `interfaces` is set, so no one reads the wrong role.
  2. A flow is attributed by its `input_if`. A flow whose index is not listed is **dropped and counted** as `unmapped_ifindex`. It is never guessed or merged into another interface.
  3. Firewall addresses for WAN attribution come from the matched interface, so two WAN interfaces on one exporter keep separate NAT rules.
  4. Exporters without `interfaces` behave exactly as before (existing lab and tests unchanged).
- **Evidence:** 105 unit tests (8 new in `tests/unit/test_multi_interface.py`, including the real fixture with index 0, duplicate-index and duplicate-name rejection, and per-interface WAN addresses). Two sabotage runs (drop check removed; fallback to exporter level) each fail the suite. Docker lab integration 16/16 passed.
- **Open risk (R-37):** if softflowd does not put the package index in `input_if` (it may use `output_if` or a different field), every flow on a shared port will show as `unmapped_ifindex`. That is a loss of data, not a misattribution. Staging test T12 checks this before anyone relies on the feature.

---

## ADR-021 — Pivot to All-in-One pfSense Architecture (Supersedes ADR-003, ADR-008, ADR-009, ADR-017, ADR-019)

- **Status:** **Accepted by the administrator on 2026-11-27** (explicit owner override of `master_development_promt.md` §4, §5, §7, §8).
- **Context:** Maintaining a second Linux/VPS server, Docker Compose, TLS certificates, Tailscale ACLs, and bearer tokens conflicted with the administrator's operational goal: a single self-contained pfSense plugin (similar to `pfBlockerNG`) where collection, storage, dashboard widget, investigation pages, and controlled blocking all live inside the pfSense server and pfSense WebGUI.
- **Conflict explained (Rule 17):** Docker Compose and ClickHouse cannot run natively or safely on pfSense CE 2.9.2 (FreeBSD 16.0-CURRENT), and FastAPI/Pydantic require compiled wheels not in pfSense's base OS.
- **Decision:**
  1. **Single-node deployment on pfSense CE 2.9.2.** Retire the external Docker/ClickHouse/FastAPI deployment (`deployment/`, `scripts/prod_*.sh`, remote API client). Keep NetFlow test fixtures and directional accounting rules.
  2. **Flow export stays `softflowd`**, pointed at loopback **`127.0.0.1:2055`** (UDP never crosses a physical NIC).
  3. **Local collector/worker daemon (`flowguardd`)** runs in pure PHP CLI (ADR-023) at lowered CPU priority (`nice +10`) and bounded memory (`128M`).
  4. **Embedded storage** uses **SQLite 3 (WAL mode)** at `/var/db/flowguard/flowguard.db` with hard disk-size and free-space guardrails (ADR-022).
  5. **Native pfSense WebGUI & Dashboard Widget** read SQLite directly inside pfSense's authenticated PHP session (`guiconfig.inc`, `csrf-magic`, `/etc/inc/priv/flowguard.priv.inc`). No separate HTTP port, no bearer tokens, and no internal mTLS CA are needed.
- **Consequences:**
  - Dramatically simpler deployment and smaller network attack surface (zero open network ports added by FlowGuard).
  - Local access to pfSense DHCP leases, ARP table, and `softflowd` config solves LAN hostname/MAC enrichment and dynamic WAN IP / `ifindex` discovery directly on-box.
  - Raw 5-tuple retention is bounded by disk budget (default 7 days / 500 MB cap) rather than 30-day unbounded ClickHouse storage; 90-day hourly and 365-day daily aggregates remain supported.

---

## ADR-022 — Embedded SQLite 3 (WAL) with Incremental Vacuum, Disk Guardrails, and Transactional Rollups

- **Status:** **Accepted by the administrator on 2026-11-27.**
- **Context:** On a firewall appliance, filling `/var` can break DHCP, logging, or WebGUI sessions, and running a full SQLite `VACUUM` temporarily requires up to 2× the database file size on disk.
- **Decision:**
  1. Database path: `/var/db/flowguard/flowguard.db` (owner `root:wheel`, dir `0700`, files `0600`).
  2. Pragmas on open: `journal_mode = WAL`, `synchronous = NORMAL`, `auto_vacuum = INCREMENTAL`, `busy_timeout = 5000`, `temp_store = MEMORY`, `foreign_keys = ON`.
  3. **Hard storage guardrails (checked before every batch write and every 60 s):**
     - Configurable `max_db_mb` (default **500 MB** on persistent disk; automatically capped to **50 MB** if pfSense `/var` RAM-disk mode `use_mfs_tmpvar` is active).
     - Minimum filesystem free-space floor: if free space on `/var/db/flowguard` is **< 20% or < 512 MB** (128 MB on RAM disk), `flowguardd` pauses new raw inserts, prunes oldest `network_flows` batches + runs `PRAGMA incremental_vacuum(N)`, and records `system_health = degraded (storage_pressure)`. It **never** fills the disk.
  4. **Transactional rollups replace ClickHouse Materialized Views:** Within the same batch transaction that inserts paired conversations into `network_flows`, `flowguardd` upserts `hourly_flow_aggregates`, `daily_destination_aggregates`, and `host_inventory` (`INSERT ... ON CONFLICT DO UPDATE`) for `observation_role = 'lan'` and `direction IN ('outbound','inbound')`. Pruning old raw `network_flows` rows therefore never corrupts 90-day hourly or 365-day daily history.
- **Consequences:** Predictable disk ceiling; single-writer (`flowguardd`) + concurrent WebGUI readers via WAL without locking stalls. Requires `sqlite3` / `pdo_sqlite` in pfSense 2.9.2 PHP (assumption **A-11**, verify with `php -m`).

---

## ADR-023 — Pure PHP CLI Collector & Worker Daemon (`flowguardd`)

- **Status:** **Accepted by the administrator on 2026-11-27.**
- **Context:** pfSense CE 2.9.2 ships PHP 8.5.13 (`php` CLI and `php-fpm`) as its core runtime. Using Python would either pull compiled packages unavailable on FreeBSD 16 or duplicate runtimes across daemon and WebGUI.
- **Decision:**
  1. Implement `flowguardd` (`/usr/local/libexec/flowguardd.php`, managed by `/usr/local/etc/rc.d/flowguard.sh` and pfSense `<service>` declaration) in pure PHP 8.1+ compatible with PHP 8.5.
  2. Port the bounds-checked NetFlow v9 / IPFIX decoder (ADR-014), leg normalizer (ADR-011), deterministic `event_id` dedupe, pairing buffer (ADR-016), and `ifindex` attribution (ADR-020) to shared PHP libraries under `/usr/local/pkg/flowguard/` and verify them against the exact same `tests/fixtures/softflowd110/` binary datagrams and `ground_truth.json`.
  3. Listen on `udp://127.0.0.1:2055` via PHP `stream_socket_server` (reject any packet whose peer IP is not `127.0.0.1` / `::1`), batch writes every 1 s or 500 rows, and run periodic maintenance (retention pruning, block expiry in Phase 7, intelligence cache cleanup) in a single event loop or lightweight helper tick.
- **Consequences:** Zero external language dependencies; shared validation/IP-classification code between daemon and WebGUI; CPU load must be measured on staging in gate G1 alongside `softflowd`.

---

## ADR-024 — Phase 7 block list, immediate mode, RDAP on demand (owner decision 2026-11-28; overrides parts of ADR-005, ADR-012, SAFE-01..08)

- **Status:** **Accepted by the administrator on 2026-11-28** (answers to two direct questions: "immediate" blocking, "RDAP" for owner/country). Implemented in v0.3.0, **tested only against a simulated pfSense**; behaviour on a real pfSense is unverified (staging T15-T18).
- **Context:** The administrator wants, in the Destinations table, the country/owner of an address and Block buttons for one or many addresses, plus a report table to unblock. Earlier decisions required a read-only default, a simulation mode, a single-use confirmation token and a staging pass before any block code existed (ADR-012, SAFE-01..08, Phase 7 gate).
- **Decision:**
  1. **One module changes the firewall:** `blocklist.inc`, and it reaches pfSense only through functions injected by `flowguard_blocklist_env()` in `flowguard.inc` (the only place that calls `write_config`, `filter_configure`, `config_set_path`, `config_del_path`, and the only place besides the `ps` check that calls `exec`). A static test fails the build if any other file does.
  2. **What it changes:** one host alias `FLOWGUARD_BLOCKLIST` and two floating block rules (to and from the alias; all assigned interfaces; quick; any direction; IPv4+IPv6), created on the first block, placed first among the rules. Config-first (ADR-006): they are in `config.xml`. After saving, a filter reload is requested (asynchronous in pfSense), the live table is polled for up to 10 s (`pfctl -t FLOWGUARD_BLOCKLIST -T show`), then `pfctl -k <ip>` and `pfctl -k 0.0.0.0/0 -k <ip>` end existing states (this assumes A-06, that a block rule does not end established states; killing them is harmless if the assumption is wrong). If the table never confirms, the result says "saved but not confirmed" and the audit says `verify_failed`; it never claims success.
  3. **Immediate, no separate enable switch** (owner choice). Removed relative to the earlier design: simulation mode, the 5-minute preview token, temporary (expiring) blocks, block-impact preview, wildcard/network blocks. Kept: browser confirm dialog, CSRF (pfSense), the protections below, audit, Emergency Disable. pfSense's own configuration revision history is the config snapshot (every change has the description "FlowGuard: ..."); no separate `config.xml` copy is taken.
  4. **Hard refusals (code, tested):** anything that is not a public unicast address; the firewall's interface addresses, gateways and monitor IPs, DNS servers, and the requesting administrator's address; more than 50 per request; more than 2000 active; an alias with our name of another type; FlowGuard's rules disabled by hand.
  5. **Failure handling:** a failed `write_config` restores the in-memory configuration and records nothing; operations are serialised by a lock file; the database record and the firewall are compared on the Blocked tab, with **Re-apply** and **Emergency Disable** (removes both rules, empties the alias, keeps history and audit).
  6. **Permission:** new privilege `page-services-flowguard-firewall` for `blocked.php`; the read privilege now lists pages explicitly. The Block/Unblock POST handlers on the other pages call `isAllowedPage('/packages/flowguard/blocked.php')` on the server.
  7. **Owner / country: RDAP on demand (owner choice).** `intelligence.inc` finds the registry in IANA's bootstrap (`data.iana.org/rdap/ipv4.json`, `ipv6.json`; cached 7 days), asks that registry about one public address, caches 30 days (errors 1 h). The country is the **registration** country (labelled as such). HTTPS only, certificate verification on, port 443, no IP literals, every host must resolve to public addresses only (also re-checked on each of at most 3 redirects, which are followed by hand), 256 KiB cap, response text cleaned and truncated. Implemented with PHP streams, not curl, so it needs no extra extension (deviates from SEC-SSRF-02's curl wording; timeouts 6 s per request instead of 3/8 s). No GeoIP database, no reputation provider.
  8. **Uninstall leaves the alias and rules** (the administrator owns firewall objects, rule 6); `flowguard_deinstall()` logs this, and INSTALLATION.md / ROLLBACK.md say to run Emergency Disable first.
- **Consequences:** FlowGuard is no longer observe-only. A wrong click can block a public address that matters (a CDN, a DNS-over-HTTPS server, a banking site); the mitigations are the protections in 4, immediate Unblock, and Emergency Disable. Because it is untested on a real box, **production use is the owner's risk decision** and the staging tests T15-T18 are the first real evidence. Schema version 2 adds table `blocked_ips`; version 1 databases are upgraded additively (the daemon on start, or the first block).

---

## ADR-025 — v0.4.0: GeoIP (DB-IP Lite), reputation (AbuseIPDB), network and temporary blocks, background jobs, release tooling (owner decisions 2026-11-28)

- **Status:** Accepted by the administrator (answers to direct questions: GeoIP = DB-IP Lite, reputation = AbuseIPDB, tooling = scripts the administrator runs). Implemented in v0.4.0, **tested offline only**; real-pfSense behaviour is unverified (staging T19-T25).
- **Context:** After ADR-024 the remaining scope was: IP intelligence beyond RDAP, the Phase 7 extras (temporary blocks, network blocks, impact preview), a database download, and the Phase 9-10 work. The 24 h burn-in and the staging runs cannot be done by the developer and are delivered as tools.
- **Decision:**
  1. **GeoIP = DB-IP Lite country** (free, no account, CC BY 4.0). Rejected: MaxMind GeoLite2 (account + EULA), bundling a database in the package (licence and size). The administrator presses *Update GeoIP database*; a background job downloads `dbip-country-lite-YYYY-MM.csv.gz` from the allowlisted host `download.db-ip.com` (current month, else previous), validates it (>= 100,000 ranges, bad-line ratio, `integrity_check`), builds `geoip.db` (a **separate** SQLite file, so a bad update can never damage the flow database) as `.new` and renames it over the live file. Look-ups are local, so no address leaves the firewall. Attribution is shown wherever the country is displayed.
  2. **Reputation = AbuseIPDB v2 `check`**, on demand only, one public address per request, at most 10 per click, local soft limit 900 per UTC day (free tier 1,000). The key is in `/usr/local/etc/flowguard/abuseipdb.key` (0600, atomic write, symlink/permission checks) and never in `config.xml`. Answers cached 24 h. The score is displayed as a **signal** and never triggers an action.
  3. **One URL guard** (`netguard.inc`) for every outbound request (RDAP, DB-IP, AbuseIPDB): https, port 443, no credentials, DNS names only, exact host allowlist, all resolved addresses public, redirects not followed (AbuseIPDB) or followed by hand with re-validation (<= 3 hops).
  4. **Network blocks** in a second alias `FLOWGUARD_BLOCKNETS` (type Network) with its own pair of floating rules, created with the first network block. Typed as CIDR; /16 (IPv4) or /48 (IPv6) minimum; no host bits; entirely public; must not contain a protected address; no overlap with a blocked larger network; 200 networks maximum. Rationale for a separate alias: a *Host(s)* alias cannot hold networks, and keeping the host alias untouched keeps v0.3.0 installs and their rules valid.
  5. **Temporary blocks**: expiry timestamp on `blocked_ips` (schema 3, added by `ALTER TABLE` for older databases). `flowguardd` checks every 30 s and, if something expired, starts a short separate process `flowguard_job.php expire` (`proc_open` array form, no shell, at most one per 60 s). The helper loads pfSense's PHP environment and calls the same `unblock()` as the button (same lock, audit and verification). Rationale: the collector must never carry the pfSense configuration code or write `config.xml`. Failure mode: if the collector is down nothing expires (fail closed) and the Blocked tab marks the entry as overdue.
  6. **Impact preview** (read-only): for each target, hosts that talked to it in the last 7 days and the bytes, from the hourly aggregates (network scan bounded to 50,000 rows), plus the verdict the block would get.
  7. **Privileges**: new `page-services-flowguard-admin` (Intelligence page, reputation, database download). Three independent privileges: view, block, administer.
  8. **Background jobs from the web server**: the GeoIP job is started with `proc_open(array(daemon, -cf, php, -f, job.php, --, geoip))` (daemon(8) forks, so the web request returns at once). Status in `job_geoip.json`, single instance through `flock`. A static test limits `proc_open` to three files.
  9. **Database download**: `VACUUM INTO` a 0600 temp file, free-space check, stream, delete, audit.
  10. **Phase 9-10 tooling (administrator runs it):** `burnin_monitor.sh` + `burnin_probe.php` + `burnin_report.php` (24 h resource/health sampling with explicit PASS/FAIL criteria), `tune_thresholds.php` (replays the two alert rules over the administrator's own history), `docs/RELEASE_CHECKLIST.md`, `scripts/release/build_release.sh` (version consistency, clean tree, full tests, secret scan, hygiene, bundle verification, checksums, honest release notes). Detection thresholds stay **constants** (an input form could silence alerting by typo and would make the rules less explainable); the tool recommends, the administrator edits `detection.inc`.
- **Consequences:** A wrongly blocked /16 is a bigger mistake than a wrongly blocked address (mitigated by preview, protected-address refusal, confirmation, durations, Unblock, Emergency Disable). The firewall now makes outbound HTTPS requests to two more third parties, only on a button press. Uninstall leaves the second alias and the key file (administrator-owned) and says so in the log. Assumptions to verify on staging: A-17..A-20.

---

## Assumptions Register

| ID | Assumption | Status | Closed by |
|----|---|---|---|
| A-01 | 2.9.2 package and source behavior matches `master` snapshot verified here. | Open | G0 / TASK-P0-07 |
| A-02 | softflowd per-interface instance model (ctl socket naming). | **Closed for Linux:** three instances with distinct `-p`/`-c` files and `-i idx:name` work. pfSense package layout still open. | G3 |
| A-03 | softflowd export records are unidirectional and can be paired by reversed 5-tuple. | **Closed for Linux softflowd 1.0.0 (lab):** v9 live export pairs correctly; totals equal tcpdump ground truth exactly on all three interfaces (`tests/integration`, 4/4 fresh runs). **Still open for FreeBSD/pfSense** (R-29, G1/G2). | G1/G2 on pfSense |
| A-04 | softflowd can run on LAN at peak load on target hardware without unacceptable drops. | Open | G1 |
| A-05 | `pfctl -vvss` output includes per-state packet and byte counters usable for delta computation. | Open | G5 |
| A-06 | A pf rule with `block` and `state` tracking: existing states are not re-evaluated against new block rules until they expire or are killed. | Assumed; ADR-024 kills states anyway. Still to verify. | Staging T15 |
| A-07 | Package-provided privilege files under `/etc/inc/priv/` are supported for third-party packages. | **Supported by source** (Netgate's Cron and softflowd packages ship `files/etc/inc/priv/*.priv.inc`, ADR-018). Runtime behavior on pfSense unconfirmed. | Staging test T7 (STAGING_PFSENSE.md) |
| A-08 | The project's usage context (personal, academic, internal, commercial) is known. | Closed: non-commercial | Q2 |
| A-09 | A staging pfSense CE 2.9.2 instance is available. | Updated: administrator will build a staging VM (`STAGING_PFSENSE.md`); gates G1–G5 remain blocked until executed. | Q1 |
| A-10 | Target hardware specification (CPU, RAM, disk size, RAM-disk setting) is known. | Open | Q4 |
| A-11 | pfSense CE 2.9.2 PHP 8.5 includes `sqlite3` (or `pdo_sqlite`), `pcntl`/`posix` (optional for signals), `curl`, and `openssl` in base CLI and PHP-FPM. | **Open [ASSUME]** — verify with `php -m` on pfSense 2.9.2. | Staging T1 |
| A-12 | `/var/db/flowguard` is persistent across reboots unless pfSense RAM-disk mode (`system/use_mfs_tmpvar`) is enabled; pfSense periodic RAM-disk backup or `/cf/conf` handling must be checked if RAM-disk mode is used. | **Open [ASSUME]** — verify on staging. | Staging T1/T8 |
| A-13 | `<service>` declaration in `flowguard.xml` + `/usr/local/etc/rc.d/flowguard.sh` cleanly starts, stops, and reports status for a PHP CLI daemon in *Status > Services*. | **Open [ASSUME]** — verify on staging. | Phase 2/3 staging |
| A-14 | Bundled SQLite is >= 3.24 (needed for `ON CONFLICT ... DO NOTHING`). | **Open [ASSUME]** — T1 `php -r 'echo SQLite3::version()["versionString"];'`` | Staging T1 |
| A-15 | The web server process can read the 0600/0700 root-owned WAL database (it runs as root on pfSense). | **Open [ASSUME]** — T14 | Staging |
| A-16 | softflowd sets `input_if` to its 1-based interface position; the captured fixture has 0. | **Open — R-37** | Staging T12 |
| A-17 | The web server user can start a detached background job with `/usr/sbin/daemon -cf /usr/local/bin/php -f ... -- geoip` through `proc_open` (no shell), and it keeps running after the request ends. | **Open [ASSUME]** | Staging T19 |
| A-18 | The firewall's PHP (openssl, CA bundle, DNS) can reach `download.db-ip.com` and `api.abuseipdb.com` over HTTPS and the downloaded file is complete (32 MiB cap not hit). | **Open [ASSUME]** | Staging T19, T20 |
| A-19 | pfSense's bundled SQLite supports `VACUUM INTO` (needs SQLite >= 3.27) on the read-only connection used by the pages, and has room in `/var/db` for the copy. | **Open [ASSUME]** (works in the offline image) | Staging T23 |
| A-20 | The collector can start `flowguard_job.php expire`, which loads pfSense's own PHP include files from the CLI and changes the firewall exactly as the web button does; a block really stops and really resumes. | **Open [ASSUME]** | Staging T22 |
| A-21 | The firewall's PHP can reach `api.telegram.org` over HTTPS (DNS, CA bundle) and Bot API long polling completes inside the collector's tick without holding the UDP collector loop. | **Open [ASSUME]** — Phase 11, not implemented | Staging T26 |

---

## ADR-027 — Phase 11: Telegram reports of inbound abnormal addresses, and a confirmed block from the chat (specified 2026-11-30)

- **Status:** **Accepted** (owner request 2026-11-30) and **implemented in v0.5.0**. Tested offline against canned Bot API replies and a simulated pfSense. Behaviour on a real firewall, including reachability of `api.telegram.org`, is unverified (staging T26). The Phase 7 block manager is still unverified on a real pfSense (T15–T18); a Telegram block uses that same path.
- **Context:** The operator wants a phone report when a public address sends abnormal traffic from the Internet into the LAN, and wants to block that address from Telegram. Phase 8 only watches LAN hosts (`volume_spike`, `destination_fanout`) and never notifies anyone. SAFE-02 and the product rule "a block happens only when an administrator presses Block" stay in force: an alert must not block by itself. NFR-04 stays in force: FlowGuard opens no listening port, so a Telegram webhook is rejected. ADR-024 already decided that only `blocklist.inc` may change the firewall.
- **Decision:**
  1. **Three new signals, Internet → LAN only.** `inbound_burst`, `inbound_host_fanout`, `inbound_port_sweep` (FR-DET-08..10). They count flows that are inbound on a LAN-role interface and whose remote address is a public unicast address. Thresholds are constants, same as Phase 8. Each hit is a `security_alerts` row with that public address in `source_ip`, labelled as a signal. The detector does not import the block manager and does not call the network.
  2. **What "bad traffic" means.** No payload inspection (out of scope since SRS §1.4). Abnormal means a large inbound volume, many LAN hosts, or many destination ports from one public address. The Telegram text says that.
  3. **Opt-in notifier.** A bot token in `/usr/local/etc/flowguard/telegram.token` (0600, atomic write, symlink refused, never in `config.xml`, last 4 characters only on the settings page). Chat ids are settings, not secrets. Disabled until both exist. Outbound HTTPS only, host allowlist `api.telegram.org`, via `netguard.inc`. The collector long-polls `getUpdates` and stores the update offset so a replay does nothing. Polling runs in a short helper, the same pattern as the expiry helper, so the UDP collector loop does not wait on Telegram.
  4. **Report contents.** One message per new inbound alert, 6-hour suppression per rule and address: public IP, rule, severity, bytes in, distinct LAN hosts, distinct ports, top 3 ports, and the sentence that nothing was blocked. No hostnames, no MAC addresses, no raw flows, no token.
  5. **Block and unblock are explicit.** Commands are accepted only from an allowlisted private chat, and only from an allowlisted Telegram user id when that list is non-empty. `/block` (alert id or one public address) stores a single-use code for 5 minutes and replies with a one-line impact summary. `/yes <code>` calls the existing block function. Default duration is 24 hours. A block with no expiry requires the word `permanent` on the `/block` line. `/unblock` uses the same confirmation and the existing unblock function. CIDR blocks and Emergency Disable are refused from Telegram; those stay on the WebGUI.
  6. **Same firewall safety.** The Telegram command path is not a second writer. It calls `blocklist.inc` with the same public-address checks, protected-address refusals, caps, lock, config-first alias update, pf table verification, and audit. Actor is `telegram:<chat id>`. The chat is told `success`, `failed`, `verify_failed`, or the refusal reason. A missing `/yes`, a bad code, a group chat, or a non-allowlisted chat changes nothing.
  7. **Failure.** Telegram down: alerts remain on the Alerts tab. Collector down: no poll and no new report; existing blocks stay until expiry or a WebGUI unblock (fail closed, same as temporary blocks today).
- **Consequences:** The firewall will send public addresses, byte totals, and LAN host *counts* to Telegram when the feature is on. It will not send LAN identities. A stolen phone or a leaked bot token can block public addresses until the token is revoked and the token file is replaced; mitigations are the allowlist, the confirmation code, the 24-hour default, Unblock, and Emergency Disable on the WebGUI. Someone with root can read the token file, as with the AbuseIPDB key. Production use waits on T26. Risks R-54 and R-55.
