# FlowGuard — Dependency and License Register (All-in-One pfSense Edition)

Maintained per master prompt Rule 16 (no undocumented dependencies).
**FlowGuard itself is licensed Apache-2.0** (decided 2026-11-28; see `LICENSE`, `NOTICE`). Earlier notes on a non-commercial usage context (ADR-013) concern the third-party free tiers listed below, which keep their own terms. Last updated: 2026-11-28 (package v0.4.1, ADR-021..025).

---

## 1. Runtime Dependencies on pfSense CE 2.9.2

FlowGuard bundles **zero third-party runtime libraries** inside the package (GeoIP uses a small SQLite file built from DB-IP's CSV, so no `.mmdb` reader is needed). It uses only components shipped by pfSense CE 2.9.2 and Netgate's official package repository:

| Component | Provided By | License | Verification Status |
|---|---|---|---|
| pfSense CE 2.9.2 PHP framework (`guiconfig.inc`, `config.lib.inc`, `filter.inc`, `service-utils.inc`, `util.inc`, `head.inc`, `foot.inc`) | pfSense base OS | Apache-2.0 | **[DOC][SRC][OBS]** |
| PHP 8.5.13 (`php` CLI + `php-fpm`) | pfSense base OS | PHP-3.01 | **[DOC][OBS]** |
| PHP `sqlite3` / `pdo_sqlite` + SQLite 3 library | pfSense base OS | PHP-3.01 / Public Domain (SQLite) | **[ASSUME — A-11: verify `php -m` on 2.9.2 staging]** |
| PHP `curl`, `openssl`, `json`, `filter`, core `udp://` streams | pfSense base OS | PHP-3.01 / MIT (curl) / Apache-2.0 (OpenSSL 3.5.7) | OpenSSL 3.5.7 **[OBS]**; PHP extension list **[ASSUME — A-11]** |
| `pfSense-pkg-softflowd` (`softflowd` 1.0.0_1) | Official Netgate CE pkg repo | Apache-2.0 (wrapper) + BSD-2-Clause (`softflowd`) | `COPYING` verified in `softflowd` source; pkg index verified **[PKG]** |
| Netgate `pfSense-pkg-Cron` & `pfSense-pkg-softflowd` sources | Reference only (no code copied) | Apache-2.0 | Read from `pfsense/FreeBSD-ports` 2026-11-27 |

The FlowGuard package's own license remains **undecided by owner** (TASK-P3-05).

---

## 2. Offline Development & Test Dependencies (Developer Workstation Only — Never Installed on pfSense)

| Component | Version | License | Purpose |
|---|---|---|---|
| `php:8.3-cli` / `php:8.4-cli` Docker images | PHP 8.3.37 / 8.4.28 (with `sqlite3`, `pdo_sqlite`, `curl`, `openssl`) | PHP-3.01 + Debian packages | Hermetic offline unit, SQLite, security, and glue tests (`scripts/pkg_test.sh`) |
| `tests/php/lib.php` | Project code | Project license | Zero-dependency PHP test runner |
| `spike/offline/` & `tests/fixtures/` | `softflowd` 1.1.0 captures + pcap truth | Project test data | Exact byte-accounting ground-truth fixtures |

---

## 3. External Data / API Services (Phase 6, on demand only: nothing is contacted until an administrator presses a button)

| Service / Dataset | License / Terms | Status |
|---|---|---|
| IANA RDAP Bootstrap + RIR RDAP servers | Public HTTPS service | **Built (v0.3.0)**; sends one public address to the responsible registry per look-up |
| **DB-IP Lite "IP to Country"** (`https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz`) | **CC BY 4.0**: attribution required ("IP Geolocation by DB-IP", shown on every page that displays the country); free, no account; commercial use allowed with attribution. Terms and format verified from db-ip.com/db/download/ip-to-country-lite on 2026-11-28 | **Built (v0.4.0)**. Downloaded only when an administrator presses *Update GeoIP database*; look-ups are local. Replaces the earlier plan for MaxMind GeoLite2 (account and EULA required) |
| **AbuseIPDB API v2** `check` endpoint | Free tier: 1,000 checks/day, non-commercial/personal use; needs the user's own account and API key; the user must follow AbuseIPDB's terms. Request/response fields verified from docs.abuseipdb.com on 2026-11-28 | **Built (v0.4.0)**; on demand, one public address per request, key in a root-only file. FlowGuard stops at 900/day |
| VirusTotal API | Non-commercial free-tier terms | Not built; no plan |

---

## 4. Retired Dependencies (Revision 1.0 External Server — Superseded by ADR-021)

The following dependencies belonged to the retired external Linux analytics stack (its code is no longer part of this repository):
- ClickHouse Server (`24.8`), `clickhouse-connect`, FastAPI, Uvicorn, Starlette, Pydantic, `python:3.12-slim` runtime containers.
- They are **no longer part of the target architecture** and will be removed once the PHP collector/SQLite port in Phase 2 passes parity against `tests/fixtures/`.
