# FlowGuard

**Network-flow intelligence for pfSense CE.** FlowGuard runs entirely on the firewall as a
native pfSense package. Netgate's `softflowd` exports flows to the local collector, and FlowGuard
stores conversations in a SQLite database on the box and shows them in the pfSense web interface.
There is no external server.

> **Status: pre-release (v0.5.0).** The logic is covered by about 1,500 automated offline checks
> (PHP 8.3, no network). The package has been installed on a pfSense CE 2.9.2 firewall by its
> maintainer. The full on-device test matrix in [docs/STAGING_PFSENSE.md](docs/STAGING_PFSENSE.md) and the
> 24-hour burn-in in [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) are not yet complete.
> Read the "not verified" notes before you rely on it.

## What it does

- Collects NetFlow v9 / IPFIX from `softflowd` on `127.0.0.1` (loopback only, no network port).
- Attributes traffic to LAN and WAN interfaces; per-host and per-destination totals; hourly and daily roll-ups.
- Pages: Dashboard, Flows (filter, sort, CSV export), Hosts, Destinations, Blocked, Alerts, Audit, Status, Intelligence.
- Dashboard widget.
- Two anomaly signals (volume spike, fan-out). They are signals to investigate, never automatic actions.
- Owner and country look-up through RDAP, on demand.
- Optional GeoIP country (DB-IP Lite), downloaded only when an administrator asks.
- Optional reputation check (AbuseIPDB), on demand, with the administrator's own API key.
- Optional blocking of single public addresses or networks, with temporary durations, an impact preview,
  an audit log and Emergency Disable.

## Telegram (v0.5.0, opt-in)

- Report a public address that sends abnormal traffic from the Internet into the LAN
  (large inbound volume, many LAN hosts, or many destination ports). The message states that nothing was blocked.
- From an allowlisted private chat, block that one address after `/yes`. The default block lasts 24 hours
  and uses the same firewall path as the Block button. Alerts never block by themselves.
- The bot token is a root-only file, not part of the firewall configuration. Turn it on under
  *Services > FlowGuard > Settings*. Press Save, then **Send test message**, to confirm
  the chat receives "FlowGuard test: Telegram is connected." It has not been tried on a real pfSense yet (staging T26).

## What it never does

- It does not change NAT, DHCP, DNS, gateways, or the softflowd configuration.
- It does not block anything on its own. A block happens only when an administrator presses Block, or confirms `/yes` in an allowlisted Telegram chat.
- It does not send flow data anywhere. Look-ups send only the single public address being checked.

## Requirements

- pfSense CE 2.9.2 (amd64), with Netgate's official `softflowd` package.
- PHP with `sqlite3` (checked by a step in the install guide).
- Roughly 2 GB free on `/var/db` for the default 500 MB database cap.

## Install

See [docs/INSTALLATION.md](docs/INSTALLATION.md). Before you start, back up your configuration
(*Diagnostics > Backup & Restore*) and read the blocking section. Uninstalling keeps your database and
any key file you stored; the install guide lists what stays behind.

## Blocking firewall rules: read first

Blocking changes the live firewall. FlowGuard creates an alias and two floating rules, and reloads the
packet filter. It protects your own addresses, interfaces, gateways and DNS servers, and it refuses private
and reserved ranges. Still, a wrong block can cut a service you need. Test it on a non-production
firewall first. Emergency Disable (*Services > FlowGuard > Blocked*) removes all FlowGuard rules.

## Data and attribution

- IP country data: *IP Geolocation by DB-IP* (https://db-ip.com), CC BY 4.0. See [NOTICE](NOTICE).
- Reputation data: AbuseIPDB (https://www.abuseipdb.com). Its terms apply to your account.

## Development

```sh
scripts/pkg_test.sh                 # full offline suite in a throwaway php:8.3-cli Docker container
scripts/dev/pkg_test_only.sh tools  # a single suite
scripts/staging/make_bundle.sh      # the installable bundle -> dist/
```

Layout:

| Path | Contents |
|---|---|
| `pfsense-package/pfSense-pkg-flowguard/` | the package (PHP, rc script, pages, widget, privileges) |
| `tests/php/` | the offline test suites and stubs of pfSense functions |
| `tests/fixtures/` | real softflowd captures and the expected results |
| `scripts/staging/` | bundle, install, snapshot/diff, burn-in monitor and report, threshold tuning |
| `scripts/release/` | release-candidate build and checks |
| `docs/` | architecture decisions, security, installation, operations, rollback, staging test plan |
| `spike/` | the early offline measurements (pcap generator and ground truth) |

The design history (including earlier architecture decisions that were later superseded) is in
[docs/ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md).

## Contributing

Issues and pull requests are welcome. Please keep changes small, include a test, and run
`scripts/pkg_test.sh` before you open a pull request. Security problems: please do not open a public
issue for them; see the contact in the repository description once it is published.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
