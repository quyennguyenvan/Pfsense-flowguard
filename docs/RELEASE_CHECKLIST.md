# FlowGuard — Release Checklist

Last updated: 2026-11-28 (for v0.4.1). A release is **not** "the tests are green". The offline tests prove the logic; only a real pfSense proves the package. Nothing below is done by `build_release.sh`: it builds a *release candidate* and refuses to build if the offline checks fail. The staging evidence and the sign-off are yours.

Rules this checklist enforces: Rule 14/15 (staging first, never test on production), Rule 17/18 (official sources), honest labelling of what was not verified.

## A. Automated (run `scripts/release/build_release.sh`)

| # | Check | Done by |
|---|---|---|
| A1 | Version agrees in Makefile, `DEVELOPMENT_STATUS.md`, `INSTALLATION.md` | script |
| A2 | Working tree committed (or an explicit trial build) | script |
| A3 | Full offline suite (`scripts/pkg_test.sh`): PHP lint, XML, plist-vs-files, all suites, live daemon | script |
| A4 | Secret scan of the package and scripts | script |
| A5 | Package hygiene (no `._` / `.DS_Store`, nothing world-writable) | script |
| A6 | Bundle content verified (plist files, staging and burn-in tools), SHA-256 written, release notes generated | script |

`scripts/release/build_release.sh --check` runs A1-A5 only.

## B. Staging evidence (you, on a disposable pfSense CE 2.9.2; see `STAGING_PFSENSE.md`)

Mark each row with date, result and where the evidence is. A row that is not PASS blocks the release unless you write down why it is acceptable.

| Test | What it proves | Result | Date | Evidence |
|---|---|---|---|---|
| T1 | PHP extensions, SQLite version (A-11, A-14) | | | |
| T2, T3 | install, service registration, no core file changed | | | |
| T4, T12 | flows arrive; interface-index attribution on multi-WAN | | | |
| T5 | widget, CSRF, privileges | | | |
| T6 | disk cap | | | |
| T7, T25 | upgrade (0.3.0 to 0.4.1), uninstall, revert | | | |
| T13, T14 | host names, service integration, reboot | | | |
| T15 | block / unblock on real pf (alias, rules, states, reboot, Emergency Disable, privilege) | | | |
| T16 | RDAP from the firewall | | | |
| T17, T18 | admin path unaffected; 50 / 200 blocks | | | |
| T19 | GeoIP download and lookup; background job via `daemon(8)` | | | |
| T20 | AbuseIPDB key and checks | | | |
| T21 | network block | | | |
| T22 | temporary block and expiry | | | |
| T23 | database copy and administration privilege | | | |
| T24 | **24 h burn-in PASS** (`report.txt`) and threshold tuning | | | |

## C. Decisions and housekeeping (you)

- [ ] Licence of the package chosen and recorded (TASK-P3-05); `DEPENDENCIES.md` updated; DB-IP attribution kept.
- [ ] Any failed or surprising staging step has a bug entry or a documented limitation in `DEVELOPMENT_STATUS.md`.
- [ ] Detection thresholds reviewed with `tune_thresholds.php`; chosen values recorded in `OPERATIONS.md` (they live in `detection.inc`).
- [ ] The v0.1.0 skeleton is gone from production (TASK-P3-06) and a `config.xml` backup is stored off the box.
- [ ] `ROLLBACK.md` rehearsed once on staging: Level 1, Level 2 (Emergency Disable), Level 3.
- [ ] Release notes (`dist/RELEASE_NOTES-<version>.md`) edited: the "NOT verified" section updated to what is still true.

## D. Publish (manual; nothing automated does this)

1. Commit, tag `v<version>` only after B and C are complete.
2. Keep `dist/flowguard-staging-<version>.tar.gz`, `dist/SHA256SUMS` and the release notes together; verify the checksum after every copy (`shasum -a 256 -c SHA256SUMS`).
3. Production install follows `INSTALLATION.md` section 3, preceded by a `config.xml` backup. Production is your risk decision; the first production install should be at a quiet time with console access.
4. After install: leave the burn-in monitor running for the first 24 hours on production if you accept the (small) extra load; keep the first week's `burnin.csv`.

## E. What a PASS of this checklist still does not promise

- It does not prove FlowGuard is free of bugs on traffic or hardware you did not test.
- GeoIP and reputation are signals, not facts. Blocking is a human decision with real consequences.
- The block manager has been exercised against a simulation until T15, T21 and T22 say otherwise.
