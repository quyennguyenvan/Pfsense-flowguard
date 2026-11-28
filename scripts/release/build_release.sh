#!/usr/bin/env bash
# build_release.sh - build a FlowGuard release candidate from a clean, tested tree (TASK-P10).
#
#   scripts/release/build_release.sh            run ALL checks, then build dist/flowguard-staging-<version>.tar.gz,
#                                               dist/SHA256SUMS and dist/RELEASE_NOTES-<version>.md
#   scripts/release/build_release.sh --check    run the checks only (nothing is written to dist/)
#
# Needs Docker (for scripts/pkg_test.sh), a POSIX shell, tar, shasum/sha256sum. Runs on your workstation, never on a
# firewall. It does NOT install anything, upload anything or tag anything: publishing is a manual step in
# docs/RELEASE_CHECKLIST.md.
#
# Checks (any failure stops the build):
#   1. version: Makefile PORTVERSION, docs/DEVELOPMENT_STATUS.md and docs/INSTALLATION.md agree
#   2. the working tree is committed (a warning if git is not available; set ALLOW_DIRTY=1 for a trial build)
#   3. the full offline test suite passes (scripts/pkg_test.sh) - its pass counts go into the release notes
#   4. secret scan: no private key, token or password-looking assignment in the package or scripts
#   5. package hygiene: no macOS ._ files, no .DS_Store, no world-writable file, plist matches the files
#   6. the bundle is rebuilt and its content is verified (all expected files, the tools, no xattr records)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PKG="$ROOT/pfsense-package/pfSense-pkg-flowguard"
CHECK_ONLY=0
TRIAL=0
[ "${1:-}" = "--check" ] && CHECK_ONLY=1
fail() { echo "RELEASE BLOCKED: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

VERSION="$(sed -n 's/^PORTVERSION=[[:space:]]*//p' "$PKG/Makefile" | head -1)"
[ -n "$VERSION" ] || fail "cannot read PORTVERSION from the Makefile"
echo "FlowGuard release candidate $VERSION"

step "1. version consistency"
grep -q "$VERSION" "$ROOT/docs/DEVELOPMENT_STATUS.md" || fail "docs/DEVELOPMENT_STATUS.md does not mention $VERSION"
grep -q "$VERSION" "$ROOT/docs/INSTALLATION.md" || fail "docs/INSTALLATION.md does not mention $VERSION"
if grep -rn "PORTREVISION" "$PKG/Makefile" >/dev/null 2>&1; then echo "note: PORTREVISION is set"; fi
echo "ok"

step "2. working tree"
if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
		if [ "${ALLOW_DIRTY:-0}" = "1" ]; then TRIAL=1; echo "WARNING: uncommitted changes (ALLOW_DIRTY=1): this is a TRIAL build, not a release"
		else fail "uncommitted changes; commit first (or ALLOW_DIRTY=1 for a trial build)"; fi
	else
		echo "clean at $(git -C "$ROOT" rev-parse --short HEAD)"
	fi
else
	echo "WARNING: not a git repository, cannot prove which source this was built from"
fi

step "3. offline test suite"
LOG="$(mktemp)"; trap 'rm -f "$LOG"' EXIT
if ! "$ROOT/scripts/pkg_test.sh" 2>&1 | tee "$LOG"; then fail "the test suite failed"; fi
grep -q "ALL PHP TESTS PASSED" "$LOG" || fail "the test suite did not report ALL PHP TESTS PASSED"
COUNTS="$(sed -n 's/^\([a-z_ ]*\): \([0-9][0-9]*\) passed, 0 failed$/\1|\2/p' "$LOG")"
TOTAL="$(echo "$COUNTS" | awk -F'|' '{s+=$2} END {print s+0}')"
SUITES="$(echo "$COUNTS" | awk -F'|' '{printf "%s%s %s", (NR>1?", ":""), $1, $2}')"
[ "$TOTAL" -gt 0 ] || fail "could not read the test counts"

step "4. secret scan"
# Patterns that must never ship: private keys, long hex/base64 tokens assigned to key/secret/password-like names.
if grep -rIn -E 'BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY|(api[_-]?key|secret|passw(or)?d|token)[A-Za-z_]*[[:space:]]*[=:][[:space:]]*["'\''][A-Za-z0-9+/_-]{20,}["'\'']' \
		"$PKG" "$ROOT/scripts" 2>/dev/null | grep -v -E 'test|example|placeholder|\$' ; then
	fail "something that looks like a secret was found (see above); remove it or, if it is a false positive, make it obviously fake"
fi
echo "ok"

step "5. package hygiene"
if find "$PKG" \( -name '._*' -o -name '.DS_Store' \) | grep -q .; then fail "macOS metadata files in the package"; fi
if find "$PKG" -type f -perm -002 | grep -q .; then fail "a world-writable file in the package"; fi
echo "ok"

if [ "$CHECK_ONLY" -eq 1 ]; then echo; echo "All release checks passed ($TOTAL tests). Nothing was built (--check)."; exit 0; fi

step "6. bundle"
"$ROOT/scripts/staging/make_bundle.sh"
BUNDLE="$ROOT/dist/flowguard-staging-$VERSION.tar.gz"
[ -f "$BUNDLE" ] || fail "the bundle was not written"
LIST="$(mktemp)"; tar -tzf "$BUNDLE" > "$LIST"
for f in flowguard-staging/pfSense-pkg-flowguard/Makefile flowguard-staging/pfsense_snapshot.sh flowguard-staging/burnin_monitor.sh \
	flowguard-staging/burnin_report.php flowguard-staging/tune_thresholds.php; do
	grep -q "^$f\$" "$LIST" || fail "bundle is missing $f"
done
if grep -q '/\._' "$LIST"; then fail "bundle contains ._ files"; fi
# every file in plist must be in the bundle
while read -r p; do
	case "$p" in etc/*) f="flowguard-staging/pfSense-pkg-flowguard/files/$p" ;; *) f="flowguard-staging/pfSense-pkg-flowguard/files/usr/local/$p" ;; esac
	grep -q "^$f\$" "$LIST" || fail "bundle is missing a plist file: $p"
done < <(sed -e '/^@/d' -e '/^%%/d' -e 's#^/##' "$PKG/pkg-plist")
rm -f "$LIST"
echo "ok"

step "7. checksums and release notes"
cd "$ROOT/dist"
if command -v shasum >/dev/null 2>&1; then shasum -a 256 "flowguard-staging-$VERSION.tar.gz" > SHA256SUMS; else sha256sum "flowguard-staging-$VERSION.tar.gz" > SHA256SUMS; fi
COMMIT="unknown (no git commit yet, or not a git repository)"; git -C "$ROOT" rev-parse --short HEAD >/dev/null 2>&1 && COMMIT="$(git -C "$ROOT" rev-parse --short HEAD)"
NOTES="RELEASE_NOTES-$VERSION.md"
cat > "$NOTES" <<EOF
# FlowGuard $VERSION - release candidate$([ "$TRIAL" -eq 1 ] && echo " (TRIAL BUILD: uncommitted changes, NOT a release)")

- Built: $(date -u +%Y-%m-%dT%H:%M:%SZ) from source commit: $COMMIT
- Bundle: flowguard-staging-$VERSION.tar.gz
- SHA-256: $(cut -d' ' -f1 SHA256SUMS)

## What was verified (offline, automated)

$TOTAL checks passed: $SUITES.
Also: PHP lint, XML structure, plist/files agreement, secret scan, package hygiene.

## What was NOT verified by this build

This is a build of the *source*. These need a real pfSense CE 2.9.2 staging machine (docs/STAGING_PFSENSE.md):

- the install/uninstall hooks, the dashboard widget and the menu on the real GUI;
- softflowd -> flowguardd on the real firewall, interface mapping, multi-WAN;
- block/unblock on the real pf (aliases, floating rules, state killing), temporary-block expiry;
- RDAP, DB-IP (GeoIP) and AbuseIPDB reachability from the firewall;
- the 24-hour burn-in (scripts/staging/burnin_monitor.sh) and the threshold tuning on real traffic.

Fill in the table in docs/RELEASE_CHECKLIST.md with the staging results before calling this a release.

## Data attribution

IP geolocation: IP Geolocation by DB-IP (https://db-ip.com), licensed CC BY 4.0. Downloaded only when an administrator presses the button.
EOF
echo "wrote dist/SHA256SUMS and dist/$NOTES"
cat SHA256SUMS
echo
echo "Next: docs/RELEASE_CHECKLIST.md (staging run, sign-off, publish). Nothing was uploaded or tagged."
