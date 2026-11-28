#!/usr/bin/env bash
# Create a tarball to copy to the STAGING pfSense (scp). Contains only the
# package source and the staging helper scripts. No secrets, no analytics code.
#   scripts/staging/make_bundle.sh            -> dist/flowguard-staging-<version>.tar.gz
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="$(sed -n 's/^PORTVERSION=[[:space:]]*//p' "$ROOT/pfsense-package/pfSense-pkg-flowguard/Makefile" | head -1)"
mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/flowguard-staging-$VERSION.tar.gz"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/flowguard-staging"
cp -R "$ROOT/pfsense-package/pfSense-pkg-flowguard" "$tmp/flowguard-staging/"
cp "$ROOT/scripts/staging/pfsense_snapshot.sh" "$ROOT/scripts/staging/pfsense_build_pkg.sh" "$tmp/flowguard-staging/"
# burn-in and tuning tools (run by the operator on the staging pfSense, read-only)
cp "$ROOT/scripts/staging/burnin_monitor.sh" "$ROOT/scripts/staging/burnin_probe.php" "$ROOT/scripts/staging/burnin_report.php" \
   "$ROOT/scripts/staging/tune_thresholds.php" "$tmp/flowguard-staging/"
chmod +x "$tmp/flowguard-staging/"*.sh
# macOS tar adds extended-attribute files (._*) and pax xattr records
# (LIBARCHIVE.xattr.com.apple.*) that confuse FreeBSD and fail to extract on macOS.
# Disable both; --no-xattrs is supported by bsdtar (macOS) and GNU tar ignores it
# only if absent, so fail loudly if this tar does not support it.
if ! tar --no-xattrs -cf /dev/null -T /dev/null 2>/dev/null; then
  echo "error: this tar does not support --no-xattrs; use bsdtar (macOS) or GNU tar >= 1.27" >&2
  exit 1
fi
COPYFILE_DISABLE=1 tar --no-xattrs -C "$tmp" -czf "$OUT" flowguard-staging
if gzip -dc "$OUT" | strings | grep -q 'LIBARCHIVE.xattr\|com\.apple'; then
  echo "error: bundle still contains macOS extended attributes" >&2
  exit 1
fi
echo "wrote $OUT"
( cd "$ROOT/dist" && shasum -a 256 "$(basename "$OUT")" )
