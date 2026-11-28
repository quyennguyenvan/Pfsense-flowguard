#!/bin/sh
# Build (and optionally install) the FlowGuard package ON THE STAGING pfSense.
# UNVERIFIED: written from the pkg(8) manual and Netgate's package layout; never
# run on pfSense. Expect to iterate; report any error text verbatim.
#
# NEVER run this on your production firewall (Rule 14). Staging VM only.
#
#   pfsense_build_pkg.sh build   [PKG_SOURCE_DIR] [OUT_DIR]   build the .pkg only
#   pfsense_build_pkg.sh install [PKG_SOURCE_DIR] [OUT_DIR]   build, then pkg add
#   pfsense_build_pkg.sh remove                               pkg delete
#
# PKG_SOURCE_DIR defaults to ./pfSense-pkg-flowguard (the directory containing
# Makefile, pkg-plist and files/). Output defaults to /root/flowguard-staging/out.
set -eu
NAME="pfSense-pkg-flowguard"
cmd="${1:-}"
SRC="${2:-./pfSense-pkg-flowguard}"
OUT="${3:-/root/flowguard-staging/out}"

[ "$(id -u)" -eq 0 ] || { echo "run as root on the staging pfSense" >&2; exit 1; }

case "$cmd" in
remove)
	pkg delete -y "$NAME"
	exit 0
	;;
build|install) ;;
*) echo "usage: $0 build|install|remove [SRC] [OUT]" >&2; exit 2 ;;
esac

[ -f "$SRC/Makefile" ] && [ -d "$SRC/files" ] || { echo "not a package source dir: $SRC" >&2; exit 1; }
VERSION="$(sed -n 's/^PORTVERSION=[[:space:]]*//p' "$SRC/Makefile" | head -1)"
[ -n "$VERSION" ] || { echo "cannot read PORTVERSION" >&2; exit 1; }

STAGE="$(mktemp -d /tmp/fgstage.XXXXXX)"
META="$(mktemp -d /tmp/fgmeta.XXXXXX)"
trap 'rm -rf "$STAGE" "$META"' EXIT
mkdir -p "$OUT"

# 1. stage the files exactly where they will live on the firewall
mkdir -p "$STAGE/usr/local" "$STAGE/etc"
cp -R "$SRC/files/usr/local/." "$STAGE/usr/local/"
cp -R "$SRC/files/etc/." "$STAGE/etc/"
for f in "$STAGE/usr/local/pkg/flowguard.xml" "$STAGE/usr/local/share/pfSense-pkg-flowguard/info.xml"; do
	sed -i '' -e "s|%%PKGVERSION%%|$VERSION|" "$f" 2>/dev/null || sed -i -e "s|%%PKGVERSION%%|$VERSION|" "$f"
done
find "$STAGE" -type f -exec chmod 0644 {} \;
find "$STAGE" -type d -exec chmod 0755 {} \;
chown -R root:wheel "$STAGE" 2>/dev/null || chown -R root:root "$STAGE"

# 2. plist: every staged file, absolute paths as installed (generated from the
#    staged tree so it can never drift from the files), plus our own directories.
( cd "$STAGE" && find . -type f | sed 's|^\.||' | sort ) > "$META/plist"
cat >> "$META/plist" <<EOF
@dir /usr/local/pkg/flowguard
@dir /usr/local/www/packages/flowguard
EOF

# 3. manifest (JSON is valid UCL). Install/deinstall hooks call pfSense's package
#    registration exactly as Netgate's pkg-install.in / pkg-deinstall.in do.
cat > "$META/+MANIFEST" <<EOF
{
  "name": "$NAME",
  "origin": "net-mgmt/$NAME",
  "version": "$VERSION",
  "comment": "pfSense package FlowGuard (all-in-one network flow analytics)",
  "maintainer": "flowguard@localhost.invalid",
  "www": "https://localhost.invalid/flowguard",
  "prefix": "/usr/local",
  "desc": "FlowGuard: receives NetFlow/IPFIX from softflowd on 127.0.0.1, stores conversations in SQLite on the firewall, adds Services > FlowGuard pages and a dashboard widget. Cannot change firewall rules.",
  "scripts": {
    "post-install": "/usr/local/bin/php -f /etc/rc.packages $NAME POST-INSTALL",
    "pre-deinstall": "/usr/local/bin/php -f /etc/rc.packages $NAME PRE-DEINSTALL",
    "post-deinstall": "/usr/local/bin/php -f /etc/rc.packages $NAME POST-DEINSTALL"
  }
}
EOF

echo "== pkg create ($NAME $VERSION)"
pkg create -M "$META/+MANIFEST" -r "$STAGE" -p "$META/plist" -o "$OUT"
PKGFILE="$(ls -1t "$OUT"/"$NAME"-*.pkg | head -1)"
echo "built: $PKGFILE"
pkg info -F "$PKGFILE" | head -12

if [ "$cmd" = "install" ]; then
	echo "== pkg add"
	pkg add "$PKGFILE"
	echo "installed. Open Services > FlowGuard in the web GUI (see docs/INSTALLATION.md)."
fi
