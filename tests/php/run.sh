#!/bin/sh
# Runs INSIDE a throwaway php:8.3-cli container as root (see scripts/pkg_test.sh).
# Never run this on a real firewall or workstation: it writes /usr/local/pkg,
# /usr/local/etc/flowguard, /var/db/flowguard and starts a test daemon.
set -eu
REPO="${REPO:-/w}"
PKG="$REPO/pfsense-package/pfSense-pkg-flowguard/files"
T=/tmp/fgtest
rm -rf "$T"; mkdir -p "$T"

echo "== simulate package file layout (copy into the container's /usr/local)"
mkdir -p /usr/local/pkg /usr/local/etc /usr/local/libexec /usr/local/www /var/db /var/run
cp "$PKG"/usr/local/pkg/*.inc /usr/local/pkg/
rm -rf /usr/local/pkg/flowguard; cp -R "$PKG"/usr/local/pkg/flowguard /usr/local/pkg/
cp "$PKG"/usr/local/libexec/*.php /usr/local/libexec/
rm -rf /usr/local/www/packages /usr/local/www/widgets
mkdir -p /usr/local/www/packages /usr/local/www/widgets
cp -R "$PKG"/usr/local/www/packages/flowguard /usr/local/www/packages/
cp -R "$PKG"/usr/local/www/widgets/. /usr/local/www/widgets/

if [ -n "${FG_ONLY:-}" ]; then	# developer shortcut: run only the named suites (no lint/plist checks)
	rc=0
	for t in $FG_ONLY; do
		echo "== $t tests"
		php -d include_path=".:$REPO/tests/php/stubs" "$REPO/tests/php/${t}_test.php" || rc=1
	done
	exit $rc
fi

echo "== php lint (PHP $(php -r 'echo PHP_VERSION;'))"
find "$PKG" -name '*.php' -o -name '*.inc' | sort | while read -r f; do
	php -l "$f" >/dev/null || { echo "LINT FAILED: $f"; exit 1; }
done
echo "ok"

echo "== XML well-formedness and structure"
php -r '
foreach (["usr/local/pkg/flowguard.xml","usr/local/share/pfSense-pkg-flowguard/info.xml"] as $f) {
  $d = new DOMDocument();
  libxml_use_internal_errors(true);
  if (!$d->load("'"$PKG"'/$f", LIBXML_NONET)) { echo "XML ERROR in $f\n"; foreach (libxml_get_errors() as $e) echo trim($e->message),"\n"; exit(1); }
  echo "ok $f\n";
}
$d = new DOMDocument(); $d->load("'"$PKG"'/usr/local/pkg/flowguard.xml", LIBXML_NONET);
$x = new DOMXPath($d);
foreach (["/packagegui/name","/packagegui/menu/section","/packagegui/include_file","/packagegui/service/name","/packagegui/service/rcfile","/packagegui/service/custom_php_service_status_command","/packagegui/custom_php_install_command","/packagegui/custom_php_deinstall_command","/packagegui/custom_php_validation_command","/packagegui/custom_php_resync_config_command","/packagegui/custom_php_after_head_command"] as $q) {
  if ($x->query($q)->length !== 1) { echo "MISSING $q\n"; exit(1); }
}
$names = []; foreach ($x->query("/packagegui/fields/field/fieldname") as $n) $names[] = $n->textContent;
$want = ["enable","listen_port","lan_interfaces","wan_interfaces","extra_lan_networks","raw_days","hourly_days","daily_days","max_db_mb","telegram_chat_ids","telegram_user_ids","telegram_bot_token","telegram_remove_token","telegram_send_test"];
if ($names !== $want) { echo "FIELDS differ: ".implode(",",$names)."\n"; exit(1); }
echo "ok fields: ".implode(",", $names)."\n";
$st = $x->query("/packagegui/service/custom_php_service_status_command")->item(0)->textContent;
token_get_all("<?php \$rc=" . $st . ";", TOKEN_PARSE);
echo "ok status command parses\n";
'

echo "== plist and files agree in both directions"
sed -e '/^@/d' -e '/^%%/d' -e 's#^/##' "$REPO/pfsense-package/pfSense-pkg-flowguard/pkg-plist" | sort > "$T/plist.files"
while read -r p; do
	case "$p" in
		etc/*) f="$PKG/$p" ;;
		*) f="$PKG/usr/local/$p" ;;
	esac
	[ -f "$f" ] || { echo "plist entry without file: $p"; exit 1; }
done < "$T/plist.files"
( cd "$PKG" && find . -type f ! -name 'pkg-*.in' ! -name .DS_Store | sed 's#^\./##' | sed -e 's#^usr/local/share/pfSense-pkg-flowguard/#%%DATADIR%%/#' -e 's#^usr/local/##' -e 's#^etc/#etc/#' | sed -e '/^%%DATADIR%%/d' | sort ) > "$T/disk.files"
sed -e 's#^etc/#etc/#' "$T/plist.files" | grep -v '^%%' | sort > "$T/plist.sorted"
if ! diff "$T/plist.sorted" "$T/disk.files" >/dev/null; then echo "plist and package files differ:"; diff "$T/plist.sorted" "$T/disk.files" || true; exit 1; fi
echo "ok ($(wc -l < "$T/plist.sorted") files)"

rc=0
for t in engine storage glue intelligence reputation firewall daemon pages tools telegram; do
	echo "== $t tests"
	php -d include_path=".:$REPO/tests/php/stubs" "$REPO/tests/php/${t}_test.php" || rc=1
done
echo "== live daemon test (real UDP socket, real process)"
php -d include_path=".:$REPO/tests/php/stubs" "$REPO/tests/php/live_daemon_test.php" || rc=1

[ $rc -eq 0 ] && echo "ALL PHP TESTS PASSED" || echo "PHP TESTS FAILED"
exit $rc
