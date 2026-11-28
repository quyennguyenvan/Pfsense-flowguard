#!/bin/sh
# Core-file snapshot and diff for the Phase 3 exit criterion "installation does
# not modify pfSense core files" (master prompt Phase 3, ADR-007).
#
# RUN ON THE STAGING pfSense ONLY (as root, from the shell). It only READS files
# and writes under /root/flowguard-staging/. POSIX sh; also runs on Linux for tests.
#
#   pfsense_snapshot.sh take LABEL        hash every file in the system directories
#   pfsense_snapshot.sh diff BEFORE AFTER list added / removed / changed files
#
# `diff` exits 0 only if every difference is under a FlowGuard path. Anything
# else is printed as UNEXPECTED and exits 1. It is YOUR job to decide whether an
# UNEXPECTED line is generated runtime noise (e.g. /etc/resolv.conf) or a real
# core modification; the script hides nothing except FlowGuard's own paths.
set -eu
OUT="${FG_SNAP_DIR:-/root/flowguard-staging}"
# Directories that hold pfSense/FreeBSD code and package files. /conf (the config
# itself), /var, /tmp and /root are deliberately NOT scanned.
DIRS="${FG_SNAP_DIRS:-/etc /usr/local/pkg /usr/local/www /usr/local/etc /usr/local/share /usr/local/bin /usr/local/sbin /usr/local/lib /usr/local/libexec /usr/bin /usr/sbin /bin /sbin /usr/lib /usr/libexec}"

hasher() {
	if command -v sha256 >/dev/null 2>&1; then
		sha256 -r "$@" # FreeBSD: "<hash> <file>"
	else
		sha256sum "$@"
	fi
}

# FG_PATH_PREFIX exists only so the tests can run against a fake root.
is_ours() {
	set -- "${1#"${FG_PATH_PREFIX:-}"}"
	case "$1" in
		/usr/local/pkg/flowguard*|/usr/local/www/packages/flowguard/*|/usr/local/www/packages/flowguard|\
		/etc/inc/priv/flowguard.priv.inc|/usr/local/share/pfSense-pkg-flowguard/*|/usr/local/share/pfSense-pkg-flowguard|\
		/usr/local/etc/flowguard|/usr/local/etc/flowguard/*) return 0 ;;
	esac
	return 1
}

case "${1:-}" in
take)
	label="${2:?usage: take LABEL}"
	case "$label" in *[!A-Za-z0-9._-]*) echo "bad label" >&2; exit 2;; esac
	mkdir -p "$OUT"
	f="$OUT/$label.sha"
	: > "$f"
	for d in $DIRS; do
		[ -d "$d" ] || continue
		# regular files only; -xdev stays on one filesystem
		# xargs -r: do not run the hasher on empty input (GNU would hash stdin);
		# FreeBSD xargs accepts -r for compatibility and never runs on empty input.
		find "$d" -xdev -type f -print0 2>/dev/null | xargs -r -0 -n 200 sh -c '
			if command -v sha256 >/dev/null 2>&1; then sha256 -r "$@"; else sha256sum "$@"; fi' _ 2>/dev/null >> "$f" || true
	done
	# normalize to "<path> <hash>" sorted by path so diff is stable
	awk '{ h=$1; $1=""; sub(/^ +/, ""); sub(/^\*/, ""); print $0 "\t" h }' "$f" | LC_ALL=C sort > "$f.tmp"
	mv "$f.tmp" "$f"
	echo "snapshot $label: $(wc -l < "$f" | tr -d ' ') files -> $f"
	;;
diff)
	a="$OUT/${2:?usage: diff BEFORE AFTER}.sha"
	b="$OUT/${3:?usage: diff BEFORE AFTER}.sha"
	[ -f "$a" ] && [ -f "$b" ] || { echo "snapshot file missing" >&2; exit 2; }
	tmp="$(mktemp)"
	# join on path (field 1): added = only in B, removed = only in A, changed = hash differs
	awk -F'\t' 'NR==FNR { a[$1]=$2; next } { if (!($1 in a)) print "ADDED\t" $1; else if (a[$1] != $2) print "CHANGED\t" $1; seen[$1]=1 }
		END { for (p in a) if (!(p in seen)) print "REMOVED\t" p }' "$a" "$b" | LC_ALL=C sort -k2 > "$tmp"
	unexpected=0
	while IFS="$(printf '\t')" read -r kind path; do
		if is_ours "$path"; then
			echo "ours       $kind $path"
		else
			echo "UNEXPECTED $kind $path"
			unexpected=$((unexpected + 1))
		fi
	done < "$tmp"
	rm -f "$tmp"
	echo "---"
	echo "UNEXPECTED differences: $unexpected"
	[ "$unexpected" -eq 0 ]
	;;
*)
	echo "usage: $0 take LABEL | diff BEFORE AFTER" >&2
	exit 2
	;;
esac
