#!/bin/sh
# burnin_monitor.sh - sample FlowGuard's resource use and health once a minute for a burn-in run
# (TASK-P9, docs/STAGING_PFSENSE.md "Burn-in"). Run it ON THE STAGING pfSense as root, ideally for 24 hours:
#
#   sh burnin_monitor.sh                 # 1440 minutes, every 60 s, output in /root/flowguard-burnin
#   sh burnin_monitor.sh -d 60 -i 30     # a one-hour trial, every 30 s
#   sh burnin_monitor.sh -o /root/run2
#
# It only READS: ps, df, sysctl, the pid file, and the FlowGuard database (read-only, via burnin_probe.php).
# It changes nothing on the firewall and sends nothing anywhere. Press Ctrl-C (or send TERM) to stop early;
# the report is still produced. Start it inside `tmux`/`screen` or with `nohup sh burnin_monitor.sh &`.
#
# Output: <outdir>/burnin.csv (one line per sample), <outdir>/events.log, and at the end the verdict from
# burnin_report.php (PASS / PASS with warnings / FAIL) in <outdir>/report.txt.
#
# POSIX sh (FreeBSD /bin/sh). Test overrides (not for normal use): FG_PID_FILE, FG_DB, FG_PHP, FG_DISK_PATH.
set -u

DURATION_MIN=1440
INTERVAL=60
OUT=/root/flowguard-burnin
while getopts "d:i:o:h" opt; do
	case "$opt" in
		d) DURATION_MIN="$OPTARG" ;;
		i) INTERVAL="$OPTARG" ;;
		o) OUT="$OPTARG" ;;
		*) sed -n '2,17p' "$0"; exit 2 ;;
	esac
done
case "$DURATION_MIN$INTERVAL" in *[!0-9]*|'') echo "error: -d and -i must be whole numbers" >&2; exit 2 ;; esac
[ "$INTERVAL" -ge 5 ] || { echo "error: interval must be at least 5 seconds" >&2; exit 2; }
[ "$DURATION_MIN" -ge 1 ] || { echo "error: duration must be at least 1 minute" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
PID_FILE="${FG_PID_FILE:-/var/run/flowguardd.pid}"
DB="${FG_DB:-/var/db/flowguard/flowguard.db}"
PHP="${FG_PHP:-/usr/local/bin/php}"
DISK_PATH="${FG_DISK_PATH:-/var/db}"

mkdir -p "$OUT" || { echo "error: cannot create $OUT" >&2; exit 2; }
chmod 700 "$OUT" 2>/dev/null
CSV="$OUT/burnin.csv"
EVENTS="$OUT/events.log"
if [ -e "$CSV" ]; then
	echo "error: $CSV already exists; use another -o directory (a burn-in run is never appended to)" >&2
	exit 2
fi
echo "epoch,time_utc,pid,rss_kb,cpu_pct,load1,db_bytes,wal_bytes,disk_free_kb,collector_status,rows_written,write_errors,rows_dropped_paused,pending_legs,memory_bytes,storage_paused,datagrams,health_age_s" > "$CSV"

now_utc() { date -u +%Y-%m-%dT%H:%M:%SZ; }
log_event() { echo "$(now_utc) $*" >> "$EVENTS"; }
file_size() { if [ -f "$1" ]; then wc -c < "$1" | tr -d ' '; else echo 0; fi; }
load1() {
	if [ -r /proc/loadavg ]; then cut -d' ' -f1 /proc/loadavg; return; fi
	sysctl -n vm.loadavg 2>/dev/null | tr -d '{}' | awk '{print $1}'
}

STOP=0
trap 'STOP=1' INT TERM
log_event "start: duration ${DURATION_MIN} min, interval ${INTERVAL} s, db $DB"

END=$(( $(date +%s) + DURATION_MIN * 60 ))
LAST_PID=""
SAMPLES=0
while [ "$STOP" -eq 0 ] && [ "$(date +%s)" -lt "$END" ]; do
	EPOCH=$(date +%s)
	PID=""
	[ -r "$PID_FILE" ] && PID=$(tr -dc '0-9' < "$PID_FILE")
	RSS=NA; CPU=NA
	if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
		set -- $(ps -o rss= -o %cpu= -p "$PID" 2>/dev/null)
		RSS="${1:-NA}"; CPU="${2:-NA}"
	else
		[ -n "$PID" ] && log_event "daemon pid $PID is not running"
		PID=""
	fi
	if [ -n "$PID" ] && [ -n "$LAST_PID" ] && [ "$PID" != "$LAST_PID" ]; then
		log_event "daemon restarted: pid $LAST_PID -> $PID"
	fi
	[ -n "$PID" ] && LAST_PID="$PID"
	DBB=$(file_size "$DB"); WALB=$(file_size "$DB-wal")
	FREE=$(df -k "$DISK_PATH" 2>/dev/null | awk 'NR==2 {print $4}')
	HEALTH=$("$PHP" -f "$HERE/burnin_probe.php" -- "$DB" 2>/dev/null || echo "NA,NA,NA,NA,NA,NA,NA,NA,NA")
	echo "$EPOCH,$(now_utc),${PID:-NA},$RSS,$CPU,$(load1),$DBB,$WALB,${FREE:-NA},$HEALTH" >> "$CSV"
	SAMPLES=$((SAMPLES + 1))
	# sleep in short steps so Ctrl-C / TERM is honoured quickly
	i=0
	while [ "$i" -lt "$INTERVAL" ] && [ "$STOP" -eq 0 ]; do sleep 1; i=$((i + 1)); done
done
log_event "stop: $SAMPLES samples"
echo "Collected $SAMPLES samples in $CSV"
if [ -f "$HERE/burnin_report.php" ]; then
	"$PHP" -f "$HERE/burnin_report.php" -- "$CSV" --interval "$INTERVAL" | tee "$OUT/report.txt"
else
	echo "burnin_report.php not found next to this script; run it later: php burnin_report.php $CSV"
fi
