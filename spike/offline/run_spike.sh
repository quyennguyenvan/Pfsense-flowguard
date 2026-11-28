#!/bin/sh
# Runs inside a Debian container with /work mounted to this directory.
# softflowd (pcap replay) -> nfcapd (collector) -> nfdump CSV.
# Two runs: NetFlow v9 unidirectional, and IPFIX bidirectional (-b).
set -eu
cd /work
rm -rf out_v9 out_ipfix v9.log ipfix.log
mkdir -p out_v9 out_ipfix

run() {
  name="$1"; port="$2"; dir="$3"; shift 3
  nfcapd -p "$port" -l "$dir" -t 60 >/dev/null 2>&1 &
  cpid=$!
  sleep 1
  # Foreground replay; softflowd exits after reading the pcap.
  softflowd -r traffic.pcap -n "127.0.0.1:$port" -d "$@" -D >"$name.log" 2>&1 || true
  sleep 2
  kill "$cpid" 2>/dev/null || true
  wait "$cpid" 2>/dev/null || true
  # Read only completed rotation files (nfcapd.YYYY...); ignore nfcapd.current.* leftovers.
  : > "$dir/records.csv"
  for f in "$dir"/nfcapd.2*; do
    [ -e "$f" ] || continue
    nfdump -r "$f" -o csv -q >> "$dir/records.csv" 2>>"$dir/nfdump.err" || true
  done
}

run v9 2055 out_v9 -v 9
run ipfix 2056 out_ipfix -v 10 -b

echo "v9 records:    $(wc -l < out_v9/records.csv)"
echo "ipfix records: $(wc -l < out_ipfix/records.csv)"
echo "--- compare"
python3 /work/compare.py
