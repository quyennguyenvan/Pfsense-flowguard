#!/usr/bin/env python3
"""Compare softflowd -> nfcapd export records against exact pcap ground truth.

Inputs: ground_truth.json (from gen_pcap.py) and nfdump CSV exports (`-o csv -q`).
nfdump CSV column indexes used (0-based, verified against nfdump 1.7.1 output):
  3 sa, 4 da, 5 sp, 6 dp, 7 proto, 11 packets, 12 bytes,
  13 reverse packets (bidirectional IPFIX only), 14 reverse bytes (bidirectional only)

Byte semantics under test: NetFlow octet counters = IPv4 total length (L3).
Exit status 0 only if every expected conversation matches exactly.
"""
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_gt():
    gt = json.loads((HERE / "ground_truth.json").read_text())
    by_key = {}
    for rec in gt.values():
        key = f"{rec['src']}:{rec['sport']}>{rec['dst']}:{rec['dport']}/{rec['proto']}"
        by_key[key] = rec
    return by_key


def key(sa, sp, da, dp, pr):
    return f"{sa}:{sp}>{da}:{dp}/{pr}"


def proto_num(name):
    return {"TCP": 6, "UDP": 17, "ICMP": 1}.get(name, -1)


def read_rows(path):
    with open(path, newline="") as fh:
        for row in csv.reader(fh):
            if len(row) < 15:
                continue
            yield row


def compare_unidirectional(gt, rows):
    """v9 export: one record per direction. Each record must match GT exactly."""
    results = []
    for r in rows:
        k = key(r[3], r[5], r[4], r[6], proto_num(r[7]))
        exp = gt.get(k)
        got = {"packets": int(r[11]), "bytes": int(r[12])}
        if exp is None:
            results.append((k, "UNEXPECTED", got, None))
        else:
            ok = got["packets"] == exp["packets"] and got["bytes"] == exp["l3_bytes"]
            results.append((k, "OK" if ok else "MISMATCH", got,
                            {"packets": exp["packets"], "bytes": exp["l3_bytes"]}))
    return results


def compare_bidirectional(gt, rows):
    """IPFIX -b export: forward counters and reverse counters per conversation."""
    results = []
    for r in rows:
        fwd_key = key(r[3], r[5], r[4], r[6], proto_num(r[7]))
        rev_key = key(r[4], r[6], r[3], r[5], proto_num(r[7]))
        got_f = {"packets": int(r[11]), "bytes": int(r[12])}
        got_r = {"packets": int(r[13]), "bytes": int(r[14])}
        ef = gt.get(fwd_key)
        er = gt.get(rev_key)
        if ef is None:
            results.append((fwd_key, "UNEXPECTED", got_f, None))
            continue
        ok_f = got_f["packets"] == ef["packets"] and got_f["bytes"] == ef["l3_bytes"]
        results.append((fwd_key + " [fwd]", "OK" if ok_f else "MISMATCH", got_f,
                        {"packets": ef["packets"], "bytes": ef["l3_bytes"]}))
        if er is None:
            ok_r = got_r["packets"] == 0 and got_r["bytes"] == 0
            results.append((fwd_key + " [rev]", "OK" if ok_r else "MISMATCH", got_r,
                            {"packets": 0, "bytes": 0}))
        else:
            ok_r = got_r["packets"] == er["packets"] and got_r["bytes"] == er["l3_bytes"]
            results.append((fwd_key + " [rev]", "OK" if ok_r else "MISMATCH", got_r,
                            {"packets": er["packets"], "bytes": er["l3_bytes"]}))
    return results


def report(title, results):
    print(f"== {title}")
    bad = 0
    for k, status, got, exp in results:
        if status != "OK":
            bad += 1
        print(f"  {status:<10} {k:<55} got={got} expected={exp}")
    print(f"  -> {len(results) - bad}/{len(results)} checks OK\n")
    return bad


def main():
    gt = load_gt()
    # Expected coverage: every ground-truth unidirectional flow must appear in v9.
    v9 = list(read_rows(HERE / "out_v9" / "records.csv"))
    ipfix = list(read_rows(HERE / "out_ipfix" / "records.csv"))

    bad = 0
    res_v9 = compare_unidirectional(gt, v9)
    bad += report("NetFlow v9, unidirectional", res_v9)
    seen = {k for k, *_ in res_v9}
    missing = [k for k in gt if k not in seen]
    print(f"  missing from v9 export: {missing or 'none'}\n")
    bad += len(missing)

    bad += report("IPFIX, bidirectional (-b)", compare_bidirectional(gt, ipfix))

    print("RESULT:", "PASS" if bad == 0 else f"FAIL ({bad} problems)")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
