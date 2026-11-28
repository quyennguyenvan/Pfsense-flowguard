#!/usr/bin/env python3
"""Generate a deterministic Ethernet pcap plus exact ground-truth totals.

Scenario (LAN-side view, pre-NAT addresses):
  LAN client 192.168.10.5 <-> external 203.0.113.10 (TCP 443), both directions
  LAN client 192.168.10.6 -> external 198.51.100.7 (UDP 53), one-way burst
  LAN client 192.168.10.7 -> external 192.0.2.99 (UDP 123) with reply
  Two concurrent TCP flows from the same client to test per-5-tuple splitting

Ground truth is recorded per unidirectional 5-tuple:
  l2_bytes  - full Ethernet frame length
  l3_bytes  - IPv4 total length (IP header + payload)
  packets   - frame count

Standard library only. Output: traffic.pcap and ground_truth.json
"""
import json
import struct
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent
ETH_SRC = bytes.fromhex("020000000001")
ETH_DST = bytes.fromhex("020000000002")
ETH_LEN = 14

PCAP_MAGIC = 0xA1B2C3D4  # microsecond timestamps, little-endian written below


def ip_checksum(header: bytes) -> int:
    s = 0
    for i in range(0, len(header), 2):
        s += (header[i] << 8) + header[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_ipv4(src: str, dst: str, proto: int, l4: bytes) -> bytes:
    total_len = 20 + len(l4)
    hdr = bytearray(struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, 0x4000, 64, proto, 0,
        bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))),
    ))
    csum = ip_checksum(bytes(hdr))
    hdr[10:12] = struct.pack("!H", csum)
    return bytes(hdr) + l4


def build_tcp(sport: int, dport: int, payload_len: int) -> bytes:
    # 20-byte TCP header, no options; ACK flag set
    hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, 0x10, 65535, 0, 0)
    return hdr + (b"x" * payload_len)


def build_udp(sport: int, dport: int, payload_len: int) -> bytes:
    length = 8 + payload_len
    return struct.pack("!HHHH", sport, dport, length, 0) + (b"u" * payload_len)


def frame(src_ip: str, dst_ip: str, proto: int, l4: bytes) -> bytes:
    ip = build_ipv4(src_ip, dst_ip, proto, l4)
    eth = ETH_DST + ETH_SRC + struct.pack("!H", 0x0800)
    return eth + ip


def main() -> int:
    # (timestamp_seconds, src, dst, proto, sport, dport, payload_len)
    packets = []
    t = 1_000_000_000.0  # fixed epoch base for reproducibility

    def add(offset, src, dst, proto, sport, dport, payload):
        packets.append((t + offset, src, dst, proto, sport, dport, payload))

    # Flow 1: TCP 443 download-heavy, client .5 port 50001
    for i in range(10):
        add(0.1 * i, "192.168.10.5", "203.0.113.10", 6, 50001, 443, 200 + i)  # upload
    for i in range(20):
        add(0.05 + 0.1 * i, "203.0.113.10", "192.168.10.5", 6, 443, 50001, 1400)  # download

    # Flow 2: TCP 443 second concurrent connection from same client, port 50002
    for i in range(5):
        add(2.0 + 0.2 * i, "192.168.10.5", "203.0.113.10", 6, 50002, 443, 500)
    for i in range(5):
        add(2.1 + 0.2 * i, "203.0.113.10", "192.168.10.5", 6, 443, 50002, 900)

    # Flow 3: UDP 53 one-way burst from client .6 (no reply)
    for i in range(5):
        add(3.0 + 0.01 * i, "192.168.10.6", "198.51.100.7", 17, 53000, 53, 60 + i)

    # Flow 4: UDP 123 NTP-like request/response from client .7
    add(4.0, "192.168.10.7", "192.0.2.99", 17, 41000, 123, 48)
    add(4.05, "192.0.2.99", "192.168.10.7", 17, 123, 41000, 48)

    gt = {}
    with open(OUT / "traffic.pcap", "wb") as f:
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, 1))
        for ts, src, dst, proto, sport, dport, payload in packets:
            l4 = build_tcp(sport, dport, payload) if proto == 6 else build_udp(sport, dport, payload)
            fr = frame(src, dst, proto, l4)
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            f.write(struct.pack("<IIII", sec, usec, len(fr), len(fr)))
            f.write(fr)
            key = f"{src}:{sport}>{dst}:{dport}/{proto}"
            rec = gt.setdefault(key, {"l2_bytes": 0, "l3_bytes": 0, "packets": 0,
                                       "src": src, "sport": sport, "dst": dst,
                                       "dport": dport, "proto": proto})
            rec["l2_bytes"] += len(fr)
            rec["l3_bytes"] += len(fr) - ETH_LEN
            rec["packets"] += 1

    (OUT / "ground_truth.json").write_text(json.dumps(gt, indent=2, sort_keys=True) + "\n")
    print(f"wrote {len(packets)} packets, {len(gt)} unidirectional flows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
