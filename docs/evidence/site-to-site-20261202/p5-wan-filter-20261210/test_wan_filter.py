"""Replay synthetic headers through tcpdump offline. Opens no network interface."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


IPV4 = struct.Struct("!BBHHHBBH4s4s")
PCAP = struct.Struct("<IHHIIII")
RECORD = struct.Struct("<IIII")
ETHERNET = bytes.fromhex("0200000000010200000000020800")
PORTS = (39491, 39492)


def checksum(data):
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    total = (total & 0xFFFF) + (total >> 16)
    return (~((total & 0xFFFF) + (total >> 16))) & 0xFFFF


def ipv4(source, destination, protocol, payload):
    fields = (0x45, 0, IPV4.size + len(payload), 1, 0, 64, protocol)
    header = IPV4.pack(*fields, 0, source.packed, destination.packed)
    return ETHERNET + IPV4.pack(*fields, checksum(header), source.packed, destination.packed) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x02, 1024, 0, 0)


def write_capture(path, frames):
    with path.open("wb") as file:
        file.write(PCAP.pack(0xA1B2C3D4, 2, 4, 0, 0, 256, 1))
        for index, frame in enumerate(frames):
            file.write(RECORD.pack(1796913000, index, len(frame), len(frame)))
            file.write(frame)


def frame_count(path):
    with path.open("rb") as file:
        header = file.read(PCAP.size)
        if len(header) != PCAP.size or header[:4] != bytes.fromhex("d4c3b2a1"):
            raise RuntimeError("Unexpected output pcap header")
        count = 0
        while raw := file.read(RECORD.size):
            _, _, length, wire = RECORD.unpack(raw)
            if not 0 < length <= wire or len(file.read(length)) != length:
                raise RuntimeError("Truncated output record")
            count += 1
        return count


def replay(tcpdump, root, label, frames, capture_filter, expected):
    source = root / f"{label}-input.pcap"
    target = root / f"{label}-output.pcap"
    write_capture(source, frames)
    completed = subprocess.run([tcpdump, "-n", "-r", str(source), "-w", str(target), capture_filter],
                               capture_output=True, text=True, env=os.environ.copy())
    if completed.returncode:
        raise RuntimeError(f"{label}: tcpdump exited {completed.returncode}: {completed.stderr.strip()}")
    actual = frame_count(target)
    if actual != expected:
        raise RuntimeError(f"{label}: expected {expected} retained, got {actual}")
    return {"case": label, "input": len(frames), "retained": actual}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tcpdump", required=True, help="Local tcpdump executable")
    parser.add_argument("--windows", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--peer", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--lan-a", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--lan-b", type=ipaddress.IPv4Address, required=True)
    args = parser.parse_args()
    win, peer, a, b = args.windows, args.peer, args.lan_a, args.lan_b
    rfc1918 = tuple(ipaddress.IPv4Network(prefix) for prefix in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    if len({win, peer, a, b}) != 4 or any(not any(ip in prefix for prefix in rfc1918) for ip in (win, peer, a, b)):
        parser.error("Provide four distinct RFC 1918 endpoints of the approved lab")
    positive = f"ip and host {win} and host {peer} and (ip proto 50 or udp port 500 or udp port 4500)"
    clear = f"ip and host {a} and host {b} and (icmp or tcp port {PORTS[0]} or tcp port {PORTS[1]})"
    combined = f"({positive}) or ({clear})"
    esp = struct.pack("!II", 0x01020304, 1) + bytes(8)
    echo = bytes.fromhex("0800000000010001")
    outer = {
        "esp-a-b": ipv4(win, peer, 50, esp),
        "esp-b-a": ipv4(peer, win, 50, esp),
        "natt-a-b": ipv4(win, peer, 17, udp(4500, 4500, esp)),
        "natt-b-a": ipv4(peer, win, 17, udp(4500, 4500, esp)),
        "ike-a-b": ipv4(win, peer, 17, udp(500, 500, bytes(24))),
        "ike-b-a": ipv4(peer, win, 17, udp(500, 500, bytes(24))),
    }
    negative = {
        "clear-icmp-a-b": ipv4(a, b, 1, echo),
        "clear-icmp-b-a": ipv4(b, a, 1, echo),
        "clear-tcp-a-b": ipv4(a, b, 6, tcp(40001, PORTS[0])),
        "clear-tcp-b-a": ipv4(b, a, 6, tcp(40002, PORTS[1])),
    }
    unrelated = {
        "other-lan-port": ipv4(a, b, 6, tcp(40001, 443)),
        "other-outer-port": ipv4(win, peer, 17, udp(4900, 4900, esp)),
        "wrong-pair": ipv4(a, peer, 50, esp),
    }
    with tempfile.TemporaryDirectory(prefix="p5-wan-", dir=Path.cwd()) as temp:
        root = Path(temp)
        results = [replay(args.tcpdump, root, case, [frame], combined, 1) for case, frame in (outer | negative).items()]
        results += [replay(args.tcpdump, root, case, [frame], combined, 0) for case, frame in unrelated.items()]
        results += [replay(args.tcpdump, root, "old-outer-only-blind-to-clear", list(negative.values()), positive, 0)]
        results += [replay(args.tcpdump, root, "clear-companion-filter-sees-clear", list(negative.values()), clear, 4)]
    print(json.dumps({"scope": "OFFLINE_SYNTHETIC_HEADERS_ONLY", "filter": combined, "clearReadbackFilter": clear,
                      "checks": results, "nativeVpnTest": False}, indent=2))


if __name__ == "__main__":
    main()
