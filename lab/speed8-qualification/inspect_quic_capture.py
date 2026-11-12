"""Inspect the outer traffic of a pktmon PCAPNG; does not decrypt QUIC."""
import argparse
import collections
import hashlib
import ipaddress
import json
from pathlib import Path
import struct


def inspect(path: Path) -> dict:
    data = path.read_bytes()
    links = []
    counts = collections.Counter()
    endpoints = collections.Counter()
    offset = 0
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("Truncated PCAPNG block")
        kind, length = struct.unpack_from("<II", data, offset)
        if length < 12 or length % 4 or offset + length > len(data):
            raise ValueError("Invalid PCAPNG block size")
        block = data[offset:offset + length]
        if struct.unpack_from("<I", block, length - 4)[0] != length:
            raise ValueError("PCAPNG block size mismatch")
        if kind == 0x0A0D0D0A:
            if block[8:12] != bytes.fromhex("4d3c2b1a"):
                raise ValueError("Little-endian pktmon PCAPNG required")
            links = []
        elif kind == 1:
            links.append(struct.unpack_from("<H", block, 8)[0])
        elif kind == 6:
            counts["captured_packets"] += 1
            interface, _, _, captured, original = struct.unpack_from("<IIIII", block, 8)
            if captured > length - 32 or interface >= len(links):
                raise ValueError("Invalid packet record")
            packet = block[28:28 + captured]
            counts["captured_bytes"] += captured
            if captured != original:
                counts["truncated_packets"] += 1
            if links[interface] != 1 or len(packet) < 14:
                counts["unsupported_link_packets"] += 1
                offset += length
                continue
            ether_type = int.from_bytes(packet[12:14], "big")
            start = 14
            if ether_type == 0x8100 and len(packet) >= 18:
                ether_type = int.from_bytes(packet[16:18], "big")
                start = 18
            if ether_type == 0x0800 and len(packet) >= start + 28:
                header = packet[start:]
                ihl = (header[0] & 15) * 4
                if header[0] >> 4 != 4 or ihl < 20 or len(header) < ihl + 8:
                    raise ValueError("Invalid IPv4 header")
                source = str(ipaddress.IPv4Address(header[12:16]))
                destination = str(ipaddress.IPv4Address(header[16:20]))
                if {source, destination} != {"198.18.10.1", "198.18.10.2"}:
                    counts["unexpected_outer_ip"] += 1
                if header[9] != 17:
                    counts["non_udp_ipv4"] += 1
                else:
                    source_port, destination_port = struct.unpack_from("!HH", header, ihl)
                    endpoints[f"{source}:{source_port} -> {destination}:{destination_port}"] += 1
                    if 4438 not in (source_port, destination_port):
                        counts["unexpected_udp_port"] += 1
                    else:
                        counts["quic_udp_packets"] += 1
                    payload = header[ihl + 8:]
                    if payload and payload[0] & 0x40:
                        counts["quic_fixed_bit_packets"] += 1
            else:
                counts["other_ethertypes"] += 1
        offset += length
    return {"mode": "LAB_ONLY_OUTER_CAPTURE_NOT_QUIC_DECRYPTION", "file": path.name,
            "sha256": hashlib.sha256(data).hexdigest(), "counts": dict(counts),
            "endpoints": dict(endpoints),
            "outer_scope_valid": counts["quic_udp_packets"] > 0 and not any(counts[k] for k in
                ("unexpected_outer_ip", "unexpected_udp_port", "non_udp_ipv4", "unsupported_link_packets", "other_ethertypes", "truncated_packets"))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = inspect(args.input)
    encoded = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded)
    if not result["outer_scope_valid"]:
        raise SystemExit(1)
