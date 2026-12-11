"""Read an isolated PktMon PCAPNG at the verified WAN capture component."""

import argparse
from collections import Counter
import hashlib
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import struct


def packets(data, interface_index):
    interfaces = []
    section_seen = False
    offset = 0
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("Truncated PCAPNG block")
        kind, length = struct.unpack_from("<II", data, offset)
        if length < 12 or length % 4 or offset + length > len(data):
            raise ValueError("Invalid PCAPNG block size")
        block = memoryview(data)[offset:offset + length]
        if struct.unpack_from("<I", block, length - 4)[0] != length:
            raise ValueError("PCAPNG block size mismatch")
        if kind == 0x0A0D0D0A:
            if section_seen or length < 28 or block[8:12] != b"\x4d\x3c\x2b\x1a":
                raise ValueError("Expected one little-endian PktMon section")
            section_seen = True
        elif not section_seen:
            raise ValueError("Missing PCAPNG section header")
        elif kind == 1:
            if length < 20:
                raise ValueError("Truncated interface description")
            interfaces.append(struct.unpack_from("<H", block, 8)[0])
        elif kind == 6:
            if length < 32:
                raise ValueError("Truncated packet record")
            interface, _, _, captured, original = struct.unpack_from("<IIIII", block, 8)
            if interface >= len(interfaces) or captured > original or ((captured + 3) & ~3) > length - 32:
                raise ValueError("Invalid packet record")
            if interface == interface_index:
                if interfaces[interface] != 1:
                    raise ValueError("The chosen WAN component is not Ethernet")
                yield block[28:28 + captured], captured != original
        elif kind in (2, 3):
            raise ValueError("Packet block without supported interface attribution")
        offset += length
    if not section_seen or interface_index >= len(interfaces):
        raise ValueError("The chosen WAN component is absent")


def ipv4(ethernet):
    if len(ethernet) < 14:
        raise ValueError("Truncated Ethernet header")
    offset = 14
    ether_type = int.from_bytes(ethernet[12:14], "big")
    while ether_type in (0x8100, 0x88A8):
        if len(ethernet) < offset + 4:
            raise ValueError("Truncated VLAN header")
        ether_type = int.from_bytes(ethernet[offset + 2:offset + 4], "big")
        offset += 4
    if ether_type != 0x0800:
        return None
    header = ethernet[offset:]
    if len(header) < 20:
        raise ValueError("Truncated IPv4 header")
    ihl = (header[0] & 15) * 4
    total = int.from_bytes(header[2:4], "big")
    if header[0] >> 4 != 4 or ihl < 20 or total < ihl or len(header) < ihl:
        raise ValueError("Invalid IPv4 header")
    offset_flags = int.from_bytes(header[6:8], "big")
    return (
        IPv4Address(bytes(header[12:16])), IPv4Address(bytes(header[16:20])),
        header[9], offset_flags & 0x3FFF, header[ihl:total],
    )


def inspect(path, interface_index, wan_a, wan_b, lan_a, lan_b, spi_ab, spi_ba, expect):
    data = path.read_bytes()
    counts = Counter()
    for frame, truncated in packets(data, interface_index):
        counts["frames"] += 1
        counts["short_payloads"] += truncated
        packet = ipv4(frame)
        if packet is None:
            continue
        source, destination, protocol, fragmented, payload = packet
        if (source in lan_a and destination in lan_b) or (source in lan_b and destination in lan_a):
            counts["clear_cross_lan"] += 1
        if {source, destination} != {wan_a, wan_b}:
            continue
        direction, expected = ("a_to_b", spi_ab) if source == wan_a else ("b_to_a", spi_ba)
        if protocol == 1:
            counts["wan_icmp_" + direction] += 1
            continue
        if protocol == 17:
            if fragmented or len(payload) < 8:
                raise ValueError("A WAN UDP header could not be classified")
            from_port, to_port, udp_size = struct.unpack_from("!HHH", payload)
            if udp_size < 8:
                raise ValueError("Invalid WAN UDP length")
            if from_port == to_port == 500:
                counts["ike_" + direction] += 1
                continue
            if from_port != 4500 or to_port != 4500:
                continue
            payload = payload[8:udp_size]
            if udp_size == 9 and payload == b"\xff":
                counts["nat_keepalive_" + direction] += 1
                continue
            if len(payload) < 4:
                raise ValueError("A WAN NAT-T message could not be classified")
            if payload[:4] == b"\0\0\0\0":
                counts["ike_" + direction] += 1
                continue
        elif protocol != 50:
            continue
        if fragmented or len(payload) < 8:
            raise ValueError("A WAN ESP header could not be classified")
        spi = int.from_bytes(payload[:4], "big")
        counts["esp_" + direction] += 1
        if expected is not None and spi != expected:
            counts["unmatched_esp_spi"] += 1

    if expect == "encrypted":
        passed = (counts["esp_a_to_b"] > 0 and counts["esp_b_to_a"] > 0 and
                  counts["unmatched_esp_spi"] == 0 and counts["clear_cross_lan"] == 0)
    else:
        passed = (counts["wan_icmp_a_to_b"] > 0 and counts["wan_icmp_b_to_a"] > 0 and
                  counts["esp_a_to_b"] == 0 and counts["esp_b_to_a"] == 0 and counts["clear_cross_lan"] == 0)
    return {
        "scope": "verified private WAN component only; endpoint delivery is a separate receipt",
        "file": path.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "interface": interface_index,
        "wan": [str(wan_a), str(wan_b)],
        "lan": [str(lan_a), str(lan_b)],
        "expected_spis": {"a_to_b": spi_ab, "b_to_a": spi_ba},
        "expected_state": expect,
        "counts": dict(counts),
        "pass": passed,
    }


def parse_spi(value):
    number = int(value, 16)
    if not 0 < number <= 0xFFFFFFFF:
        raise argparse.ArgumentTypeError("ESP SPI must be a nonzero 32-bit hexadecimal number")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--interface", type=int, required=True)
    parser.add_argument("--wan-a", type=IPv4Address, required=True)
    parser.add_argument("--wan-b", type=IPv4Address, required=True)
    parser.add_argument("--lan-a", type=IPv4Network, required=True)
    parser.add_argument("--lan-b", type=IPv4Network, required=True)
    parser.add_argument("--spi-ab", type=parse_spi)
    parser.add_argument("--spi-ba", type=parse_spi)
    parser.add_argument("--expect", choices=("encrypted", "closed"), required=True)
    options = parser.parse_args()
    if (options.interface < 0 or options.wan_a == options.wan_b or options.lan_a.overlaps(options.lan_b) or
            any(ip in prefix for ip in (options.wan_a, options.wan_b) for prefix in (options.lan_a, options.lan_b))):
        parser.error("The verified WAN and LAN scopes must be distinct")
    if options.expect == "encrypted" and (options.spi_ab is None or options.spi_ba is None):
        parser.error("Pass both ESP SPIs observed in the installed CHILD SAs")
    result = inspect(options.capture, options.interface, options.wan_a, options.wan_b,
                     options.lan_a, options.lan_b, options.spi_ab, options.spi_ba, options.expect)
    print(json.dumps(result, indent=2))
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
