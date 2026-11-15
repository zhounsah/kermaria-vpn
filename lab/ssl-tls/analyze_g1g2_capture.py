"""Read an isolated Pktmon capture, retaining its link-type limitation explicitly."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
from scapy.all import PcapNgReader, IP, TCP, UDP, ICMP


def analyze(path):
    counts, flows = Counter(), Counter()
    packets, raw_ipv4 = 0, 0
    first, last = None, None
    icmp_echo = set()
    for packet in PcapNgReader(str(path)):
        packets += 1
        timestamp = float(packet.time)
        first = timestamp if first is None else min(first, timestamp)
        last = timestamp if last is None else max(last, timestamp)
        if IP in packet:
            ip = packet[IP]
        else:
            # Pktmon's Wintun events contain a raw IPv4 packet although this
            # capture declares Ethernet link type. Require the IPv4 header and
            # its checksum before decoding; do not silently invent Ethernet.
            raw = bytes(packet)
            if len(raw) < 20 or raw[0] != 0x45:
                counts['undecoded'] += 1
                continue
            total = sum(int.from_bytes(raw[i:i+2], 'big') for i in range(0, 20, 2))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            if total != 65535:
                counts['invalid_raw_ipv4_checksum'] += 1
                continue
            ip = IP(raw)
            raw_ipv4 += 1
        layer = 'tcp' if TCP in ip else 'udp' if UDP in ip else 'icmp' if ICMP in ip else str(ip.proto)
        plane = 'inside' if {ip.src, ip.dst} == {'10.204.0.1', '10.204.0.2'} else 'underlay'
        counts[plane + '_' + layer] += 1
        flows[f'{ip.src}->{ip.dst}:{layer}'] += 1
        if ICMP in ip and ip[ICMP].type in (0, 8):
            echo = ip[ICMP]
            icmp_echo.add((ip.src, ip.dst, echo.type, echo.id, echo.seq))
    return dict(captureSha256=hashlib.sha256(path.read_bytes()).hexdigest(), bytes=path.stat().st_size,
                packets=packets, firstUnix=first, lastUnix=last, counts=dict(counts), flows=dict(flows),
                rawIpv4WithEthernetLinkType=raw_ipv4, uniqueIcmpEchoRequestsAndReplies=len(icmp_echo),
                packetBytesCaptured=128,
                note='Pktmon may observe a packet more than once. Event counts are not unique application packets or a loss denominator. Wintun raw IPv4 decoding is explicitly counted.')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('capture', type=Path)
    p.add_argument('output', type=Path)
    a = p.parse_args()
    summary = analyze(a.capture)
    a.output.write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(summary, indent=2))
