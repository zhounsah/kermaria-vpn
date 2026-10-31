#!/usr/bin/env python3
"""LAB_ONLY : relever taille IPv4, DF et ICMP fragmentation nécessaire dans un PCAP Ethernet."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys

for name in sys.argv[1:]:
    path = Path(name); data = path.read_bytes(); offset = 24
    counts = Counter(); sizes = Counter()
    if data[:4] != b'\xd4\xc3\xb2\xa1': raise SystemExit('PCAP little-endian attendu')
    while offset + 16 <= len(data):
        _, _, length, _ = struct.unpack_from('<IIII', data, offset); offset += 16
        frame = data[offset:offset+length]; offset += length
        if len(frame) != length: raise SystemExit('PCAP tronqué')
        counts['frames'] += 1
        if len(frame) < 34 or frame[12:14] != b'\x08\x00': continue
        ip = frame[14:]; ihl = (ip[0]&15)*4
        if ihl < 20 or len(ip) < ihl: continue
        ip_length = int.from_bytes(ip[2:4],'big'); flags = int.from_bytes(ip[6:8],'big')
        if flags & 0x3fff: counts['ipv4_fragment_packets'] += 1
        if ip[9] == 17:
            counts['ipv4_udp_packets'] += 1; sizes[str(ip_length)] += 1
            if ip_length > 1280:
                counts['ipv4_udp_over_1280'] += 1
                if flags & 0x4000: counts['ipv4_udp_over_1280_df'] += 1
        if ip[9] == 1 and len(ip) >= ihl+8 and ip[ihl] == 3 and ip[ihl+1] == 4:
            counts['icmp_fragmentation_needed'] += 1
            if int.from_bytes(ip[ihl+6:ihl+8],'big') == 1280: counts['icmp_reported_mtu_1280'] += 1
    if offset != len(data): raise SystemExit('PCAP incomplet')
    result = {'file':path.name, 'counts':dict(counts), 'ipv4_udp_packet_sizes':dict(sizes), 'payload_inspected':False}
    path.with_suffix('.analysis.json').write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(result))
