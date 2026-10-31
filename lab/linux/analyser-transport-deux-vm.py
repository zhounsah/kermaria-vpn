#!/usr/bin/env python3
"""LAB_ONLY : synthèse des mesures VM ; les zéros et absences restent visibles."""
import json
from pathlib import Path
import re
import sys

p = Path(sys.argv[1])
rows = json.loads((p / 'summary.json').read_text())
def resource(path):
    text = path.read_text()
    uptime = re.search(r'(?:#\s*)?(\d+\.\d+)\s+\d+\.\d+', text)
    stat = re.search(r'^\d+ \(bench\) .+$', text, re.M)
    rss = re.search(r'^VmRSS:\s*(\d+)\s*kB', text, re.M)
    hwm = re.search(r'^VmHWM:\s*(\d+)\s*kB', text, re.M)
    if not all((uptime, stat, rss, hwm)): raise ValueError(f'ressources illisibles : {path}')
    fields = stat.group().split()
    return {'uptime':float(uptime.group(1)), 'ticks':int(fields[13])+int(fields[14]), 'rss_kib':int(rss.group(1)), 'hwm_kib':int(hwm.group(1))}

for row in rows:
    prefix = row['mode']+'-'+row['profile']
    charge = (p/(prefix+'-udp-server.txt')).read_text()
    hz = re.search(r'clk_tck=(\d+)', charge)
    if not hz: raise ValueError('fréquence de l’horloge invitée absente')
    row['process_resources'] = {}
    for label in ('a','b'):
        before = resource(p/(prefix+f'-resources-before-{label}.txt'))
        after = resource(p/(prefix+f'-resources-after-{label}.txt'))
        elapsed = after['uptime']-before['uptime']
        if elapsed <= 0 or after['ticks'] < before['ticks']: raise ValueError('compteurs incohérents')
        row['process_resources'][label] = {'elapsed_s':round(elapsed,2), 'cpu_percent_one_core':round(100*(after['ticks']-before['ticks'])/int(hz.group(1))/elapsed,2), 'rss_kib_after':after['rss_kib'], 'peak_rss_kib':after['hwm_kib']}
    for proto in ('tcp','udp'):
        report = (p/(prefix+f'-{proto}-server.txt')).read_text()
        match = re.search(r'role=server proto='+proto+r' bytes=(\d+) packets=(\d+) elapsed_s=([0-9.]+) mbps=([0-9.]+) active_receive_s=([0-9.]+) active_receive_mbps=([0-9.]+)',report)
        if not match: raise ValueError(f'mesure absente : {prefix} {proto}')
        row[proto+'_received'] = {'bytes':int(match[1]), 'read_calls_or_datagrams':int(match[2]), 'active_receive_s':float(match[5]), 'active_receive_mbps':float(match[6])}
    after_drops = [int(n) for n in re.findall(r'dropped (\d+)', (p/(prefix+'-netem.txt')).read_text())]
    before_drops = [int(n) for n in re.findall(r'dropped (\d+)', (p/(prefix+'-netem-before.txt')).read_text())]
    if len(after_drops) != 2 or len(before_drops) != 2: raise ValueError('compteurs netem absents')
    row['netem_drops'] = [a-b for a,b in zip(after_drops,before_drops)]
(p/'summary-analyzed.json').write_text(json.dumps(rows, indent=2)+'\n')
print('LAB_ONLY : synthèse écrite ; vérifier les sorties brutes et les limites méthodologiques.')

# Captures facultatives : UDP observé, contenu QUIC chiffré non inspecté.
import struct
for mode in ('stream','datagram'):
    capture = p/(mode+'-underlay.pcap')
    if not capture.exists(): continue
    data = capture.read_bytes(); offset = 24; total = 0; udp = 0
    while offset + 16 <= len(data):
        _, _, length, _ = struct.unpack_from('<IIII', data, offset); offset += 16
        frame = data[offset:offset+length]; offset += length; total += 1
        if len(frame) >= 42 and frame[12:14] == b'\x08\x00' and frame[23] == 17:
            position = 14 + (frame[14] & 15)*4
            if len(frame) >= position+4 and 44555 in struct.unpack('!HH',frame[position:position+4]): udp += 1
    if offset != len(data) or udp == 0: raise ValueError(f'capture incomplète ou sans UDP QUIC : {capture}')
    (p/(mode+'-capture-analysis.json')).write_text(json.dumps({'ethernet_frames':total,'udp_port_44555':udp,'payload_inspected':False},indent=2)+'\n')
