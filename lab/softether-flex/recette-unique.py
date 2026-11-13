#!/usr/bin/env python3
"""LAB_ONLY : une recette L2 QUIC -> TLS, débit L2, L3 TLS puis retour QUIC.

À exécuter seulement après le signal explicite du responsable. Les namespaces sont
éphémères ; ce script ne touche jamais aux interfaces physiques de l'invité.
"""
import argparse
import json
import math
import os
from pathlib import Path
import secrets
import signal
import struct
import subprocess
import sys
import time
from datetime import datetime
from zoneinfo import ZoneInfo


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('server', 'tap', 'fixture-l2', 'fixture-l3', 'capture', 'evidence'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--binaires-prets', action='store_true')
    a = p.parse_args()
    if not a.binaires_prets:
        p.error('signal explicite du responsable et --binaires-prets requis')
    now = datetime.now(ZoneInfo('Europe/Paris'))
    if now.date().isoformat() != '2026-11-10' or (now.hour, now.minute) >= (6, 50):
        p.error('fenêtre de recette fermée ; préserver le temps de nettoyage avant 07 h')
    if os.geteuid() or not Path('/dev/net/tun').exists():
        p.error('root et /dev/net/tun requis')
    deadline = now.replace(hour=6, minute=58, second=0, microsecond=0).timestamp()
    def time_limit(_signal, _frame):
        raise TimeoutError('limite globale 06 h 58 atteinte')
    signal.signal(signal.SIGALRM, time_limit)
    signal.alarm(max(1, int(deadline - time.time())))
    for path in (a.server, a.tap, a.capture):
        if not path.is_file():
            p.error(f'fichier absent : {path}')
    for fixture in (a.fixture_l2, a.fixture_l3):
        if not fixture.is_dir():
            p.error(f'fixture absente : {fixture}')
    a.evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    suffix = secrets.token_hex(2)
    ns = {x: 'kvp' + x + suffix for x in ('srv', 'a', 'b')}
    dev = {x: 'kvp' + x + suffix for x in ('sa', 'sb', 'ca', 'cb')}
    procs, handles, created = [], [], []
    result = {'mode': 'LAB_ONLY', 'resultat': 'ECHEC', 'phases': {}, 'nettoyage': 'NON_VERIFIE'}

    def run(*cmd, timeout=15, check=True):
        return subprocess.run(cmd, check=check, text=True, capture_output=True, timeout=timeout)

    def start(label, command, env=None):
        out = (a.evidence / (label + '.stdout')).open('w')
        err = (a.evidence / (label + '.stderr')).open('w')
        handles.extend((out, err))
        process = subprocess.Popen(command, env={**os.environ, **(env or {})},
                                   stdout=out, stderr=err, start_new_session=True)
        procs.append(process)
        return process

    def stop(process):
        if process and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=3)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)
                except ProcessLookupError:
                    pass

    def wait(predicate, process, what, seconds=30):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if predicate():
                return
            if process.poll() is not None:
                raise RuntimeError(f'{what} arrêté : voir journaux')
            time.sleep(.1)
        raise RuntimeError(f'délai dépassé : {what}')

    def capture(label, duration=8):
        captures = [start(f'{label}-{side}', ['ip', 'netns', 'exec', ns[where], sys.executable,
                      str(a.capture), interface, str(a.evidence / f'{label}-{side}.pcap'), str(duration)])
                for side, where, interface in [('tap-a', 'a', 'kvplaba'), ('tap-b', 'b', 'kvplabb'),
                                                ('underlay-a', 'srv', dev['sa'])]]
        paths = [a.evidence / f'{label}-{side}.pcap' for side in ('tap-a', 'tap-b', 'underlay-a')]
        for proc, path in zip(captures, paths):
            wait(lambda: path.exists() and path.stat().st_size >= 24, proc, f'capture {path.name}')
        return captures

    def close_captures(captures):
        for proc in captures:
            if proc.wait(timeout=32) != 0:
                raise RuntimeError('capture interrompue')

    def count_pcap(path):
        counts = {'arp': 0, 'icmp': 0, 'ttl63_icmp': 0, 'udp44555': 0, 'tcp44555': 0}
        data = path.read_bytes()
        if len(data) < 24 or data[:4] != b'\xd4\xc3\xb2\xa1':
            raise RuntimeError(f'PCAP absent ou invalide : {path.name}')
        pos = 24
        while pos < len(data):
            if pos + 16 > len(data):
                raise RuntimeError(f'en-tête PCAP tronqué : {path.name}')
            _, _, size, _ = struct.unpack_from('<IIII', data, pos); pos += 16
            if size > 65535 or pos + size > len(data):
                raise RuntimeError(f'trame PCAP tronquée : {path.name}')
            frame = data[pos:pos+size]; pos += size
            if len(frame) < 14:
                continue
            ether = int.from_bytes(frame[12:14], 'big')
            if ether == 0x0806:
                counts['arp'] += 1
            if ether != 0x0800 or len(frame) < 34:
                continue
            ip = frame[14:]; header = (ip[0] & 15) * 4
            if ip[0] >> 4 != 4 or header < 20 or len(ip) < header:
                continue
            if ip[9] == 1:
                counts['icmp'] += 1
                counts['ttl63_icmp'] += int(ip[8] == 63)
            if ip[9] in (6, 17) and len(ip) >= header+4:
                ports = (int.from_bytes(ip[header:header+2], 'big'), int.from_bytes(ip[header+2:header+4], 'big'))
                if 44555 in ports:
                    counts['tcp44555' if ip[9] == 6 else 'udp44555'] += 1
        return counts

    def verify_capture(label, transport, routed=False):
        counts = {side: count_pcap(a.evidence / f'{label}-{side}.pcap')
                  for side in ('tap-a', 'tap-b', 'underlay-a')}
        for side in ('tap-a', 'tap-b'):
            if not counts[side]['arp'] or not counts[side]['icmp']:
                raise RuntimeError(f'{label} {side} sans ARP ou ICMP')
            if routed and not counts[side]['ttl63_icmp']:
                raise RuntimeError(f'{label} {side} sans ICMP TTL 63')
        if not counts['underlay-a'][transport+'44555']:
            raise RuntimeError(f'{label} sans trafic {transport} sur underlay')
        result['phases'][label] = {'capture': counts, 'statut': 'PASS'}

    def server(fixture, label):
        cfg = {'schema_version': 1, 'revision': 1, 'listeners': [
            {'id': name, 'enabled': True, 'type': kind, 'bind': '198.18.0.1',
             'port': 44555, 'certificate_ref': 'configured'}
            for name, kind in [('quic', 'quic_udp'), ('tcp', 'tls_tcp')]]}
        config = a.evidence / (label + '-listeners.json')
        config.write_text(json.dumps(cfg))
        files = [str(fixture / name) for name in ('server.der', 'server-key.der', 'ca.der',
                 'policy.json', 'policy.sig', 'policy-public.bin')]
        proc = start(label, ['ip', 'netns', 'exec', ns['srv'], str(a.server), '198.18.0.1:44555', *files],
                     {'KVPN_LAB_LISTENERS_FILE': str(config), 'KVPN_LAB_ALLOWED_PEERS': '198.18.0.2,198.18.0.6',
                      'KVPN_LAB_POLICY_ORGANIZATION': 'org-lab', 'KVPN_LAB_POLICY_STATE': str(fixture / 'policy-state.log'),
                      'KVPN_LAB_POLICY_JOURNAL_KEY': str(fixture / 'journal-key.bin')})
        log = a.evidence / (label + '.stdout')
        wait(lambda: 'LAB_ONLY READY' in log.read_text(), proc, label)
        return proc

    def client(fixture, side, label, routed, expected):
        ip = '198.18.0.2' if side == 'a' else '198.18.0.6'
        hub = 'l2-' + side if routed else 'l2'
        iface = 'kvplab' + side
        proc = start(label, ['ip', 'netns', 'exec', ns[side], str(a.tap), iface,
                     '198.18.0.1:44555', 'localhost', str(fixture / 'ca.der'),
                     str(fixture / f'client-{side}.der'), str(fixture / f'client-{side}-key.der'),
                     'org-lab', hub], {'KVPN_LAB_LOCAL_IP': ip, 'KVPN_LAB_TRANSPORT_FALLBACK': 'LAB_ONLY'})
        log = a.evidence / (label + '.stderr')
        wait(lambda: run('ip', '-n', ns[side], 'link', 'show', 'dev', iface, check=False).returncode == 0,
             proc, label, 45)
        events = log.read_text()
        if f'"transport":"{expected}"' not in events.replace(' ', ''):
            raise RuntimeError(f'{label} transport différent de {expected}')
        number = 1 if side == 'a' else 2
        addr = ('192.0.2.2' if side == 'a' else '192.0.3.2') if routed else f'192.0.2.{number}'
        run('ip', '-n', ns[side], 'link', 'set', 'dev', iface, 'address', f'02:00:00:00:00:0{number}')
        run('ip', '-n', ns[side], 'addr', 'add', addr + '/24', 'dev', iface)
        run('ip', '-n', ns[side], 'link', 'set', iface, 'up')
        if routed:
            net, gateway = ('192.0.3.0/24', '192.0.2.1') if side == 'a' else ('192.0.2.0/24', '192.0.3.1')
            run('ip', '-n', ns[side], 'route', 'add', net, 'via', gateway, 'dev', iface)
        return proc

    def ping(label, routed):
        destinations = ('192.0.3.2', '192.0.2.2') if routed else ('192.0.2.2', '192.0.2.1')
        for side in ('a', 'b'):
            run('ip', '-n', ns[side], 'neigh', 'flush', 'dev', 'kvplab' + side)
        for side, destination in zip(('a', 'b'), destinations):
            out = run('ip', 'netns', 'exec', ns[side], 'ping', '-n', '-c', '2', '-W', '2', destination, timeout=12)
            (a.evidence / f'{label}-ping-{side}.txt').write_text(out.stdout)
            (a.evidence / f'{label}-neigh-{side}.txt').write_text(run('ip', '-n', ns[side], 'neigh', 'show').stdout)
        result['phases'][label] = 'PING_OK_CAPTURES_A_ANALYSER'

    try:
        for name in ns.values():
            run('ip', 'netns', 'add', name); created.append(name)
            run('ip', '-n', name, 'link', 'set', 'lo', 'up')
        for side, serverip, clientip in [('a', '198.18.0.1/30', '198.18.0.2/30'),
                                         ('b', '198.18.0.5/30', '198.18.0.6/30')]:
            run('ip', 'link', 'add', dev['s'+side], 'type', 'veth', 'peer', 'name', dev['c'+side])
            for endpoint, namespace, address in [(dev['s'+side], ns['srv'], serverip), (dev['c'+side], ns[side], clientip)]:
                run('ip', 'link', 'set', endpoint, 'netns', namespace)
                run('ip', '-n', namespace, 'addr', 'add', address, 'dev', endpoint)
                run('ip', '-n', namespace, 'link', 'set', endpoint, 'up')
        run('ip', '-n', ns['b'], 'route', 'add', '198.18.0.1/32', 'via', '198.18.0.5')
        for side in ns:
            (a.evidence / f'topologie-{side}.txt').write_text(run('ip', '-n', ns[side], '-br', 'addr').stdout + run('ip', '-n', ns[side], 'route').stdout)
            if 'default' in run('ip', '-n', ns[side], 'route').stdout:
                raise RuntimeError('route par défaut interdite')
        srv = server(a.fixture_l2, 'serveur-l2')
        clients = [client(a.fixture_l2, x, 'quic-l2-' + x, False, 'quic_udp') for x in ('a','b')]
        captures = capture('quic-l2'); ping('quic-l2', False)
        close_captures(captures); verify_capture('quic-l2', 'udp')
        for x in clients: stop(x)
        for side in ('a','b'):
            interface = dev['c'+side]
            run('ip', 'netns', 'exec', ns[side], 'tc', 'qdisc', 'add', 'dev', interface, 'root', 'handle', '1:', 'prio')
            run('ip', 'netns', 'exec', ns[side], 'tc', 'filter', 'add', 'dev', interface, 'parent', '1:', 'protocol', 'ip', 'prio', '1', 'u32', 'match', 'ip', 'protocol', '17', '0xff', 'match', 'ip', 'dport', '44555', '0xffff', 'action', 'drop')
        clients = [client(a.fixture_l2, x, 'tls-l2-' + x, False, 'tls_tcp') for x in ('a','b')]
        captures = capture('tls-l2', 25); ping('tls-l2', False)
        iperf = start('iperf-server', ['ip', 'netns', 'exec', ns['b'], 'iperf3', '-s', '-1', '-B', '192.0.2.2'])
        time.sleep(.5)
        benchmark = run('ip', 'netns', 'exec', ns['a'], 'iperf3', '-c', '192.0.2.2', '--bidir', '-t', '10', '-J', timeout=35)
        (a.evidence / 'iperf-bidir.json').write_text(benchmark.stdout)
        data = json.loads(benchmark.stdout)
        received = [data['end'][key] for key in ('sum_received', 'sum_received_bidir_reverse')]
        rates = [float(entry['bits_per_second']) for entry in received]
        for entry, rate in zip(received, rates):
            seconds = float(entry['seconds'])
            byte_count = int(entry['bytes'])
            if not math.isfinite(rate) or not math.isfinite(seconds) or seconds < 9 or byte_count <= 0:
                raise RuntimeError('mesure iperf incomplète ou invalide')
            if abs(byte_count * 8 / seconds - rate) > max(1, rate * .02):
                raise RuntimeError('mesure iperf incohérente')
        result['debit_bps_recus'] = rates
        if any(value < 100_000_000 for value in rates):
            raise RuntimeError('débit utile sous 100 Mbit/s dans au moins un sens')
        close_captures(captures); verify_capture('tls-l2', 'tcp')
        for x in clients: stop(x)
        stop(srv)
        srv = server(a.fixture_l3, 'serveur-l3')
        clients = [client(a.fixture_l3, x, 'tls-l3-' + x, True, 'tls_tcp') for x in ('a','b')]
        captures = capture('tls-l3'); ping('tls-l3', True)
        close_captures(captures); verify_capture('tls-l3', 'tcp', routed=True)
        for side in ('a','b'):
            run('ip', 'netns', 'exec', ns[side], 'tc', 'qdisc', 'del', 'dev', dev['c'+side], 'root')
        if any(x.poll() is not None for x in clients):
            raise RuntimeError('session TLS interrompue au rétablissement UDP')
        ping('tls-maintenu', True)
        stop(clients[0])
        clients[0] = client(a.fixture_l3, 'a', 'quic-l3-a', True, 'quic_udp')
        captures = capture('retour-quic-l3'); ping('retour-quic-l3', True)
        close_captures(captures); verify_capture('retour-quic-l3', 'udp', routed=True)
        result['resultat'] = 'PREUVES_CAPTUREES_VERIFICATION_FINALE_REQUISE'
    except Exception as exc:
        result['erreur'] = str(exc)
    finally:
        signal.alarm(0)
        for proc in reversed(procs):
            stop(proc)
        for f in handles:
            f.close()
        for name in reversed(created):
            run('ip', 'netns', 'del', name, check=False)
        remaining = run('ip', 'netns', 'list', check=False).stdout
        result['nettoyage'] = 'NAMESPACES_ABSENTS' if not any(n in remaining for n in created) else 'RESIDUS'
        (a.evidence / 'resultat.json').write_text(json.dumps(result, indent=2, ensure_ascii=False))
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result['resultat'].startswith('PREUVES_CAPTUREES') and result['nettoyage'] == 'NAMESPACES_ABSENTS' else 1


if __name__ == '__main__':
    sys.exit(main())
