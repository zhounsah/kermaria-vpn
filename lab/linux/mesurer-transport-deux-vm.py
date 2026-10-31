#!/usr/bin/env python3
"""LAB_ONLY : mesure expérimentale Streams/KVD1 entre deux VM QEMU isolées."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / 'lab/linux'
spec = importlib.util.spec_from_file_location('phase4vm', LAB / 'executer-labo-deux-vm.py')
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)
run, sha256, SerialShell = vm.run, vm.sha256, vm.SerialShell


def results(out, name, text):
    (out / name).write_text('\n'.join(line.rstrip() for line in text.splitlines()) + '\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'charge', 'iso', 'evidence'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    if os.geteuid() or not Path('/dev/kvm').exists() or not Path('/dev/net/tun').exists():
        raise SystemExit('LAB_ONLY : root, KVM et TUN requis')
    for b in (a.binary, a.charge):
        if not b.is_file() or ('statically linked' not in run('file', str(b)) and 'static-pie linked' not in run('file', str(b))):
            raise SystemExit(f'binaire statique absent : {b}')
    if not a.iso.is_file() or sha256(a.iso) != 'cdc1bc0efc64d8d611bf3733f54868172a545888dfd726f518bf279bcb0ff1af':
        raise SystemExit('ISO Alpine 3.24.3 invalide')
    if a.evidence.exists() and any(a.evidence.iterdir()):
        raise SystemExit('répertoire de preuve non vide')
    a.evidence.mkdir(parents=True, exist_ok=True)
    namespace = 'kvp5bench' + secrets.token_hex(2)
    tmp = Path(tempfile.mkdtemp(prefix='kvp-p5-bench-', dir='/var/tmp'))
    tmp.chmod(0o700)
    share = tmp / 'share'; share.mkdir()
    fixture = None; procs = []; consoles = []
    try:
        fixture = Path(run('python3', str(LAB / 'generer-identites-lab.py')).strip())
        if fixture.parent not in (Path('/tmp'), Path('/var/tmp')) or not fixture.name.startswith('kvplab-'):
            raise RuntimeError('fixture hors périmètre')
        for f in fixture.iterdir():
            if f.is_file(): shutil.copy2(f, share / f.name)
        shutil.copy2(a.binary, share / 'bench'); shutil.copy2(a.charge, share / 'charge')
        run('ip', 'netns', 'add', namespace)
        run('ip', '-n', namespace, 'link', 'set', 'lo', 'up')
        initial_mtu = os.environ.get('KVP_BENCH_INITIAL_MTU', '1500')
        if initial_mtu not in ('1280', '1500'): raise RuntimeError('MTU initial LAB_ONLY invalide')
        for label, addr in [('A', '198.18.0.1/30'), ('B', '198.18.0.5/30')]:
            dev = 'kvpctl' + label
            run('ip', 'netns', 'exec', namespace, 'ip', 'tuntap', 'add', 'dev', dev, 'mode', 'tap')
            run('ip', '-n', namespace, 'addr', 'add', addr, 'dev', dev)
            run('ip', '-n', namespace, 'link', 'set', dev, 'mtu', initial_mtu)
            run('ip', '-n', namespace, 'link', 'set', dev, 'up')
        run('ip', 'netns', 'exec', namespace, 'sysctl', '-w', 'net.ipv4.ip_forward=1')
        topology = run('ip', '-n', namespace, '-br', 'addr') + run('ip', '-n', namespace, 'route')
        if 'default' in topology or 'eth0' in topology: raise RuntimeError('isolation incorrecte')
        results(a.evidence, 'host-topology.txt', topology)
        for label in ('A', 'B'):
            sock = tmp / ('serial-' + label + '.sock')
            argv = ['ip', 'netns', 'exec', namespace, 'qemu-system-x86_64', '-name', 'KVP-P5-BENCH-' + label,
                    '-accel', 'kvm', '-cpu', 'qemu64', '-m', '768', '-cdrom', str(a.iso), '-boot', 'd',
                    '-drive', f'file=fat:ro:{share},format=raw,if=virtio,readonly=on',
                    '-netdev', f'tap,id=ctl,ifname=kvpctl{label},script=no,downscript=no',
                    '-device', f'virtio-net-pci,netdev=ctl,mac=52:54:00:00:05:0{1 if label == "A" else 2}',
                    '-display', 'none', '-monitor', 'none', '-serial', f'unix:{sock},server=on,wait=off', '-no-reboot']
            handle = (tmp / ('qemu-' + label + '.log')).open('w')
            procs.append((subprocess.Popen(argv, stdout=handle, stderr=subprocess.STDOUT), handle))
            s = SerialShell(sock); s.connect(); consoles.append(s)
        for label, shell in zip(('a', 'b'), consoles):
            shell.login(); shell.command('modprobe tun; mkdir -p /mnt/lab; mount -t vfat -o ro /dev/vda1 /mnt/lab')
            addr, route = ('198.18.0.2/30', '198.18.0.6/32 via 198.18.0.1') if label == 'a' else ('198.18.0.6/30', '198.18.0.2/32 via 198.18.0.5')
            shell.command(f'ip addr add {addr} dev eth0; ip link set eth0 up; ip route add {route} dev eth0')
            info = shell.command('ip -br addr; ip route; uname -a')
            if 'default' in info: raise RuntimeError('route invitée par défaut interdite')
            results(a.evidence, f'vm-{label}-topology.txt', info)
        results(a.evidence, 'processes.txt', '\n'.join(line for line in run('ps', '-eo', 'pid,ppid,cmd').splitlines() if 'qemu-system-x86_64 -name KVP-P5-BENCH-' in line).replace(str(tmp), '<temp>').replace(str(a.iso), '<iso>'))
        results(a.evidence, 'build.json', json.dumps({'mode':'LAB_ONLY', 'binary_sha256':sha256(a.binary), 'charge_sha256':sha256(a.charge), 'iso_sha256':sha256(a.iso), 'source_sha256':sha256(ROOT / 'crates/kvp-tap-linux/src/bin/kvp-transport-tap-lab.rs'), 'datagram_source_sha256':sha256(ROOT / 'crates/kvp-transport-quic/src/datagram.rs'), 'lock_sha256':sha256(ROOT / 'Cargo.lock'), 'charge_source_sha256':sha256(LAB / 'charge-transport-vm.c'), 'harness_sha256':sha256(Path(__file__))}, indent=2))
        server, client = consoles
        summary = []
        path_mtu = os.environ.get('KVP_BENCH_PATH_MTU')
        if path_mtu is not None and (not path_mtu.isascii() or not path_mtu.isdigit() or not 1280 <= int(path_mtu) <= 1500): raise RuntimeError('MTU LAB_ONLY invalide')
        bench_env = f'KVP_LAB_PATH_MTU={int(path_mtu)} ' if path_mtu else ''
        modes = os.environ.get('KVP_BENCH_MODES', 'stream,datagram').split(',')
        profiles = os.environ.get('KVP_BENCH_PROFILES', 'normal,loss1,loss5,mtu1280,mtu1280-loss1,mtu1280-loss5').split(',')
        if not modes or not set(modes) <= {'stream','datagram'} or not profiles or not set(profiles) <= {'normal','loss1','loss5','mtu1280','mtu1280-loss1','mtu1280-loss5'}: raise RuntimeError('sélection LAB_ONLY invalide')
        if os.environ.get('KVP_BENCH_DYNAMIC_MTU') == '1' and (modes != ['datagram'] or len(profiles) != 1 or profiles[0] not in ('normal', 'loss1', 'loss5') or path_mtu is not None or initial_mtu != '1500'):
            raise RuntimeError('LAB_ONLY dynamique : DATAGRAM, un profil 0/1/5 %, MTU initial 1500 et découverte activée requis')
        for mode in modes:
            print('LAB_ONLY mode', mode, flush=True)
            server.command(f'{bench_env}/mnt/lab/bench server {mode} kvplaba 198.18.0.2:44555 198.18.0.6:44555 /mnt/lab/ca.der /mnt/lab/server.der /mnt/lab/server-key.der /mnt/lab/client-b.der >/tmp/bench-a.log 2>&1 & echo $! >/tmp/bench.pid')
            time.sleep(0.5)
            client.command(f'{bench_env}/mnt/lab/bench client {mode} kvplabb 198.18.0.6:0 198.18.0.2:44555 /mnt/lab/ca.der /mnt/lab/client-b.der /mnt/lab/client-b-key.der /mnt/lab/client-b.der >/tmp/bench-b.log 2>&1 & echo $! >/tmp/bench.pid')
            for label, shell in (('a', server), ('b', client)):
                vm.wait_for_tap(shell, 'kvplab'+label)
                ip = '192.0.2.1' if label == 'a' else '192.0.2.2'
                shell.command(f'ip addr add {ip}/24 dev kvplab{label}; ip link set kvplab{label} up')
            for profile, q in [('normal', ['delay','0ms']), ('loss1',['loss','1%','seed','42']), ('loss5',['loss','5%','seed','42']), ('mtu1280',['delay','0ms']), ('mtu1280-loss1',['loss','1%','seed','42']), ('mtu1280-loss5',['loss','5%','seed','42'])]:
                if profile not in profiles: continue
                print('LAB_ONLY profil', mode, profile, flush=True)
                for dev in ('kvpctlA', 'kvpctlB'):
                    run('ip', '-n', namespace, 'link', 'set', dev, 'mtu', '1280' if profile.startswith('mtu1280') else '1500')
                    run('ip', 'netns', 'exec', namespace, 'tc', 'qdisc', 'replace', 'dev', dev, 'root', 'netem', *q)
                prefix = f'{mode}-{profile}'
                results(a.evidence,prefix+'-netem-before.txt', ''.join(run('ip','netns','exec',namespace,'tc','-s','qdisc','show','dev',d) for d in ('kvpctlA','kvpctlB')))
                for label, shell in (('a',server),('b',client)):
                    results(a.evidence, prefix+f'-resources-before-{label}.txt', shell.command('cat /proc/uptime; pid=$(cat /tmp/bench.pid); cat /proc/$pid/stat; cat /proc/$pid/status | grep -E "^(VmRSS|VmHWM|Threads):"'))
                    results(a.evidence, prefix+f'-net-before-{label}.txt', shell.command('ip -s link show dev eth0; ip route; cat /proc/net/snmp'))
                ping = client.command('ping -n -c 20 -i 0.1 -W 1 192.0.2.1; echo ping_exit=$?; true', 45)
                results(a.evidence, prefix+'-ping.txt', ping)
                rtts = sorted(float(x) for x in re.findall(r'time[=<]([0-9.]+)\s*ms', ping))
                percentiles = {f'p{n}':rtts[(len(rtts)-1)*n//100] for n in (50,95,99)} if rtts else {}
                record = {'mode':mode,'profile':profile,'rtt_ms':percentiles,'icmp_responses':len(rtts),'icmp_sent':20}
                for proto in ('tcp','udp'):
                    server.command(f'rm -f /tmp/charge-{proto}.status; ( /mnt/lab/charge server {proto} 192.0.2.1 27001 >/tmp/charge-{proto}.log 2>&1; echo $? >/tmp/charge-{proto}.status ) &')
                    time.sleep(.3)
                    captures = []
                    if proto == 'tcp' and os.environ.get('KVP_BENCH_CAPTURE') == '1':
                        for label, dev in (('a','kvpctlA'),('b','kvpctlB')):
                            log = (a.evidence/(prefix+'-capture-'+label+'.txt')).open('w')
                            proc = subprocess.Popen(['ip','netns','exec',namespace,'python3',str(LAB/'capturer-ethernet.py'),dev,str(a.evidence/(prefix+'-tcp-'+label+'.pcap')),'30' if os.environ.get('KVP_BENCH_DYNAMIC_MTU') == '1' else '15'],stdout=log,stderr=subprocess.STDOUT)
                            captures.append((proc,log))
                        time.sleep(.2)
                    if proto == 'tcp' and os.environ.get('KVP_BENCH_DYNAMIC_MTU') == '1':
                        # Marqueur apres premier envoi TCP effectif, puis transition en plein transfert.
                        client.command('rm -f /tmp/kvp-tcp-active /tmp/kvp-charge-status; ( KVP_LAB_SLOW_TCP=1 /mnt/lab/charge client tcp 192.0.2.1 27001 >/tmp/kvp-charge.log 2>&1; echo $? >/tmp/kvp-charge-status ) &')
                        marker = client.command('i=0; until test -f /tmp/kvp-tcp-active || test $i -ge 100; do sleep 0.1; i=$((i+1)); done; test -f /tmp/kvp-tcp-active && ! test -f /tmp/kvp-charge-status && echo TCP_ACTIVE || echo TCP_NOT_ACTIVE', 15)
                        if 'TCP_ACTIVE' not in marker: raise RuntimeError('TCP non actif avant baisse MTU')
                        before = time.time_ns()
                        for dev in ('kvpctlA', 'kvpctlB'):
                            run('ip', '-n', namespace, 'link', 'set', dev, 'mtu', '1280')
                        results(a.evidence, prefix+'-dynamic-transition.txt', marker + f'\ntransition_unix_ns={before}\n' + run('ip','-n',namespace,'-d','link','show'))
                        charge = client.command('i=0; until test -f /tmp/kvp-charge-status || test $i -ge 300; do sleep 0.1; i=$((i+1)); done; if test -f /tmp/kvp-charge-status; then echo charge_exit=$(cat /tmp/kvp-charge-status); else echo charge_exit=timeout; fi; cat /tmp/kvp-charge.log; true', 35)
                    else:
                        charge = client.command(f'/mnt/lab/charge client {proto} 192.0.2.1 27001; echo charge_exit=$?; true', 40)
                    for capture, log in captures:
                        capture.wait(timeout=35); log.close()
                    results(a.evidence, prefix+f'-{proto}-client.txt', charge)
                    collected = server.command(f'i=0; until test -f /tmp/charge-{proto}.status || test $i -ge 15; do sleep 1; i=$((i+1)); done; if test -f /tmp/charge-{proto}.status; then echo server_exit=$(cat /tmp/charge-{proto}.status); else echo server_exit=timeout; fi; cat /tmp/charge-{proto}.log; true', 20)
                    results(a.evidence, prefix+f'-{proto}-server.txt', collected)
                    record[proto] = {'client':charge.strip(), 'server':collected.strip()}
                for label, shell in (('a',server),('b',client)):
                    results(a.evidence, prefix+f'-resources-after-{label}.txt', shell.command('cat /proc/uptime; pid=$(cat /tmp/bench.pid); cat /proc/$pid/stat; cat /proc/$pid/status | grep -E "^(VmRSS|VmHWM|Threads):"'))
                    results(a.evidence, prefix+f'-net-after-{label}.txt', shell.command('ip -s link show dev eth0; ip route; cat /proc/net/snmp'))
                results(a.evidence,prefix+'-netem.txt', ''.join(run('ip','netns','exec',namespace,'tc','-s','qdisc','show','dev',d) for d in ('kvpctlA','kvpctlB')))
                summary.append(record)
            # Couper puis rétablir uniquement les deux liens du namespace isolé.
            for dev in ('kvpctlA', 'kvpctlB'):
                run('ip','netns','exec',namespace,'tc','qdisc','replace','dev',dev,'root','netem','loss','100%')
            lost = client.command('ping -n -c 3 -W 1 192.0.2.1; echo ping_exit=$?; true', 10)
            results(a.evidence, mode+'-cut.txt', lost)
            for dev in ('kvpctlA', 'kvpctlB'):
                run('ip','netns','exec',namespace,'tc','qdisc','replace','dev',dev,'root','netem','delay','0ms')
            time.sleep(2)
            restored = client.command('ping -n -c 3 -W 2 192.0.2.1; echo ping_exit=$?; true', 15)
            results(a.evidence, mode+'-restored.txt', restored)
            for shell in consoles:
                shell.command('kill $(cat /tmp/bench.pid); sleep 1; true')
            results(a.evidence, mode+'-bench-a.log', server.command('cat /tmp/bench-a.log'))
            results(a.evidence, mode+'-bench-b.log', client.command('cat /tmp/bench-b.log'))
            # Reconnexion explicite après arrêt des deux processus.
            server.command(f'{bench_env}/mnt/lab/bench server {mode} kvplaba 198.18.0.2:44555 198.18.0.6:44555 /mnt/lab/ca.der /mnt/lab/server.der /mnt/lab/server-key.der /mnt/lab/client-b.der >/tmp/reconnect-a.log 2>&1 & echo $! >/tmp/bench.pid')
            time.sleep(.5)
            client.command(f'{bench_env}/mnt/lab/bench client {mode} kvplabb 198.18.0.6:0 198.18.0.2:44555 /mnt/lab/ca.der /mnt/lab/client-b.der /mnt/lab/client-b-key.der /mnt/lab/client-b.der >/tmp/reconnect-b.log 2>&1 & echo $! >/tmp/bench.pid')
            for label, shell in (('a',server),('b',client)):
                vm.wait_for_tap(shell, 'kvplab'+label)
                ip = '192.0.2.1' if label == 'a' else '192.0.2.2'
                shell.command(f'ip addr add {ip}/24 dev kvplab{label}; ip link set kvplab{label} up')
            results(a.evidence, mode+'-reconnect.txt', client.command('ping -n -c 3 -W 2 192.0.2.1; echo ping_exit=$?; true', 15))
            for shell in consoles: shell.command('kill $(cat /tmp/bench.pid); sleep 1; true')
        results(a.evidence, 'summary.json', json.dumps(summary, indent=2))
    except Exception:
        for label, shell in zip(('a','b'), consoles): results(a.evidence, 'error-console-'+label+'.txt', shell.buffer[-5000:])
        raise
    finally:
        for shell in consoles:
            try: shell.send('poweroff')
            except OSError: pass
            shell.close()
        for proc, handle in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)
            handle.close()
        if namespace in run('ip','netns','list'): run('ip','netns','del',namespace)
        results(a.evidence,'cleanup.txt', f'namespace_absent={namespace not in run("ip","netns","list")}\nqemu_owned_alive={sum(p.poll() is None for p,_ in procs)}')
        if fixture and fixture.parent in (Path('/tmp'), Path('/var/tmp')) and fixture.name.startswith('kvplab-'): shutil.rmtree(fixture)
        if tmp.parent == Path('/var/tmp') and tmp.name.startswith('kvp-p5-bench-'): shutil.rmtree(tmp)

if __name__ == '__main__': main()
