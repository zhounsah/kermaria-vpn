#!/usr/bin/env python3
"""LAB_ONLY : DATAGRAM et MTU dynamique dans deux namespaces éphémères."""
import argparse, json, os, secrets, shutil, signal, subprocess, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / 'lab/linux'

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'charge', 'evidence'): p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--loss', choices=('0', '1', '5'), required=True)
    a = p.parse_args()
    if os.geteuid() or not Path('/dev/net/tun').exists(): raise SystemExit('LAB_ONLY : root et TUN requis')
    if not a.binary.is_file() or not a.charge.is_file(): raise SystemExit('binaires absents')
    if a.evidence.exists() and any(a.evidence.iterdir()): raise SystemExit('preuve non vide')
    a.evidence.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(2); ns = ['kvp7a'+token, 'kvp7b'+token]
    dev = ['kvp7a'+token, 'kvp7b'+token]
    procs = []; handles = []; fixture = None
    def run(*args): return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True).stdout
    def write(name, data): (a.evidence / name).write_text(data, encoding='utf8')
    def start(name, *args):
        f = (a.evidence / name).open('w'); handles.append(f)
        proc = subprocess.Popen(args, stdout=f, stderr=subprocess.STDOUT); procs.append(proc); return proc
    def n(label, *args): return run('ip', 'netns', 'exec', ns[label], *args)
    try:
        fixture = Path(run('python3', str(LAB/'generer-identites-lab.py')).strip())
        if fixture.parent != Path('/tmp') or not fixture.name.startswith('kvplab-'): raise RuntimeError('fixture invalide')
        for x in ns: run('ip','netns','add',x)
        run('ip','link','add',dev[0],'type','veth','peer','name',dev[1])
        for i in range(2):
            run('ip','link','set',dev[i],'netns',ns[i]); n(i,'ip','link','set','lo','up')
            n(i,'ip','addr','add',f'198.18.0.{i+1}/30','dev',dev[i])
            n(i,'ip','link','set',dev[i],'mtu','1500','up')
            q = ['delay','0ms'] if a.loss == '0' else ['loss',a.loss+'%','seed','42']
            n(i,'tc','qdisc','add','dev',dev[i],'root','netem',*q)
        write('topology.txt', ''.join(n(i,'ip','-br','addr')+n(i,'ip','route') for i in range(2)))
        write('versions.txt', run('uname','-a')+run('ip','-Version')+run('tc','-V'))
        files = [ROOT/'Cargo.lock', ROOT/'crates/kvp-transport-quic/src/datagram.rs', ROOT/'crates/kvp-transport-quic/src/lib.rs', ROOT/'crates/kvp-tap-linux/src/bin/kvp-transport-tap-lab.rs', LAB/'charge-transport-vm.c', Path(__file__), a.binary, a.charge]
        write('sha256.txt', run('sha256sum',*[str(f) for f in files]))
        write('netem-before.txt', ''.join(n(i,'tc','-s','qdisc','show','dev',dev[i]) for i in range(2)))
        server = start('bench-a.log','ip','netns','exec',ns[0],str(a.binary),'server','datagram','kvplaba','198.18.0.1:44555','198.18.0.2:44555',str(fixture/'ca.der'),str(fixture/'server.der'),str(fixture/'server-key.der'),str(fixture/'client-b.der'))
        time.sleep(.5)
        client = start('bench-b.log','ip','netns','exec',ns[1],str(a.binary),'client','datagram','kvplabb','198.18.0.2:0','198.18.0.1:44555',str(fixture/'ca.der'),str(fixture/'client-b.der'),str(fixture/'client-b-key.der'),str(fixture/'client-b.der'))
        for i in range(2):
            tap = 'kvplaba' if i == 0 else 'kvplabb'
            for _ in range(100):
                if subprocess.run(['ip','netns','exec',ns[i],'ip','link','show',tap],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode == 0: break
                if server.poll() is not None or client.poll() is not None: raise RuntimeError('banc termine avant TAP')
                time.sleep(.1)
            else: raise RuntimeError('TAP absent')
            n(i,'ip','addr','add',f'192.0.2.{i+1}/24','dev',tap); n(i,'ip','link','set',tap,'up')
        write('ping-before.txt', subprocess.run(['ip','netns','exec',ns[1],'ping','-n','-c','5','-W','1','192.0.2.1'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout)
        captures = [start('capture-'+str(i)+'.txt','ip','netns','exec',ns[i],'python3',str(LAB/'capturer-ethernet.py'),dev[i],str((a.evidence / ('control-'+str(i)+'.pcap')).resolve()),'30') for i in range(2)]
        tcpserver = start('tcp-server.txt','ip','netns','exec',ns[0],str(a.charge),'server','tcp','192.0.2.1','27001')
        marker = Path('/tmp/kvp-tcp-active'); marker.unlink(missing_ok=True)
        time.sleep(.3)
        env = dict(os.environ); env['KVP_LAB_SLOW_TCP']='1'
        f = (a.evidence/'tcp-client.txt').open('w'); handles.append(f)
        tcpclient = subprocess.Popen(['ip','netns','exec',ns[1],str(a.charge),'client','tcp','192.0.2.1','27001'],stdout=f,stderr=subprocess.STDOUT,env=env); procs.append(tcpclient)
        deadline = time.monotonic()+12
        while not marker.exists() and tcpclient.poll() is None and time.monotonic()<deadline: time.sleep(.01)
        if not marker.exists() or tcpclient.poll() is not None: raise RuntimeError('TCP non actif avant transition')
        transition = time.time_ns()
        for i in range(2): n(i,'ip','link','set',dev[i],'mtu','1280')
        write('transition.json', json.dumps({'mode':'LAB_ONLY','tcp_first_send_marker':True,'client_running':True,'unix_ns':transition,'before_mtu':1500,'after_mtu':1280,'loss_percent':int(a.loss)},indent=2)+'\n')
        write('links-after.txt', ''.join(n(i,'ip','-d','link','show','dev',dev[i]) for i in range(2)))
        try: client_exit = tcpclient.wait(timeout=35)
        except subprocess.TimeoutExpired: tcpclient.kill(); client_exit = 'timeout'
        try: server_exit = tcpserver.wait(timeout=10)
        except subprocess.TimeoutExpired: tcpserver.kill(); server_exit = 'timeout'
        write('tcp-exit.json',json.dumps({'client':client_exit,'server':server_exit},indent=2)+'\n')
        write('ping-after.txt', subprocess.run(['ip','netns','exec',ns[1],'ping','-n','-c','5','-W','1','192.0.2.1'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout)
        udpserver = start('udp-server.txt','ip','netns','exec',ns[0],str(a.charge),'server','udp','192.0.2.1','27001')
        time.sleep(.3)
        u = subprocess.run(['ip','netns','exec',ns[1],str(a.charge),'client','udp','192.0.2.1','27001'],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20)
        write('udp-client.txt',u.stdout + f'client_exit={u.returncode}\n')
        udp_exit=udpserver.wait(timeout=10); write('udp-exit.json',json.dumps({'server':udp_exit})+'\n')
        for capture in captures: capture.wait(timeout=35)
        write('netem-after.txt', ''.join(n(i,'tc','-s','qdisc','show','dev',dev[i]) for i in range(2)))
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
        for f in handles: f.close()
        for x in ns: subprocess.run(['ip','netns','del',x],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        listed = run('ip','netns','list')
        write('cleanup.json',json.dumps({'namespaces':ns,'namespaces_absent':all(x not in listed for x in ns),'owned_processes_alive':sum(p.poll() is None for p in procs)},indent=2)+'\n')
        Path('/tmp/kvp-tcp-active').unlink(missing_ok=True)
        if fixture and fixture.parent == Path('/tmp') and fixture.name.startswith('kvplab-'): shutil.rmtree(fixture)

if __name__ == '__main__': main()
