#!/usr/bin/env python3
"""Real LAB_ONLY protocol traffic in new network/mount/PID namespaces.

No daemon is installed in the host. No physical interface, host route or DNS is changed.
Keys and full configurations stay in an external private runtime volume.
"""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import time
from prepare_linux_root import refresh_libraries

IP = "/usr/sbin/ip"
BASE = Path("/var/tmp/kvp-native-protocols-20261110")
RUNTIME = Path("/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/client-protocols-20261110/lab-runtime")


def run(args, *, data=None, ok=True, timeout=30):
    result = sp.run([str(a) for a in args], input=data, stdout=sp.PIPE, stderr=sp.PIPE, timeout=timeout)
    if ok and result.returncode:
        (RUNTIME / "last-error.txt").write_bytes(result.stderr)
        # Never include output of a key/config command in public failure reports.
        raise RuntimeError(f"Command failed ({result.returncode}): {args[0]} {args[1:3]}; {result.stderr.decode(errors='replace')[:160]}")
    return result


def ns(label, *args, **kw):
    return run([IP, "netns", "exec", label, *args], **kw)


def rootcmd(label, root, *args, **kw):
    return ns(label, shutil.which("chroot"), root, *args, **kw)


def write(root, name, content, private=False):
    path = root / name.lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    path.chmod(0o600 if private else 0o644)


def pair(tag, directory):
    labels = [tag + "a", tag + "b"]
    roots = [directory / label for label in labels]
    for label, root in zip(labels, roots):
        run([IP, "netns", "add", label])
        run(["/usr/bin/cp", "-a", directory / "template", root])
        run(["/usr/bin/mount", "--bind", "/dev", root / "dev"])
        run(["/usr/bin/mount", "--bind", "/dev/pts", root / "dev/pts"])
        run([IP, "-n", label, "link", "set", "lo", "up"])
    run([IP, "link", "add", "kvpa", "type", "veth", "peer", "name", "kvpb"])
    for i, label in enumerate(labels):
        link = "kvp" + "ab"[i]
        run([IP, "link", "set", link, "netns", label])
        run([IP, "-n", label, "addr", "add", f"198.18.80.{i+1}/30", "dev", link])
        run([IP, "-n", label, "link", "set", link, "up"])
    return labels, roots


def clean(labels, roots, processes):
    good = True
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except sp.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    for label in labels:
        result = run([IP, "netns", "pids", label], ok=False)
        for value in result.stdout.split():
            pid = int(value)
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
    time.sleep(0.15)
    for root in roots:
        if (root / "dev").exists():
            good &= run(["/usr/bin/umount", root / "dev/pts"], ok=False).returncode == 0
            good &= run(["/usr/bin/umount", root / "dev"], ok=False).returncode == 0
    for label in labels:
        run([IP, "netns", "delete", label], ok=False)
    return good


def ping(label, address, source=None, success=True):
    args = ["/usr/bin/ping", "-n", "-c", "3", "-W", "1"]
    if source:
        args += ["-I", source]
    result = ns(label, *args, address, ok=False, timeout=7)
    if success and (result.returncode != 0 or b"3 received" not in result.stdout):
        raise RuntimeError("Real bidirectional ICMP failed")
    if not success and result.returncode == 0:
        raise RuntimeError("Unexpected unprotected/unauthorized traffic")
    return result.stdout.decode(errors="replace")


def wireguard(directory):
    labels, roots, processes = [], [], []
    result = {"protocol": "wireguard", "implementation": "Linux kernel WireGuard + official wg", "passed": False}
    try:
        labels, roots = pair("wg", directory)
        public = []
        for label, root in zip(labels, roots):
            private = rootcmd(label, root, "/usr/bin/wg", "genkey").stdout
            public.append(rootcmd(label, root, "/usr/bin/wg", "pubkey", data=private).stdout.decode().strip())
            write(root, "run/private", private.decode(), True)
        for i, (label, root) in enumerate(zip(labels, roots)):
            remote = 2 - i
            ns(label, IP, "link", "add", "kvpwg", "type", "wireguard")
            write(root, "run/wg.conf", f"[Interface]\nPrivateKey = {(root/'run/private').read_text().strip()}\nListenPort = 51820\n[Peer]\nPublicKey = {public[1-i]}\nAllowedIPs = 10.254.82.{remote}/32\nEndpoint = 198.18.80.{remote}:51820\nPersistentKeepalive = 1\n", True)
            rootcmd(label, root, "/usr/bin/wg", "setconf", "kvpwg", "/run/wg.conf")
            ns(label, IP, "addr", "add", f"10.254.82.{i+1}/32", "dev", "kvpwg")
            ns(label, IP, "link", "set", "kvpwg", "up")
            ns(label, IP, "route", "add", f"10.254.82.{remote}/32", "dev", "kvpwg")
        ping(labels[0], "10.254.82.2", "kvpwg")
        ping(labels[1], "10.254.82.1", "kvpwg")
        evidence = []
        for label, root in zip(labels, roots):
            hs = rootcmd(label, root, "/usr/bin/wg", "show", "kvpwg", "latest-handshakes").stdout.decode().split()
            tx = rootcmd(label, root, "/usr/bin/wg", "show", "kvpwg", "transfer").stdout.decode().split()
            assert len(hs) == 2 and int(hs[1]) >= int(time.time()) - 120
            assert len(tx) == 3 and int(tx[1]) > 0 and int(tx[2]) > 0
            evidence.append({"handshake_age_s": int(time.time()) - int(hs[1]), "rx": int(tx[1]), "tx": int(tx[2])})
        # Revocation removes the exact peer, then the same forced path must fail.
        rootcmd(labels[0], roots[0], "/usr/bin/wg", "set", "kvpwg", "peer", public[1], "remove")
        ping(labels[0], "10.254.82.2", "kvpwg", success=False)
        result.update(passed=True, bidirectional_icmp="3/3 each way", observations=evidence, revoked_traffic_denied=True)
    finally:
        result["cleanup"] = clean(labels, roots, processes)
    return result


def certificate(root, identity, ca):
    key, csr, crt, ext = [root / "run" / ("identity." + suffix) for suffix in ["key", "csr", "crt", "ext"]]
    run(["/usr/bin/openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", csr, "-subj", f"/CN={identity}"])
    ext.write_text(f"subjectAltName=DNS:{identity}\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n")
    run(["/usr/bin/openssl", "x509", "-req", "-in", csr, "-CA", ca / "ca.crt", "-CAkey", ca / "ca.key", "-CAcreateserial", "-days", "1", "-extfile", ext, "-out", crt])
    shutil.copy2(key, root / "etc/swanctl/private/identity.pem")
    shutil.copy2(crt, root / "etc/swanctl/x509/identity.pem")
    shutil.copy2(ca / "ca.crt", root / "etc/swanctl/x509ca/ca.pem")
    key.chmod(0o600)
    (root / "etc/swanctl/private/identity.pem").chmod(0o600)


def start_charon(label, root, processes):
    write(root, "etc/strongswan.conf", """charon {
 load_modular = no
 load = random nonce x509 pubkey pkcs1 pkcs8 pem openssl gmp kernel-netlink socket-default vici
 install_routes = yes
 filelog {
  stderr {
   default = 1
   flush_line = yes
  }
 }
 plugins {
  vici {
   socket = unix:///run/charon.vici
  }
 }
}
""")
    output = (root / "var/log/daemon.txt").open("wb")
    process = sp.Popen([IP, "netns", "exec", label, shutil.which("chroot"), str(root), "/usr/lib/ipsec/charon"], stdout=output, stderr=output)
    processes.append(process)
    for _ in range(60):
        if (root / "run/charon.vici").exists():
            return
        if process.poll() is not None:
            raise RuntimeError("charon startup failed; private runtime log retained")
        time.sleep(0.1)
    raise RuntimeError("charon startup timeout")


def swan(label, root, *args, ok=True):
    return rootcmd(label, root, "/usr/sbin/swanctl", *args, "--uri", "unix:///run/charon.vici", ok=ok, timeout=20)


def ipsec(directory, l2tp=False):
    labels, roots, processes = [], [], []
    protocol = "l2tp_ipsec" if l2tp else "ikev2"
    result = {"protocol": protocol, "implementation": "strongSwan 6 + Linux XFRM" + (" + xl2tpd/pppd" if l2tp else ""), "passed": False}
    try:
        labels, roots = pair("l2" if l2tp else "ik", directory)
        ca = directory / (protocol + "-ca")
        ca.mkdir(mode=0o700)
        run(["/usr/bin/openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", ca / "ca.key", "-out", ca / "ca.crt", "-days", "1", "-subj", "/CN=Kermaria LAB_ONLY ephemeral CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        for i, root in enumerate(roots):
            certificate(root, f"vpn-{'ab'[i]}.lab.invalid", ca)
            remote = 2 - i
            if l2tp:
                local_ts, remote_ts = "dynamic[17/1701]", "dynamic[17/1701]"
            else:
                local_ts, remote_ts = f"10.254.81.{i+1}/32", f"10.254.81.{remote}/32"
                ns(labels[i], IP, "addr", "add", local_ts, "dev", "lo")
            write(root, "etc/swanctl/swanctl.conf", f"""connections {{
 tunnel {{
  version = {1 if l2tp else 2}
  local_addrs = 198.18.80.{i+1}
  remote_addrs = 198.18.80.{remote}
  proposals = {'aes256-sha256-modp2048' if l2tp else 'aes256gcm16-prfsha256-ecp256'}
  local {{
   auth = pubkey
   certs = identity.pem
   id = vpn-{'ab'[i]}.lab.invalid
  }}
  remote {{
   auth = pubkey
   id = vpn-{'ba'[i]}.lab.invalid
  }}
  children {{
   data {{
    local_ts = {local_ts}
    remote_ts = {remote_ts}
    mode = {'transport' if l2tp else 'tunnel'}
    esp_proposals = {'aes256-sha256' if l2tp else 'aes256gcm16-ecp256'}
    start_action = none
    dpd_action = clear
   }}
  }}
 }}
}}
""")
            start_charon(labels[i], root, processes)
            swan(labels[i], root, "--load-all")
        if not l2tp:
            ping(labels[0], "10.254.81.2", "10.254.81.1", success=False)
        negotiated = swan(labels[0], roots[0], "--initiate", "--child", "data").stdout.decode()
        if "established" not in negotiated:
            (RUNTIME / "last-negotiate.txt").write_text(negotiated)
            raise RuntimeError("IPsec child not established")
        sas = swan(labels[0], roots[0], "--list-sas").stdout.decode()
        if "ESTABLISHED" not in sas or ("IKEv1" if l2tp else "IKEv2") not in sas or "INSTALLED" not in sas:
            raise RuntimeError("Negotiated protocol/child evidence missing")
        result["negotiated"] = "IKEv1 + ESP transport" if l2tp else "IKEv2 + ESP tunnel"
        if l2tp:
            l2tp_traffic(labels, roots, processes)
        else:
            ping(labels[0], "10.254.81.2", "10.254.81.1")
            ping(labels[1], "10.254.81.1", "10.254.81.2")
        # XFRM stats prove traffic used the actual encrypted child, not just an IKE handshake.
        counters = swan(labels[0], roots[0], "--list-sas").stdout.decode()
        if not re.search(r"[1-9][0-9]* bytes", counters):
            raise RuntimeError("No protected data counter")
        swan(labels[0], roots[0], "--terminate", "--ike", "tunnel")
        if l2tp:
            ping(labels[0], "10.254.83.2", "ppp0", success=False)
        else:
            ping(labels[0], "10.254.81.2", "10.254.81.1", success=False)
        result.update(passed=True, bidirectional_icmp="3/3 each way", protected_bytes_observed=True,
                      rejected_without_session=True)
    finally:
        result["cleanup"] = clean(labels, roots, processes)
    return result


def l2tp_traffic(labels, roots, processes, *, server_address="198.18.80.2"):
    server_address = ipaddress.IPv4Address(server_address)
    # Explicit IPsec-only firewall at both ends; the clear UDP path is denied.
    for label, root in zip(labels, roots):
        firewall = "/usr/sbin/iptables-nft"
        rootcmd(label, root, firewall, "-A", "INPUT", "-p", "udp", "--dport", "1701", "-m", "policy", "--dir", "in", "--pol", "ipsec", "-j", "ACCEPT")
        rootcmd(label, root, firewall, "-A", "INPUT", "-p", "udp", "--dport", "1701", "-j", "DROP")
        rootcmd(label, root, firewall, "-A", "OUTPUT", "-p", "udp", "--dport", "1701", "-m", "policy", "--dir", "out", "--pol", "none", "-j", "DROP")
    secret = os.urandom(32).hex()
    for i, root in enumerate(roots):
        # Used only inside this disposable volume, never printed or committed.
        write(root, "etc/ppp/chap-secrets", f'"lab-client" "lab-server" "{secret}" *\n', True)
        write(root, "etc/ppp/options.kvp", f"ipcp-accept-local\nipcp-accept-remote\nnoauth\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrefuse-eap\n{'require-mschap-v2' if i == 1 else 'user lab-client'}\n{'name lab-server' if i == 1 else 'name lab-client'}\n{'password ' + secret if i == 0 else ''}\nlogfile /var/log/ppp.log\nhide-password\nmtu 1280\nmru 1280\nnodefaultroute\nnoipv6\nnoccp\nnoipdefault\n", True)
        section = f"""[lac kvp]
lns = {server_address}
pppoptfile = /etc/ppp/options.kvp
length bit = yes
""" if i == 0 else """[lns default]
ip range = 10.254.83.1-10.254.83.1
local ip = 10.254.83.2
require authentication = yes
pppoptfile = /etc/ppp/options.kvp
length bit = yes
"""
        write(root, "etc/xl2tpd/xl2tpd.conf", "[global]\nport = 1701\n" + section)
        output = (root / "var/log/xl2tpd.log").open("wb")
        process = sp.Popen([IP, "netns", "exec", labels[i], shutil.which("chroot"), str(root), "/usr/sbin/xl2tpd", "-D", "-c", "/etc/xl2tpd/xl2tpd.conf", "-p", "/run/xl2tpd.pid", "-C", "/run/xl2tpd-control"], stdout=output, stderr=output)
        processes.append(process)
    fifo = roots[0] / "run/xl2tpd-control"
    for _ in range(50):
        if fifo.exists():
            break
        if any(p.poll() is not None for p in processes[-2:]):
            raise RuntimeError("xl2tpd startup failed")
        time.sleep(0.1)
    descriptor = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
    os.write(descriptor, b"c kvp\n")
    os.close(descriptor)
    for _ in range(100):
        links = ns(labels[0], IP, "-j", "addr").stdout.decode()
        if "10.254.83.1" in links:
            break
        time.sleep(0.1)
    ping(labels[0], "10.254.83.2", "ppp0")
    ping(labels[1], "10.254.83.1", "ppp0")


def snapshot():
    return {name: run([IP, "-j", *args]).stdout.decode() for name, args in
            [("links", ["link"]), ("routes4", ["-4", "route", "show", "table", "all"]), ("routes6", ["-6", "route", "show", "table", "all"])]}


def inner(args):
    # Isolate the namespace registry too: /run/netns is never the host's registry.
    run(["/usr/bin/mount", "--make-rprivate", "/"])
    Path("/run/netns").mkdir(exist_ok=True)
    run(["/usr/bin/mount", "-t", "tmpfs", "tmpfs", "/run/netns"])
    directory = BASE / "disk" / args.run_id
    directory.mkdir(mode=0o700)
    run(["/usr/bin/cp", "-a", BASE / "disk/template", directory / "template"])
    outcomes = []
    for mode in args.protocols:
        try:
            result = wireguard(directory) if mode == "wireguard" else ipsec(directory, mode == "l2tp_ipsec")
        except Exception as error:
            result = {"protocol": mode, "passed": False, "error_type": type(error).__name__, "error": str(error)}
        outcomes.append(result)
        print(json.dumps(result), flush=True)
    (RUNTIME / (args.run_id + ".json")).write_text(json.dumps({"scope": "LAB_ONLY_LINUX_PROTOCOL_INTEROP_NOT_WINDOWS_CLIENT", "results": outcomes}, indent=2))
    return 0 if all(r.get("passed") and r.get("cleanup") for r in outcomes) else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", action="store_true", required=True)
    parser.add_argument("--inner", action="store_true")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--protocols", nargs="+", choices=["wireguard", "ikev2", "l2tp_ipsec"], required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9-]{1,64}", args.run_id) or os.geteuid() != 0:
        raise RuntimeError("Invalid lab scope")
    if args.inner:
        return inner(args)
    before = snapshot()
    mount = BASE / "disk"
    run(["/usr/bin/mount", "-o", "loop,nosuid", RUNTIME / "lab.ext4", mount])
    try:
        # Complete the userspace with independently hash-checked distribution packages.
        for package in sorted((RUNTIME / "packages").glob("*.deb")):
            run(["/usr/bin/dpkg-deb", "--extract", package, mount / "template"])
        shutil.copy2(Path("/lib/x86_64-linux-gnu/libgcc_s.so.1").resolve(), mount / "template/usr/lib/x86_64-linux-gnu/libgcc_s.so.1")
        write(mount / "template", "etc/passwd", "root:x:0:0:LAB_ONLY:/root:/usr/bin/bash\n")
        write(mount / "template", "etc/group", "root:x:0:\n")
        write(mount / "template", "etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")
        crypto = mount / "template/usr/lib/x86_64-linux-gnu/ossl-modules"
        crypto.mkdir(parents=True, exist_ok=True)
        shutil.copy2("/usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so", crypto / "legacy.so")
        refresh_libraries(mount / "template")
        rc = sp.call(["/usr/bin/unshare", "--mount", "--net", "--pid", "--fork", sys.executable,
                      str(Path(__file__).resolve()), "--lab-only", "--inner", "--run-id", args.run_id, "--protocols", *args.protocols])
    finally:
        run(["/usr/bin/umount", mount])
    after = snapshot()
    unchanged = before == after
    (RUNTIME / (args.run_id + "-host.json")).write_text(json.dumps({"host_network_unchanged": unchanged,
        "before_sha256": hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest(),
        "after_sha256": hashlib.sha256(json.dumps(after, sort_keys=True).encode()).hexdigest()}, indent=2))
    print("HOST_NETWORK_UNCHANGED=" + str(unchanged), flush=True)
    return rc if unchanged else 2


if __name__ == "__main__":
    sys.exit(main())
