#!/usr/bin/env python3
"""Serve ONLY the isolated network namespace belonging to this campaign's QEMU.

Adds a private TAP and a single virtual NIC to the identified disposable guest.
There is no forwarding, default route, physical bridge, HOME.BZH or remote shell.
"""
import argparse
import functools
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import subprocess as sp
import threading
import time
from run_linux_lab import BASE, RUNTIME, run, write, snapshot
from speedtest_server import SpeedServer


def qmp(command):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(str(BASE / "windows-qmp.sock"))
        stream = sock.makefile("rwb", buffering=0)
        stream.readline()
        for request in [{"execute": "qmp_capabilities"}, command]:
            stream.write(json.dumps(request).encode() + b"\n")
            while True:
                result = json.loads(stream.readline())
                if "error" in result:
                    raise RuntimeError("QMP: " + result["error"]["desc"])
                if "return" in result:
                    break
        return result["return"]


def child(root, command, processes, logname):
    output = (root / "var/log" / logname).open("wb")
    process = sp.Popen(["chroot", str(root), *command], stdout=output, stderr=output, start_new_session=True)
    processes.append(process)
    return process


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", action="store_true", required=True)
    parser.add_argument("--minutes", type=int, default=30)
    parser.add_argument("--resume-owned", action="store_true")
    parser.add_argument("--speedtest", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.minutes <= 60 or os.geteuid() != 0:
        raise RuntimeError("Invalid lab scope")
    pid = int((BASE / "windows-qemu.pid").read_text())
    cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
    if b"qemu-system-x86_64" not in cmd or b"KVP-NATIVE-LAB-20261110" not in cmd or not any(name in cmd for name in [b"windows-server2025-02.raw", b"windows-trial-"]):
        raise RuntimeError("Exact disposable QEMU identity not proven")
    own_net = os.open("/proc/self/ns/net", os.O_RDONLY)
    qemu_net = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
    if os.fstat(own_net).st_ino == os.fstat(qemu_net).st_ino:
        raise RuntimeError("Guest is in host network namespace")
    before = snapshot()
    run(["mount", "--make-rprivate", "/"])
    mount = BASE / "disk"
    run(["mount", "-o", "loop,nosuid", RUNTIME / "lab.ext4", mount])
    root = mount / "windows-gateway-01/root"
    processes = []
    summary = {"mode": "LAB_ONLY_WINDOWS_INTEROP", "guest_pid": pid, "server_to_client": []}
    speed_servers = []
    speed_lock = threading.Lock()
    summary["speedtests"] = []
    httpd = None
    mounted = False
    tap_created = False
    netdev_created = False
    nic_created = False
    try:
        os.setns(qemu_net, 0)
        links = json.loads(run(["ip", "-j", "link"]).stdout)
        if args.resume_owned:
            previous = json.loads((RUNTIME / "windows-gateway-results.json").read_text())
            expected = {(x["ifname"], x["ifindex"], x.get("address")) for x in previous["lab_links_at_stop"]}
            actual = {(x["ifname"], x["ifindex"], x.get("address")) for x in links}
            if previous["guest_pid"] != pid or actual != expected or {x["ifname"] for x in links} != {"lo", "kvp-win-tap", "kvpwg"}:
                raise RuntimeError("Ownership ledger does not match disposable namespace")
            nic_created = True
        else:
            if [link["ifname"] for link in links] != ["lo"]:
                raise RuntimeError("Disposable namespace unexpectedly contains interfaces")
            run(["ip", "link", "set", "lo", "up"])
            run(["ip", "tuntap", "add", "dev", "kvp-win-tap", "mode", "tap"])
            tap_created = True
            run(["ip", "addr", "add", "198.18.90.1/30", "dev", "kvp-win-tap"])
            run(["ip", "link", "set", "kvp-win-tap", "up"])
            run(["ip", "addr", "add", "10.254.84.1/32", "dev", "lo"])
            qmp({"execute": "netdev_add", "arguments": {"type": "tap", "id": "kvpwin", "ifname": "kvp-win-tap", "script": "no", "downscript": "no"}})
            netdev_created = True
            qmp({"execute": "device_add", "arguments": {"driver": "e1000e", "bus": "kvpport", "netdev": "kvpwin", "id": "kvpnic", "mac": "52:54:00:4b:56:50"}})
            nic_created = True
        run(["mount", "--bind", "/dev", root / "dev"])
        run(["mount", "--bind", "/dev/pts", root / "dev/pts"])
        mounted = True
        def tool(*command, **kwargs):
            return run(["chroot", root, *command], **kwargs)
        def firewall(*arguments):
            tool("/usr/sbin/iptables-nft", *arguments)
        for chain in ["INPUT", "OUTPUT", "FORWARD"]:
            firewall("-P", chain, "DROP")
        for chain in ["INPUT", "OUTPUT"]:
            firewall("-A", chain, "-i" if chain == "INPUT" else "-o", "lo", "-j", "ACCEPT")
            firewall("-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
        for port in ["500", "4500", "51820"]:
            firewall("-A", "INPUT", "-s", "198.18.90.2", "-p", "udp", "--dport", port, "-j", "ACCEPT")
            firewall("-A", "OUTPUT", "-d", "198.18.90.2", "-p", "udp", "--sport", port, "-j", "ACCEPT")
        firewall("-A", "INPUT", "-s", "198.18.90.2", "-p", "50", "-j", "ACCEPT")
        firewall("-A", "OUTPUT", "-d", "198.18.90.2", "-p", "50", "-j", "ACCEPT")
        firewall("-A", "INPUT", "-s", "198.18.90.2", "-p", "tcp", "--dport", "8080", "-j", "ACCEPT")
        firewall("-A", "OUTPUT", "-d", "198.18.90.2", "-p", "tcp", "--dport", "5985", "-j", "ACCEPT")
        for chain, direction in [("INPUT", "in"), ("OUTPUT", "out")]:
            firewall("-A", chain, "-p", "udp", "--dport", "1701", "-m", "policy", "--dir", direction, "--pol", "ipsec", "-j", "ACCEPT")
            for subnet, interface in [("10.254.85.0/30", "ppp+"), ("10.254.86.0/30", "kvpwg")]:
                firewall("-A", chain, "-i" if chain == "INPUT" else "-o", interface, "-p", "icmp", "-s", subnet, "-d", subnet, "-j", "ACCEPT")
            firewall("-A", chain, "-p", "icmp", "-s", "10.254.84.0/30", "-d", "10.254.84.0/30", "-m", "policy", "--dir", direction, "--pol", "ipsec", "-j", "ACCEPT")
        if args.speedtest:
            firewall("-A", "INPUT", "-s", "198.18.90.2", "-d", "198.18.90.1", "-p", "tcp", "--dport", "5201", "-j", "ACCEPT")
            firewall("-A", "INPUT", "-s", "198.18.90.2", "-p", "icmp", "-j", "ACCEPT")
            for chain, direction in [("INPUT", "in"), ("OUTPUT", "out")]:
                for subnet, interface in [("10.254.85.0/30", "ppp+"), ("10.254.86.0/30", "kvpwg")]:
                    firewall("-A", chain, "-i" if chain == "INPUT" else "-o", interface, "-p", "tcp", "-s", subnet, "-d", subnet, "-j", "ACCEPT")
                firewall("-A", chain, "-p", "tcp", "-s", "10.254.84.0/30", "-d", "10.254.84.0/30", "-m", "policy", "--dir", direction, "--pol", "ipsec", "-j", "ACCEPT")
        if not args.resume_owned:
            run(["ip", "link", "add", "kvpwg", "type", "wireguard"])
            tool("/usr/bin/wg", "setconf", "kvpwg", "/run/wg.conf")
            run(["ip", "addr", "add", "10.254.86.1/32", "dev", "kvpwg"])
            run(["ip", "link", "set", "kvpwg", "up"])
            run(["ip", "route", "add", "10.254.86.2/32", "dev", "kvpwg"])
        write(root, "etc/strongswan.conf", "charon {\n load_modular = no\n load = random nonce x509 pubkey pkcs1 pkcs8 pem openssl kernel-netlink socket-default vici\n install_routes = yes\n filelog {\n  stderr {\n   default = 1\n   flush_line = yes\n  }\n }\n plugins {\n  vici {\n   socket = unix:///run/charon.vici\n  }\n }\n}\n")
        charon = child(root, ["/usr/lib/ipsec/charon"], processes, "charon-windows.log")
        for _ in range(60):
            try:
                with socket.socket(socket.AF_UNIX) as probe:
                    probe.settimeout(0.1)
                    probe.connect(str(root / "run/charon.vici"))
                break
            except OSError:
                pass
            if charon.poll() is not None:
                raise RuntimeError("Gateway charon failed")
            time.sleep(0.1)
        tool("/usr/sbin/swanctl", "--load-all", "--uri", "unix:///run/charon.vici")
        child(root, ["/usr/sbin/xl2tpd", "-D", "-c", "/etc/xl2tpd/xl2tpd.conf", "-p", "/run/xl2tpd.pid", "-C", "/run/xl2tpd-control"], processes, "xl2tpd-windows.log")
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *arguments):
                pass
        httpd = http.server.ThreadingHTTPServer(("198.18.90.1", 8080), functools.partial(Quiet, directory=str(root / "run/pki-public")))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        if args.speedtest:
            for protocol, server, client in [("baseline", "198.18.90.1", "198.18.90.2"), ("wireguard", "10.254.86.1", "10.254.86.2"), ("ikev2", "10.254.84.1", "10.254.84.2"), ("l2tp_ipsec", "10.254.85.1", "10.254.85.2")]:
                speed_servers.append(SpeedServer(server, client, protocol, summary["speedtests"], speed_lock))
        print("LAB_ONLY gateway ready: 198.18.90.1; three engines; deny-default; no uplink", flush=True)
        serial = RUNTIME / "windows-serial-02.log"
        offset = 0
        pending_text = ""
        deadline = time.monotonic() + args.minutes * 60
        while time.monotonic() < deadline:
            if any(process.poll() is not None for process in processes):
                raise RuntimeError("Gateway daemon stopped unexpectedly")
            if serial.exists():
                with serial.open(errors="replace") as stream:
                    stream.seek(offset)
                    pending_text += stream.read()
                    offset = stream.tell()
                    lines = pending_text.split("\n")
                    pending_text = lines.pop()
                for line in lines:
                    line = line.strip()
                    if line.startswith("{"):
                        event = json.loads(line)
                        if event.get("stage") == "connected" and event.get("protocol") in ["ikev2", "l2tp_ipsec", "wireguard"]:
                            protocol = event["protocol"]
                            number = {"ikev2": 84, "l2tp_ipsec": 85, "wireguard": 86}[protocol]
                            probe = run(["ping", "-n", "-c", "3", "-W", "1", "-I", f"10.254.{number}.1", f"10.254.{number}.2"], ok=False, timeout=7)
                            evidence = {"protocol": protocol, "cycle": event.get("cycle"), "icmp_3_of_3": probe.returncode == 0 and b"3 received" in probe.stdout}
                            summary["server_to_client"].append(evidence)
                            print(json.dumps(evidence), flush=True)
                    if "KVPN_NATIVE_EXIT_" in line:
                        summary["guest_exit_marker"] = line
                        return
            time.sleep(0.5)
        raise TimeoutError("Bounded Windows lab deadline")
    finally:
        for speed_server in speed_servers:
            speed_server.close()
        if httpd:
            httpd.shutdown()
        for process in reversed(processes):
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for process in processes:
            try:
                process.wait(timeout=5)
            except sp.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
        if mounted:
            run(["umount", root / "dev/pts"], ok=False)
            run(["umount", root / "dev"], ok=False)
        if not nic_created:
            if netdev_created:
                try: qmp({"execute": "netdev_del", "arguments": {"id": "kvpwin"}})
                except Exception: pass
            if tap_created: run(["ip", "link", "delete", "kvp-win-tap"], ok=False)
            run(["ip", "addr", "delete", "10.254.84.1/32", "dev", "lo"], ok=False)
        # Only this disposable namespace is changed; its final interface list is retained.
        summary["lab_links_at_stop"] = json.loads(run(["ip", "-j", "link"]).stdout)
        os.setns(own_net, 0)
        summary["host_network_unchanged"] = snapshot() == before
        os.close(qemu_net)
        os.close(own_net)
        run(["umount", mount])
        (RUNTIME / "windows-gateway-results.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
