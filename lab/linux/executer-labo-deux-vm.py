#!/usr/bin/env python3
"""LAB_ONLY : campagne Ethernet réelle entre deux invités QEMU isolés.

Exige root, QEMU/KVM, l'ISO Alpine vérifiée et des binaires Linux statiques.
Le partage FAT est en lecture seule ; aucun bridge ou réseau physique n'est créé.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "lab/linux"


def run(*args, timeout=20):
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=True)
    return result.stdout


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def source_commit():
    # Windows-created Git worktrees may contain an absolute Windows gitdir,
    # which native WSL Git cannot resolve. Git for Windows can resolve it.
    for executable in ("git", "git.exe"):
        if shutil.which(executable):
            try:
                commit = run(executable, "rev-parse", "HEAD").strip()
                if re.fullmatch(r"[0-9a-f]{40}", commit):
                    return commit
            except subprocess.CalledProcessError:
                continue
    raise RuntimeError("impossible de vérifier le commit source du worktree")


class SerialShell:
    def __init__(self, path):
        self.path = path
        self.sock = None
        self.buffer = ""

    def connect(self, timeout=70):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.connect(str(self.path))
                self.sock.settimeout(0.5)
                return
            except (FileNotFoundError, ConnectionRefusedError):
                if self.sock:
                    self.sock.close()
                time.sleep(0.2)
        raise RuntimeError(f"console QEMU indisponible : {self.path}")

    def expect(self, marker, timeout=70):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if marker in self.buffer:
                before, self.buffer = self.buffer.split(marker, 1)
                return before
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            if not chunk:
                raise RuntimeError(f"console QEMU fermée avant {marker!r}")
            self.buffer += chunk.decode("utf-8", "replace")
            if len(self.buffer) > 2_000_000:
                raise RuntimeError("sortie console trop volumineuse")
        raise RuntimeError(f"délai console QEMU dépassé : {marker!r}; fin={self.buffer[-300:]!r}")

    def send(self, command):
        self.sock.sendall((command + "\n").encode())

    def login(self):
        self.expect("login:", 90)
        self.send("root")
        self.expect("# ", 15)
        self.send("stty -echo")
        self.expect("# ", 5)

    def command(self, command, timeout=20):
        marker = "KVP_DONE_" + secrets.token_hex(6)
        self.send(f"{command}\nresult=$?; echo {marker}:$result")
        output = self.expect(marker + ":", timeout)
        result = self.expect("\n", 2).strip()
        if result != "0":
            raise RuntimeError(f"commande invitée échouée ({result}) : {command}; {output[-300:]}")
        return output.replace("\r", "")

    def close(self):
        if self.sock:
            self.sock.close()


def wait_for_tap(shell, name):
    shell.command(f"i=0; until ip link show {name} >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done", 70)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("server", "tap", "iso", "evidence"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--routed", action="store_true", help="LAB_ONLY : deux sous-réseaux et routeur IPv4 signé")
    args = parser.parse_args()
    if os.geteuid() != 0 or not Path("/dev/kvm").exists() or not Path("/dev/net/tun").exists():
        raise SystemExit("LAB_ONLY : root, KVM et TUN requis")
    for binary in (args.server, args.tap):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise SystemExit(f"binaire absent : {binary}")
        if "statically linked" not in run("file", str(binary)) and "static-pie linked" not in run("file", str(binary)):
            raise SystemExit(f"binaire non statique : {binary}")
    if not args.iso.is_file() or sha256(args.iso) != "cdc1bc0efc64d8d611bf3733f54868172a545888dfd726f518bf279bcb0ff1af":
        raise SystemExit("ISO Alpine 3.24.3 non vérifiée")
    if (args.evidence / "validation.json").exists():
        raise SystemExit("preuve déjà validée : refus d'écraser")
    if run("ip", "netns", "list").find("kvp4vm") >= 0:
        raise SystemExit("un namespace kvp4vm existe déjà")

    namespace = "kvp4vm" + secrets.token_hex(2)
    args.evidence.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix="kvp-phase4-vm-", dir="/var/tmp"))
    temporary.chmod(0o700)
    shares = {label: temporary / f"share-{label}" for label in ("A", "B")}
    for share in shares.values():
        share.mkdir()
    fixture = None
    processes = []
    consoles = []
    try:
        fixture = Path(run("python3", str(LAB / "generer-identites-lab.py"), *(["--routed"] if args.routed else [])).strip())
        if fixture.parent != Path("/tmp") or not fixture.name.startswith("kvplab-"):
            raise RuntimeError("chemin de fixture inattendu")
        capture = temporary / "capturer-tap"
        run("gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(capture), str(LAB / "capturer-tap.c"))
        manifests = []
        for label, share in shares.items():
            client = label.lower()
            names = {"ca.der", f"client-{client}.der", f"client-{client}-key.der"}
            for name in names:
                shutil.copy2(fixture / name, share / name)
            shutil.copy2(args.tap, share / "kvp-tap-linux")
            shutil.copy2(capture, share / "capturer-tap")
            for name in ("kvp-tap-linux", "capturer-tap"):
                (share / name).chmod(0o755)
            expected = names | {"kvp-tap-linux", "capturer-tap"}
            found = {p.name for p in share.iterdir()}
            if found != expected or {"server-key.der", "journal-key.bin", f"client-{'b' if client == 'a' else 'a'}-key.der"} & found:
                raise RuntimeError(f"contenu du partage {label} non autorisé")
            manifests.append(f"VM {label}: " + ", ".join(sorted(found)) + " ; vérification réussie")
        (args.evidence / "shares-isolation.txt").write_text("\n".join(manifests) + "\n", encoding="utf-8")

        run("ip", "netns", "add", namespace)
        run("ip", "netns", "exec", namespace, "ip", "link", "set", "lo", "up")
        for label, address in (("A", "198.18.0.1/30"), ("B", "198.18.0.5/30")):
            device = "kvpctl" + label
            run("ip", "netns", "exec", namespace, "ip", "tuntap", "add", "dev", device, "mode", "tap")
            run("ip", "-n", namespace, "addr", "add", address, "dev", device)
            run("ip", "-n", namespace, "link", "set", device, "up")
        topology = run("ip", "-n", namespace, "-br", "addr") + run("ip", "-n", namespace, "route")
        if "default" in topology:
            raise RuntimeError("route par défaut interdite")
        (args.evidence / "host-topology.txt").write_text(topology)

        for label in ("A", "B"):
            sock = temporary / f"serial-{label}.sock"
            qemu = ["ip", "netns", "exec", namespace, "qemu-system-x86_64", "-name", f"KVP-LAB-{label}",
                    "-accel", "kvm", "-cpu", "qemu64", "-m", "768", "-cdrom", str(args.iso),
                    "-boot", "d", "-drive", f"file=fat:ro:{shares[label]},format=raw,if=virtio,readonly=on",
                    "-netdev", f"tap,id=ctl,ifname=kvpctl{label},script=no,downscript=no",
                    "-device", f"virtio-net-pci,netdev=ctl,mac=52:54:00:00:00:0{1 if label == 'A' else 2}",
                    "-display", "none", "-monitor", "none", "-serial", f"unix:{sock},server=on,wait=off", "-no-reboot"]
            log = (temporary / f"qemu-{label}.log").open("w")
            processes.append((subprocess.Popen(qemu, stdout=log, stderr=subprocess.STDOUT), log))
            serial = SerialShell(sock)
            serial.connect()
            consoles.append(serial)
        qemu_lines = [line for line in run("ps", "-efww").splitlines()
                      if "qemu-system-x86_64 -name KVP-LAB-" in line]
        if len(qemu_lines) != 2:
            raise RuntimeError("deux processus QEMU distincts introuvables")
        (args.evidence / "vm-processes.txt").write_text("\n".join(qemu_lines) + "\n")

        for label, shell in (("a", consoles[0]), ("b", consoles[1])):
            shell.login()
            shell.command("modprobe tun; mkdir -p /mnt/lab; mount -t vfat -o ro /dev/vda1 /mnt/lab", 20)
            (args.evidence / f"kernel-{label}.txt").write_text(shell.command("cat /etc/os-release; uname -a"))
            address = "198.18.0.2/30" if label == "a" else "198.18.0.6/30"
            shell.command(f"ip addr add {address} dev eth0; ip link set eth0 up")
            if label == "b":
                shell.command("ip route add 198.18.0.1/32 via 198.18.0.5 dev eth0")
            shell.command("ip route")
            other_control = "198.18.0.6" if label == "a" else "198.18.0.2"
            isolation = shell.command(
                f"ping -n -c 1 -W 1 {other_control} >/tmp/control-denied 2>&1; "
                "code=$?; cat /tmp/control-denied; echo exit=$code; [ $code -ne 0 ]", 8)
            (args.evidence / f"control-isolation-{label}.txt").write_text(isolation)

        server_log = (temporary / "server.log").open("w")
        env = os.environ.copy()
        env.update(KVPN_LAB_ALLOWED_PEERS="198.18.0.2,198.18.0.6", KVPN_LAB_POLICY_ORGANIZATION="org-lab",
                   KVPN_LAB_POLICY_STATE=str(temporary / "policy-state.json"),
                   KVPN_LAB_POLICY_JOURNAL_KEY=str(fixture / "journal-key.bin"))
        server_argv = ["ip", "netns", "exec", namespace, str(args.server), "198.18.0.1:44555",
                       str(fixture / "server.der"), str(fixture / "server-key.der"), str(fixture / "ca.der"),
                       str(fixture / "policy.json"), str(fixture / "policy.sig"), str(fixture / "policy-public.bin")]
        processes.append((subprocess.Popen(server_argv, env=env, stdout=server_log, stderr=subprocess.STDOUT), server_log))
        time.sleep(1)
        if processes[-1][0].poll() is not None:
            raise RuntimeError("serveur QUIC arrêté au démarrage : " + (temporary / "server.log").read_text()[-500:])

        for label, shell in (("a", consoles[0]), ("b", consoles[1])):
            local = "198.18.0.2" if label == "a" else "198.18.0.6"
            hub = f"l2-{label}" if args.routed else "l2"
            shell.command(f"KVPN_LAB_LOCAL_IP={local} /mnt/lab/kvp-tap-linux kvplab{label} 198.18.0.1:44555 localhost /mnt/lab/ca.der /mnt/lab/client-{label}.der /mnt/lab/client-{label}-key.der org-lab {hub} >/tmp/client-{label}.log 2>&1 &")
            wait_for_tap(shell, "kvplab" + label)
            mac = "02:00:00:00:00:01" if label == "a" else "02:00:00:00:00:02"
            ip = ("192.0.2.2" if label == "a" else "192.0.3.2") if args.routed else ("192.0.2.1" if label == "a" else "192.0.2.2")
            shell.command(f"ip link set kvplab{label} address {mac}; ip addr add {ip}/24 dev kvplab{label}; ip link set kvplab{label} up")
            if args.routed:
                subnet = "192.0.3.0/24" if label == "a" else "192.0.2.0/24"
                gateway = "192.0.2.1" if label == "a" else "192.0.3.1"
                shell.command(f"ip route add {subnet} via {gateway} dev kvplab{label}")
                (args.evidence / f"route-{label}.txt").write_text(shell.command("ip route"))
            (args.evidence / f"interface-{label}.txt").write_text(shell.command(f"ip addr show dev kvplab{label}"))

        denied_hub = "l2-a" if args.routed else "l2"
        denied = consoles[0].command(
            "KVPN_LAB_LOCAL_IP=198.18.0.2 /mnt/lab/kvp-tap-linux kvplabdeny 198.18.0.1:44555 localhost "
            f"/mnt/lab/ca.der /mnt/lab/client-a.der /mnt/lab/client-a-key.der org-other {denied_hub} "
            ">/tmp/denied.log 2>&1; code=$?; ip link show kvplabdeny >/dev/null 2>&1; tapcode=$?; "
            "echo exit=$code tap-lookup-exit=$tapcode; [ $code -eq 1 ] && [ $tapcode -ne 0 ]", 20)
        (args.evidence / "denied-vm.txt").write_text(denied)

        captures = []
        for label in ("a", "b"):
            device = "kvpctlA" if label == "a" else "kvpctlB"
            capture_path = args.evidence / f"quic-{label}.pcap"
            captures.append(subprocess.Popen(["ip", "netns", "exec", namespace, "python3", str(LAB / "capturer-ethernet.py"), device, str(capture_path), "15"]))
        for label, shell in (("a", consoles[0]), ("b", consoles[1])):
            shell.command(f"/mnt/lab/capturer-tap kvplab{label} /tmp/tap-{label}.pcap 15 >/tmp/capture-{label}.log 2>&1 &")
        time.sleep(1)
        for label, shell in (("a", consoles[0]), ("b", consoles[1])):
            peer = ("192.0.3.2" if label == "a" else "192.0.2.2") if args.routed else ("192.0.2.2" if label == "a" else "192.0.2.1")
            (args.evidence / f"ping-{label}.txt").write_text(shell.command(f"ping -n -c 3 -W 2 -I kvplab{label} {peer}", 15))
            (args.evidence / f"neigh-{label}.txt").write_text(shell.command(f"ip neigh show dev kvplab{label}"))
        for process in captures:
            if process.wait(timeout=20):
                raise RuntimeError("capture QUIC échouée")
        time.sleep(1)
        for label, shell in (("a", consoles[0]), ("b", consoles[1])):
            receiver = subprocess.Popen(["ip", "netns", "exec", namespace, "python3", str(LAB / "recevoir-preuves.py"),
                                         "9001" if label == "a" else "9002", "198.18.0.2" if label == "a" else "198.18.0.6",
                                         str(temporary / f"proof-{label}.tar.gz")])
            time.sleep(0.2)
            shell.command(f"tar czf /tmp/proof-{label}.tar.gz -C /tmp tap-{label}.pcap; nc 198.18.0.1 {'9001' if label == 'a' else '9002'} </tmp/proof-{label}.tar.gz", 15)
            if receiver.wait(timeout=10):
                raise RuntimeError("transfert de capture échoué")
            with tarfile.open(temporary / f"proof-{label}.tar.gz") as archive:
                member = archive.getmember(f"tap-{label}.pcap")
                if member.size > 1_000_000:
                    raise RuntimeError("capture TAP trop volumineuse")
                (args.evidence / f"tap-{label}.pcap").write_bytes(archive.extractfile(member).read())

        (args.evidence / "server.log").write_text((temporary / "server.log").read_text())
        (args.evidence / "build.json").write_text(json.dumps({
            "mode": "LAB_ONLY", "routing": args.routed, "source_commit": source_commit(),
            "server_sha256": sha256(args.server), "tap_sha256": sha256(args.tap), "iso_sha256": sha256(args.iso),
            "policy_sha256": sha256(fixture / "policy.json"), "server_static": True, "tap_static": True,
        }, indent=2))
        for path in args.evidence.glob("*.txt"):
            path.write_text("\n".join(line.rstrip() for line in path.read_text().splitlines()) + "\n")
        run("python3", str(LAB / "analyser-preuves-vm.py"), str(args.evidence), *(["--routed"] if args.routed else []))
        print("LAB_ONLY : campagne deux VM ARP/ICMP/QUIC validée")
    except Exception:
        for name in ("server", "qemu-A", "qemu-B"):
            log = temporary / f"{name}.log"
            if log.exists():
                (args.evidence / f"{name}.log").write_text(log.read_text(errors="replace")[-10000:])
        for label, shell in zip(("a", "b"), consoles):
            (args.evidence / f"console-{label}.txt").write_text(shell.buffer[-5000:])
        raise
    finally:
        for shell in consoles:
            try:
                shell.send("poweroff")
            except OSError:
                pass
            shell.close()
        for process, handle in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            handle.close()
        if namespace in run("ip", "netns", "list"):
            run("ip", "netns", "del", namespace)
        remaining = [line for line in run("ps", "-efww").splitlines()
                     if "qemu-system-x86_64 -name KVP-LAB-" in line]
        (args.evidence / "post-cleanup.txt").write_text(
            f"namespace_absent={namespace not in run('ip', 'netns', 'list')}\n"
            f"qemu_remaining={len(remaining)}\n")
        if fixture and fixture.parent == Path("/tmp") and fixture.name.startswith("kvplab-"):
            shutil.rmtree(fixture)
        if temporary.parent == Path("/var/tmp") and temporary.name.startswith("kvp-phase4-vm-"):
            shutil.rmtree(temporary)


if __name__ == "__main__":
    main()
