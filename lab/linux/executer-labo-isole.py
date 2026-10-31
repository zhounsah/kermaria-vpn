#!/usr/bin/env python3
"""LAB_ONLY : trois namespaces sans NIC physique ; ping OS L2 ou L3 via TAP et QUIC."""

import argparse
import json
import os
import secrets
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def command(*args: str, timeout: int = 10) -> str:
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=True)
    return result.stdout


def wait_for(predicate, description: str, timeout: float = 12) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError(f"délai dépassé : {description}")


def pcap_counts(path: Path) -> dict[str, int]:
    counts = {"frames": 0, "arp": 0, "ipv4": 0, "ttl_63": 0, "quic_udp": 0}
    with path.open("rb") as capture:
        if len(capture.read(24)) != 24:
            return counts
        while header := capture.read(16):
            if len(header) != 16:
                break
            _, _, size, _ = struct.unpack("<IIII", header)
            if size > 65535:
                break
            frame = capture.read(size)
            if len(frame) != size or size < 14:
                break
            counts["frames"] += 1
            ethertype = int.from_bytes(frame[12:14], "big")
            if ethertype == 0x0806:
                counts["arp"] += 1
            if ethertype == 0x0800:
                counts["ipv4"] += 1
                ip = frame[14:]
                if len(ip) >= 20 and ip[0] >> 4 == 4 and ip[8] == 63:
                    counts["ttl_63"] += 1
                if len(ip) >= 28 and ip[0] >> 4 == 4 and ip[9] == 17:
                    offset = (ip[0] & 15) * 4
                    if len(ip) >= offset + 4:
                        source = int.from_bytes(ip[offset : offset + 2], "big")
                        target = int.from_bytes(ip[offset + 2 : offset + 4], "big")
                        if 44555 in (source, target):
                            counts["quic_udp"] += 1
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--tap", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--routed", action="store_true", help="politique L3 signée et ping entre deux sous-réseaux LAB_ONLY")
    arguments = parser.parse_args()
    if os.geteuid() != 0 or not Path("/dev/net/tun").exists():
        raise SystemExit("LAB_ONLY : root et /dev/net/tun requis")
    for binary in [arguments.server, arguments.tap]:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise SystemExit(f"binaire absent ou non exécutable : {binary}")
    if not arguments.fixture.is_dir() or arguments.fixture.parent != Path("/tmp"):
        raise SystemExit("LAB_ONLY : les identités doivent résider sous /tmp")
    suffix = secrets.token_hex(2)
    namespaces = {label: f"kvp{label}{suffix}" for label in ("srv", "a", "b")}
    interfaces = {
        "server_a": f"kvpsa{suffix}",
        "client_a": f"kvpca{suffix}",
        "server_b": f"kvpsb{suffix}",
        "client_b": f"kvpcb{suffix}",
    }
    evidence = Path(tempfile.mkdtemp(prefix="kvp-proof-"))
    evidence.chmod(0o700)
    created = []
    processes = []
    handles = []
    summary: dict[str, object] = {"mode": "LAB_ONLY", "routing": arguments.routed, "namespaces": namespaces, "evidence": str(evidence)}

    def start(label: str, argv: list[str], environment: dict[str, str] | None = None):
        stdout = (evidence / f"{label}.stdout").open("w", encoding="utf-8")
        stderr = (evidence / f"{label}.stderr").open("w", encoding="utf-8")
        handles.extend((stdout, stderr))
        process = subprocess.Popen(
            argv,
            env={**os.environ, **(environment or {})},
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        processes.append(process)
        return process

    try:
        existing = command("ip", "netns", "list")
        if any(name in existing for name in namespaces.values()):
            raise RuntimeError("collision de nom de namespace")
        for name in namespaces.values():
            command("ip", "netns", "add", name)
            created.append(name)
            command("ip", "-n", name, "link", "set", "lo", "up")
        for side in ("a", "b"):
            command(
                "ip", "link", "add", interfaces[f"server_{side}"], "type", "veth",
                "peer", "name", interfaces[f"client_{side}"],
            )
            command("ip", "link", "set", interfaces[f"server_{side}"], "netns", namespaces["srv"])
            command("ip", "link", "set", interfaces[f"client_{side}"], "netns", namespaces[side])
        for label, address in [("server_a", "198.18.0.1/30"), ("server_b", "198.18.0.5/30")]:
            command("ip", "-n", namespaces["srv"], "addr", "add", address, "dev", interfaces[label])
            command("ip", "-n", namespaces["srv"], "link", "set", interfaces[label], "up")
        for label, address in [("a", "198.18.0.2/30"), ("b", "198.18.0.6/30")]:
            interface = interfaces[f"client_{label}"]
            command("ip", "-n", namespaces[label], "addr", "add", address, "dev", interface)
            command("ip", "-n", namespaces[label], "link", "set", interface, "up")
        command(
            "ip", "-n", namespaces["b"], "route", "add", "198.18.0.1/32",
            "via", "198.18.0.5", "dev", interfaces["client_b"],
        )
        for label in ("a", "b"):
            command("ip", "netns", "exec", namespaces[label], "ping", "-n", "-c", "1", "-W", "2", "198.18.0.1")
        common = [
            str(arguments.fixture / name)
            for name in ("server.der", "server-key.der", "ca.der", "policy.json", "policy.sig", "policy-public.bin")
        ]
        server = start(
            "server",
            ["ip", "netns", "exec", namespaces["srv"], str(arguments.server), "198.18.0.1:44555", *common],
            {"KVPN_LAB_ALLOWED_PEERS": "198.18.0.2,198.18.0.6", "KVPN_LAB_POLICY_ORGANIZATION": "org-lab", "KVPN_LAB_POLICY_STATE": str(arguments.fixture / "policy-revisions.log"), "KVPN_LAB_POLICY_JOURNAL_KEY": str(arguments.fixture / "journal-key.bin")},
        )
        wait_for(
            lambda: "LAB_ONLY READY" in (evidence / "server.stdout").read_text(encoding="utf-8") or server.poll() is not None,
            "démarrage serveur",
        )
        if server.poll() is not None:
            raise RuntimeError("serveur arrêté : voir server.stderr")
        for label, local, interface in [
            ("a", "198.18.0.2", "kvplaba"),
            ("b", "198.18.0.6", "kvplabb"),
        ]:
            client = start(
                f"client-{label}",
                [
                    "ip", "netns", "exec", namespaces[label], str(arguments.tap), interface,
                    "198.18.0.1:44555", "localhost", str(arguments.fixture / "ca.der"),
                    str(arguments.fixture / f"client-{label}.der"),
                    str(arguments.fixture / f"client-{label}-key.der"), "org-lab",
                    f"l2-{label}" if arguments.routed else "l2",
                ],
                {"KVPN_LAB_LOCAL_IP": local},
            )
            wait_for(
                lambda: subprocess.run(
                    ["ip", "-n", namespaces[label], "link", "show", "dev", interface],
                    capture_output=True,
                ).returncode == 0 or client.poll() is not None,
                f"TAP {interface}",
            )
            if client.poll() is not None:
                raise RuntimeError(f"client {label} arrêté : voir client-{label}.stderr")
            number = 1 if label == "a" else 2
            command("ip", "-n", namespaces[label], "link", "set", "dev", interface, "address", f"02:00:00:00:00:0{number}")
            address = ("192.0.2.2" if label == "a" else "192.0.3.2") if arguments.routed else f"192.0.2.{number}"
            command("ip", "-n", namespaces[label], "addr", "add", f"{address}/24", "dev", interface)
            command("ip", "-n", namespaces[label], "link", "set", "dev", interface, "up")
            if arguments.routed:
                remote = "192.0.3.0/24" if label == "a" else "192.0.2.0/24"
                gateway = "192.0.2.1" if label == "a" else "192.0.3.1"
                command("ip", "-n", namespaces[label], "route", "add", remote, "via", gateway, "dev", interface)
            summary[f"interface_{label}"] = command("ip", "-n", namespaces[label], "-br", "addr", "show", "dev", interface).strip()
        capture = Path(__file__).with_name("capturer-ethernet.py")
        captures = {}
        for label, namespace, interface in [
            ("tap-a", namespaces["a"], "kvplaba"),
            ("tap-b", namespaces["b"], "kvplabb"),
            ("quic-a", namespaces["srv"], interfaces["server_a"]),
            ("quic-b", namespaces["srv"], interfaces["server_b"]),
        ]:
            captures[label] = start(label, ["ip", "netns", "exec", namespace, sys.executable, str(capture), interface, str(evidence / f"{label}.pcap"), "8"])
        wait_for(lambda: all((evidence / f"{label}.pcap").exists() for label in ("tap-a", "tap-b", "quic-a", "quic-b")), "captures")
        time.sleep(0.2)
        destinations = [("a", "192.0.3.2"), ("b", "192.0.2.2")] if arguments.routed else [("a", "192.0.2.2"), ("b", "192.0.2.1")]
        for label, destination in destinations:
            output = command(
                "ip", "netns", "exec", namespaces[label], "ping", "-n", "-c", "2", "-W", "2",
                "-I", f"kvplab{label}", destination, timeout=12,
            )
            (evidence / f"ping-{label}.txt").write_text(output, encoding="utf-8")
            summary[f"ping_{label}"] = "réussi" if "2 received" in output else "à vérifier"
            summary[f"neighbors_{label}"] = command(
                "ip", "-n", namespaces[label], "neigh", "show", "dev", f"kvplab{label}"
            ).strip()
        denied = subprocess.run(
            [
                "ip", "netns", "exec", namespaces["a"], str(arguments.tap), "kvplabdeny",
                "198.18.0.1:44555", "localhost", str(arguments.fixture / "ca.der"),
                str(arguments.fixture / "client-a.der"), str(arguments.fixture / "client-a-key.der"),
                "org-other", "l2-a" if arguments.routed else "l2",
            ],
            env={**os.environ, "KVPN_LAB_LOCAL_IP": "198.18.0.2"},
            capture_output=True,
            text=True,
            timeout=8,
        )
        (evidence / "denied.txt").write_text(denied.stderr, encoding="utf-8")
        summary["cross_organization_denied"] = denied.returncode != 0 and subprocess.run(
            ["ip", "-n", namespaces["a"], "link", "show", "dev", "kvplabdeny"],
            capture_output=True,
        ).returncode != 0
        for label, process in captures.items():
            if process.wait(timeout=12) != 0:
                raise RuntimeError(f"capture {label} interrompue")
        for label in ("tap-a", "tap-b", "quic-a", "quic-b"):
            summary[f"capture_{label}"] = pcap_counts(evidence / f"{label}.pcap")
        if not summary["cross_organization_denied"]:
            raise RuntimeError("une autre organisation a obtenu un TAP")
        for label in ("tap-a", "tap-b"):
            counts = summary[f"capture_{label}"]
            if counts["arp"] == 0 or counts["ipv4"] == 0:
                raise RuntimeError(f"capture {label} sans ARP ou IPv4")
            if arguments.routed and counts["ttl_63"] == 0:
                raise RuntimeError(f"capture {label} sans IPv4 routé TTL 63")
        for label in ("quic-a", "quic-b"):
            if summary[f"capture_{label}"]["quic_udp"] == 0:
                raise RuntimeError(f"capture {label} sans UDP QUIC")
        summary["result"] = "réussi"
    except Exception as error:
        summary["result"] = "échec"
        summary["error"] = str(error)
        raise
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=2)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        for handle in handles:
            handle.close()
        for name in reversed(created):
            subprocess.run(["ip", "netns", "del", name], capture_output=True)
        for interface in interfaces.values():
            if subprocess.run(["ip", "link", "show", "dev", interface], capture_output=True).returncode == 0:
                subprocess.run(["ip", "link", "del", interface], capture_output=True)
        summary["cleanup_complete"] = all(
            name not in subprocess.run(["ip", "netns", "list"], capture_output=True, text=True).stdout
            for name in created
        )
        (evidence / "summary.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"LAB_ONLY preuves : {evidence}")
        print(json.dumps({"result": summary["result"], "cleanup_complete": summary["cleanup_complete"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
