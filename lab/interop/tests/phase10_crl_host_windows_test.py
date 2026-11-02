#!/usr/bin/env python3
"""Test local de l'hôte réel ; seuls des fichiers publics sont écrits."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

import phase10_crl_windows_test as chain_test
import phase10_crl_host_lab as host


def exclusive_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name == "nt":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    return sock


def available_port():
    with exclusive_socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_get(address, port, route):
    connection = http.client.HTTPConnection(address, port, timeout=3)
    try:
        connection.request("GET", route)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def main():
    if os.name != "nt":
        raise SystemExit("Windows requis")
    executable = Path(__file__).with_name("phase10_crl_host_lab.py")
    with tempfile.TemporaryDirectory(prefix="kvp-crl-host-public-") as root:
        base = Path(root)
        empty = base / "empty"; empty.mkdir()
        public = base / "public"; public.mkdir()
        probe = base / "probe"; probe.mkdir()
        for first_reachable in (True, False):
            port = available_port()
            artifacts, urls = chain_test.generate(empty, port, True, first_reachable=first_reachable)
            (public / "ca.crl").write_bytes(artifacts["ca.crl"])
            (public / "crl-endpoints.json").write_bytes(artifacts["crl-endpoints.json"])
            digest = hashlib.sha256(artifacts["ca.crl"]).hexdigest()
            try:
                host.prepare(public, "0" * 64, True)
                raise AssertionError("mauvais hash accepté")
            except ValueError:
                pass
            corrupt = b"invalid-der"
            (public / "ca.crl").write_bytes(corrupt)
            try:
                host.prepare(public, hashlib.sha256(corrupt).hexdigest(), True)
                raise AssertionError("contenu non CRL accepté")
            except ValueError:
                pass
            (public / "ca.crl").write_bytes(artifacts["ca.crl"])
            metadata = json.loads(artifacts["crl-endpoints.json"])
            for change in (lambda d: d["urls"].__setitem__(0, d["urls"][0].replace("127.0.0.", "0.0.0.")),
                           lambda d: d["urls"].__setitem__(0, d["urls"][0] + "?query=1"),
                           lambda d: d["urls"].__setitem__(0, d["urls"][0].replace("/kvp-p10-", "/other-"))):
                mutated = json.loads(json.dumps(metadata)); change(mutated)
                (public / "crl-endpoints.json").write_text(json.dumps(mutated), encoding="utf-8")
                try:
                    host.prepare(public, digest, True)
                    raise AssertionError("URL non autorisée acceptée")
                except ValueError:
                    pass
            (public / "crl-endpoints.json").write_bytes(artifacts["crl-endpoints.json"])
            (public / "not-public.txt").write_text("refuse")
            try:
                host.prepare(public, digest, True)
                raise AssertionError("répertoire non dédié accepté")
            except ValueError:
                pass
            (public / "not-public.txt").unlink()
            args = [sys.executable, str(executable), "--lab-only", "LAB_ONLY", "--public-dir", str(public),
                    "--sha256", digest, "--loopback-test", "--stop-on-stdin-eof"]
            process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                ready = json.loads(process.stdout.readline())
                assert ready["event"] == "ready" and ready["sha256"] == digest
                assert {tuple(x) for x in ready["listeners"]} == {("127.0.0.1", port), ("127.0.0.2", port)}
                for address in ("127.0.0.1", "127.0.0.2"):
                    status, body = http_get(address, port, ready["path"])
                    assert status == 200 and body == artifacts["ca.crl"]
                    assert http_get(address, port, "/ca.crl")[0] == 404
                    assert http_get(address, port, ready["path"] + "?x=1")[0] == 404
                result = chain_test.probe(probe, artifacts)
                assert result["Valid"] is True and not result["Status"], result
            finally:
                process.stdin.close(); process.stdin = None
                try:
                    stdout, stderr = process.communicate(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill(); process.communicate(); raise
            assert process.returncode == 0, stderr
            events = [json.loads(line) for line in stdout.splitlines()]
            hits = [event["local"] for event in events if event["event"] == "crl_served"]
            assert len(hits) >= 3 and hits[2] == ("127.0.0.1" if first_reachable else "127.0.0.2"), hits
            assert events[-1] == {"event": "stopped", "listeners_closed": 2}
            # A stopped process cannot own a listening socket; verify Windows netstat by PID.
            netstat = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True, check=True)
            lines = netstat.stdout.decode("ascii", errors="replace").splitlines()
            assert not any(line.split()[-1:] == [str(process.pid)] and f":{port}" in line for line in lines), \
                "entrée TCP encore associée au PID"
            print(f"PASS X509Chain Online CustomRootTrust via {hits[2]} + arrêt PID et sockets")
            for item in public.iterdir(): item.unlink()
            for item in probe.iterdir(): item.unlink()
        port = available_port()
        artifacts, _ = chain_test.generate(empty, port, True)
        (public / "ca.crl").write_bytes(artifacts["ca.crl"])
        (public / "crl-endpoints.json").write_bytes(artifacts["crl-endpoints.json"])
        digest = hashlib.sha256(artifacts["ca.crl"]).hexdigest()
        common = [sys.executable, str(executable), "--lab-only", "LAB_ONLY", "--public-dir", str(public), "--sha256", digest]
        denied = subprocess.run(common, capture_output=True, timeout=5)
        assert denied.returncode != 0 and b"ready" not in denied.stdout, "autorisation absente acceptee"
        with exclusive_socket() as blocker:
            blocker.bind(("127.0.0.2", port)); blocker.listen()
            denied = subprocess.run(common + ["--loopback-test"], capture_output=True, timeout=5)
            assert denied.returncode != 0 and b"ready" not in denied.stdout, "second bind occupe accepte"
            with exclusive_socket() as check:
                check.bind(("127.0.0.1", port))
        print("PASS refus sans autorisation et second bind occupe avec restitution du premier")
        print("PASS deux binds explicites, hash, chemin exact, 404 et dossier public dédié")


if __name__ == "__main__":
    main()
