#!/usr/bin/env python3
"""LAB_ONLY : certificats serveur séparés, chaîne Windows, sockets loopback."""
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time

from cryptography import x509
import phase10_crl_windows_test as fixtures
import phase10_crl_rust_windows_test as net


def main(host_executable):
    if os.name != "nt" or not Path(host_executable).is_file():
        raise SystemExit("Windows et binaire CRL local requis")
    with tempfile.TemporaryDirectory(prefix="kvp-split-cdp-public-") as tmp:
        root = Path(tmp); empty = root / "empty"; public = root / "public"; probe = root / "probe"
        for p in (empty, public, probe): p.mkdir()
        port = net.port_free()
        artifacts, urls = fixtures.generate(empty, port, True, first_reachable=True)
        for index, name in enumerate(("server-a.der", "server-b.der")):
            cert = x509.load_der_x509_certificate(artifacts[name])
            points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
            assert len(points) == 1 and points[0].full_name[0].value == urls[index]
        assert artifacts["server-a.der"] != artifacts["server-b.der"]
        (public / "ca.crl").write_bytes(artifacts["ca.crl"])
        (public / "crl-endpoints.json").write_bytes(artifacts["crl-endpoints.json"])
        digest = hashlib.sha256(artifacts["ca.crl"]).hexdigest()
        args = [str(host_executable), "--lab-only", "LAB_ONLY", "--public-dir", str(public),
                "--sha256", digest, "--loopback-test", "--stop-on-stdin-eof"]
        lines = queue.Queue()
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        thread = threading.Thread(target=lambda: [lines.put(line) for line in process.stdout], daemon=True)
        thread.start()
        try:
            ready = json.loads(lines.get(timeout=10))
            assert ready["event"] == "ready"
            for role, name, ip in (("A", "server-a.der", "127.0.0.1"), ("B", "server-b.der", "127.0.0.2")):
                run_artifacts = dict(artifacts); run_artifacts["server.der"] = artifacts[name]
                start = time.monotonic()
                result = fixtures.probe(probe, run_artifacts)
                elapsed = time.monotonic() - start
                assert result["Valid"] and not result["Status"], result
                event = json.loads(lines.get(timeout=5))
                assert event == {"event": "crl_served", "local": ip}, event
                print(f"PASS {role} CDP unique {ip}, chaîne Online valide, durée={elapsed:.3f}s")
        finally:
            process.stdin.close()
            try: result = process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill(); process.wait(); raise
            thread.join(timeout=3)
        assert result == 0, process.stderr.read()
        print("PASS deux certificats même CA, CDP locaux distincts, host arrêté")


if __name__ == "__main__":
    if len(sys.argv) != 2: raise SystemExit("Usage: phase10_split_cdp_windows_test.py CRL_HOST_EXE")
    main(sys.argv[1])
