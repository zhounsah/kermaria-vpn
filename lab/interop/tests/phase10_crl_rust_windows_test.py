#!/usr/bin/env python3
"""Banc local Windows du binaire Rust CRL ; aucune VM ni clé écrite."""
import hashlib
import ctypes
import http.client
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading

import phase10_crl_windows_test as chain_test


def exclusive():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    return sock


def port_free():
    with exclusive() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def get(ip, port, path):
    conn = http.client.HTTPConnection(ip, port, timeout=3)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def ctrl_worker(executable, public, digest, port):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)
    handler = handler_type(lambda event: event == 0)
    if not kernel.SetConsoleCtrlHandler(handler, True): raise ctypes.WinError(ctypes.get_last_error())
    args = [str(executable), "--lab-only", "LAB_ONLY", "--public-dir", str(public), "--sha256", digest, "--loopback-test"]
    process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        output = queue.Queue()
        threading.Thread(target=lambda: [output.put(line) for line in process.stdout], daemon=True).start()
        ready = json.loads(output.get(timeout=8))
        assert ready["event"] == "ready"
        if not kernel.GenerateConsoleCtrlEvent(0, 0): raise ctypes.WinError(ctypes.get_last_error())
        assert process.wait(timeout=10) == 0, process.stderr.read()
        events = []
        while not output.empty(): events.append(json.loads(output.get_nowait()))
        assert {"event": "stopped", "listeners_closed": 2} in events, events
        for ip in ("127.0.0.1", "127.0.0.2"):
            with exclusive() as sock: sock.bind((ip, int(port)))
        print("PASS Ctrl+C Windows, code 0 et deux adresses TCP réattribuées", flush=True)
    finally:
        if process.poll() is None: process.kill(); process.wait()


def main(executable):
    if os.name != "nt" or not Path(executable).is_file():
        raise SystemExit("Windows et chemin du binaire compilé requis")
    with tempfile.TemporaryDirectory(prefix="kvp-crl-rust-public-") as root:
        base = Path(root); empty = base / "empty"; public = base / "public"; probe = base / "probe"
        for item in (empty, public, probe): item.mkdir()
        for first in (True, False):
            port = port_free()
            artifacts, _ = chain_test.generate(empty, port, True, first_reachable=first)
            (public / "ca.crl").write_bytes(artifacts["ca.crl"])
            (public / "crl-endpoints.json").write_bytes(artifacts["crl-endpoints.json"])
            digest = hashlib.sha256(artifacts["ca.crl"]).hexdigest()
            common = [str(executable), "--lab-only", "LAB_ONLY", "--public-dir", str(public), "--sha256", digest]
            denied = subprocess.run(common, capture_output=True, timeout=5)
            assert denied.returncode != 0 and b'"ready"' not in denied.stdout, "absence autorisation acceptée"
            denied = subprocess.run(common[:-1] + ["0" * 64, "--loopback-test"], capture_output=True, timeout=5)
            assert denied.returncode != 0 and b'"ready"' not in denied.stdout, "mauvais hash accepté"
            (public / "not-public.txt").write_text("refuse")
            denied = subprocess.run(common + ["--loopback-test"], capture_output=True, timeout=5)
            assert denied.returncode != 0, "dossier non dédié accepté"
            (public / "not-public.txt").unlink()
            output = queue.Queue()
            process = subprocess.Popen(common + ["--loopback-test", "--stop-on-stdin-eof"],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            def read_lines():
                for line in process.stdout: output.put(line)
            worker = threading.Thread(target=read_lines, daemon=True); worker.start()
            try:
                ready = json.loads(output.get(timeout=10))
                assert ready["event"] == "ready" and ready["sha256"] == digest
                assert set(ready["listeners"]) == {f"127.0.0.1:{port}", f"127.0.0.2:{port}"}
                for ip in ("127.0.0.1", "127.0.0.2"):
                    status, body = get(ip, port, ready["path"])
                    assert status == 200 and body == artifacts["ca.crl"]
                    assert get(ip, port, "/ca.crl")[0] == 404
                    assert get(ip, port, ready["path"] + "?x=1")[0] == 404
                chain = chain_test.probe(probe, artifacts)
                assert chain["Valid"] is True and not chain["Status"], chain
            finally:
                process.stdin.close()
                try: code = process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill(); process.wait(); raise
                worker.join(timeout=3)
            assert code == 0, process.stderr.read()
            events = []
            while not output.empty(): events.append(json.loads(output.get_nowait()))
            hits = [x["local"] for x in events if x["event"] == "crl_served"]
            expected = "127.0.0.1" if first else "127.0.0.2"
            assert len(hits) >= 3 and hits[2] == expected, hits
            assert events[-1] == {"event": "stopped", "listeners_closed": 2}
            netstat = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True, check=True)
            assert not any(line.split()[-1:] == [str(process.pid)] and f":{port}" in line
                           for line in netstat.stdout.decode("ascii", errors="replace").splitlines())
            print(f"PASS binaire Rust X509Chain Online via {expected} et arrêt sockets")
            for folder in (public, probe):
                for item in folder.iterdir(): item.unlink()
        port = port_free()
        artifacts, _ = chain_test.generate(empty, port, True, first_reachable=True)
        (public / "ca.crl").write_bytes(artifacts["ca.crl"])
        (public / "crl-endpoints.json").write_bytes(artifacts["crl-endpoints.json"])
        digest = hashlib.sha256(artifacts["ca.crl"]).hexdigest()
        args = [str(executable), "--lab-only", "LAB_ONLY", "--public-dir", str(public), "--sha256", digest, "--loopback-test"]
        immediate = subprocess.run(args + ["--stop-on-stdin-eof"], input=b"", capture_output=True, timeout=10)
        assert immediate.returncode == 0 and b'"listeners_closed":2' in immediate.stdout, immediate.stderr
        with exclusive() as blocker:
            blocker.bind(("127.0.0.2", port)); blocker.listen()
            denied = subprocess.run(args, capture_output=True, timeout=5)
            assert denied.returncode != 0 and b'"ready"' not in denied.stdout
            with exclusive() as test: test.bind(("127.0.0.1", port))
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW; startup.wShowWindow = 0
        ctrl = subprocess.run([sys.executable, __file__, str(executable), "--ctrl-worker", str(public), digest, str(port)],
                              creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup,
                              capture_output=True, text=True, timeout=30)
        assert ctrl.returncode == 0, ctrl.stderr
        print(ctrl.stdout.strip())
        print("PASS refus autorisation, hash, dossier, chemin et second bind occupé")


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[2] == "--ctrl-worker":
        ctrl_worker(sys.argv[1], sys.argv[3], sys.argv[4], sys.argv[5])
    elif len(sys.argv) == 2:
        main(sys.argv[1])
    else:
        raise SystemExit("Usage: phase10_crl_rust_windows_test.py BINAIRE")
