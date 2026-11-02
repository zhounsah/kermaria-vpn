#!/usr/bin/env python3
"""LAB_ONLY : vrai serveur Rust/QUIC loopback, contrôle noyau entièrement simulé."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "lab/interop/tests"))
import phase10_crl_windows_test as fixtures
from phase10_split_mtls_windows_test import protect


def scenario(server, mode, dll):
    with tempfile.TemporaryDirectory(prefix="kvp-service03-local-") as name:
        root = Path(name)
        private = root / "private"
        private.mkdir()
        protect(private)
        empty = root / "empty"
        empty.mkdir()
        artifacts = {}
        requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "application/pkix-crl")
                self.send_header("Content-Length", str(len(artifacts["ca.crl"])))
                self.end_headers()
                self.wfile.write(artifacts["ca.crl"])

            def log_message(self, *_):
                pass

        crl_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = None
        process = None
        logs = []
        try:
            artifacts, _ = fixtures.generate(empty, crl_server.server_port, True, first_reachable=True)
            if mode == "loss":
                # Fresh signed policy, loopback only; the real server must close
                # its idle session at expiry. No local cancellation or VM involved.
                policy = json.loads(artifacts["policy.json"])
                policy["expires_at"] = int(time.time()) + 8
                signer = Ed25519PrivateKey.generate()
                artifacts["policy.json"] = json.dumps(policy, separators=(",", ":")).encode()
                artifacts["policy.sig"] = signer.sign(artifacts["policy.json"])
                artifacts["public.bin"] = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            for filename in ("server-a.der", "server-a.key.der", "ca.der", "clientA.der", "clientA.key.der",
                             "policy.json", "policy.sig", "public.bin", "policy-journal", "journal-key.bin", "ca.crl"):
                (private / filename).write_bytes(artifacts[filename])
            worker = threading.Thread(target=crl_server.serve_forever, daemon=True)
            worker.start()
            env = {k: v for k, v in os.environ.items() if not k.startswith("KVPN_LAB_")}
            env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(private / "policy-journal"),
                       KVPN_LAB_POLICY_JOURNAL_KEY=str(private / "journal-key.bin"),
                       KVPN_LAB_REQUIRE_CLIENT_CRL="LAB_ONLY", KVPN_LAB_CLIENT_CRL=str(private / "ca.crl"))
            process = subprocess.Popen([str(server), "127.0.0.1:0", *(str(private / n) for n in
                ("server-a.der", "server-a.key.der", "ca.der", "policy.json", "policy.sig", "public.bin"))],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            lines = queue.Queue()
            out_thread = threading.Thread(target=lambda: [lines.put(line.strip()) for line in process.stdout], daemon=True)
            err_thread = threading.Thread(target=lambda: logs.extend(process.stderr), daemon=True)
            out_thread.start()
            err_thread.start()
            first = lines.get(timeout=10)
            if not first.startswith("LAB_ONLY READY 127.0.0.1:"):
                raise RuntimeError("Serveur loopback non prêt")
            port = first.rsplit(":", 1)[1]
            result = subprocess.run(["dotnet", str(dll), "--phase10-real-local-03", str(private), port, mode],
                                    capture_output=True, text=True, timeout=25, env=env)
            print(result.stdout, end="", flush=True)
            if result.returncode:
                raise RuntimeError(result.stderr)
            if not requests:
                raise RuntimeError("CRL serveur non consultée")
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=10)
                out_thread.join(timeout=3)
                err_thread.join(timeout=3)
                process.stdout.close()
                process.stderr.close()
            if worker is not None:
                crl_server.shutdown()
                worker.join(timeout=3)
            crl_server.server_close()
        events = [json.loads(line) for line in logs if line.startswith("{")]
        admitted = [e for e in events if e.get("event") == "session_open"]
        if len(admitted) != 1 or admitted[0].get("port_id") != 1:
            raise RuntimeError("Admission Rust attendue non journalisée: " + "".join(logs))
        if mode == "loss" and not any(e.get("event") == "policy_expired" for e in events):
            raise RuntimeError("Expiration serveur non observée")
        print(f"PASS {mode}: politique Ed25519 admise côté Rust, CRL consultée, processus et sockets locaux fermés", flush=True)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] not in ("--loss-only", "--no-ack-only")) or os.name != "nt" or not Path(sys.argv[1]).is_file():
        raise SystemExit("Usage Windows: test-service-real-local-03.py SERVER_EXE_LOCAL [--loss-only|--no-ack-only]")
    server = Path(sys.argv[1]).resolve()
    dll = Path(__file__).parent / "bin/Release/net10.0-windows/Kermaria.Client.Tests.dll"
    if not dll.is_file():
        raise SystemExit("Compiler les tests .NET Release au préalable")
    print("Serveur Rust local SHA256=" + hashlib.sha256(server.read_bytes()).hexdigest(), flush=True)
    modes = ("denied", "no-ack") if len(sys.argv) == 2 else (("loss",) if sys.argv[2] == "--loss-only" else ("no-ack",))
    for mode in modes:
        scenario(server, mode, dll)
