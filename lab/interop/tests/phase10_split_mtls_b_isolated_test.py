#!/usr/bin/env python3
"""LAB_ONLY : mTLS B, CDP A absent et unique CDP B joignable en loopback."""
import http.server
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading

import phase10_crl_windows_test as fixtures
import phase10_crl_rust_windows_test as net
import phase10_split_mtls_windows_test as split


def main(server):
    if os.name != "nt" or not Path(server).is_file(): raise SystemExit("Windows et binaire serveur requis")
    with tempfile.TemporaryDirectory(prefix="kvp-split-b-") as tmp:
        root = Path(tmp); empty = root / "empty"; private = root / "private"
        empty.mkdir(); private.mkdir(); split.protect(private)
        port = net.port_free()
        artifacts, urls = fixtures.generate(empty, port, True, first_reachable=True)
        for name in ("server-a.der", "server-a.key.der", "server-b.der", "server-b.key.der", "ca.der",
                     "clientA.der", "clientA.key.der", "clientB.der", "clientB.key.der", "policy.json",
                     "policy.sig", "public.bin", "policy-journal", "journal-key.bin", "ca.crl"):
            (private / name).write_bytes(artifacts[name])
        class Handler(http.server.BaseHTTPRequestHandler):
            count = 0
            def do_GET(self):
                if self.path != "/" + urls[1].split("/", 3)[3]: self.send_error(404); return
                type(self).count += 1; self.send_response(200)
                self.send_header("Content-Type", "application/pkix-crl"); self.send_header("Content-Length", str(len(artifacts["ca.crl"])))
                self.end_headers(); self.wfile.write(artifacts["ca.crl"])
            def log_message(self, *args): pass
        with http.server.HTTPServer(("127.0.0.2", port), Handler) as httpd:
            thread = threading.Thread(target=httpd.serve_forever, daemon=True); thread.start()
            # Verify no listener exists at A's HTTP endpoint without changing routes.
            with socket.socket() as check:
                check.settimeout(1)
                assert check.connect_ex(("127.0.0.1", port)) != 0, "CDP A disponible pendant le test"
            env = {key: value for key, value in os.environ.items() if not key.startswith("KVPN_LAB_")}
            env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(private / "policy-journal"),
                       KVPN_LAB_POLICY_JOURNAL_KEY=str(private / "journal-key.bin"),
                       KVPN_LAB_REQUIRE_CLIENT_CRL="LAB_ONLY", KVPN_LAB_CLIENT_CRL=str(private / "ca.crl"))
            args = [str(server), "127.0.0.1:0", *(str(private / x) for x in
                ("server-a.der", "server-a.key.der", "ca.der", "policy.json", "policy.sig", "public.bin")),
                "--second-listen", "127.0.0.2:0", "--second-server-cert", str(private / "server-b.der"),
                "--second-server-key", str(private / "server-b.key.der")]
            process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            lines, _ = split.reader(process)
            try:
                first = lines.get(timeout=10); second = lines.get(timeout=10)
                assert first.startswith("LAB_ONLY READY 127.0.0.1:") and second.startswith("LAB_ONLY LISTEN 127.0.0.2:")
                dll = Path(__file__).parent.parent / "split-cdp-test" / "bin" / "Release" / "net10.0-windows" / "SplitCdpTest.dll"
                result = subprocess.run(["dotnet", str(dll), str(private), first.rsplit(":", 1)[1],
                                         second.rsplit(":", 1)[1], "B"], capture_output=True, text=True, timeout=20)
                if result.returncode: raise RuntimeError(result.stdout + "\n" + result.stderr)
                assert Handler.count > 0, "CRL B non consultée"
                print(result.stdout, end="")
                print("PASS CDP A inaccessible, seul CDP B consulté, admission KVP3 B")
            finally:
                if process.poll() is None: process.kill(); process.wait(timeout=10)
                httpd.shutdown(); thread.join(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) != 2: raise SystemExit("Usage: phase10_split_mtls_b_isolated_test.py SERVER_EXE")
    main(sys.argv[1])
