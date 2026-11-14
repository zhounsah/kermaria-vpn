"""C# production WSS socket / Rust production endpoint, no grants or policy.

The server test key travels in an anonymous pipe. The client uses a named,
non-exportable CurrentUser CNG key deleted before exit. No CA is installed. An
HTTP server on 127.0.0.1 publishes CRLs; evidence contains public facts only.
"""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import queue
import struct
import subprocess
import threading
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def packet(*values):
    return b"".join(struct.pack(">I", len(value)) + value for value in values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--case", choices=("valid-no-grant", "fragmented-kvp3", "wrong-name", "wrong-root-pin", "revoked-client", "expired-server", "expired-crl", "missing-client", "bad-alpn", "bad-tls12", "bad-path", "bad-subprotocol", "origin", "text"))
    args = parser.parse_args()
    results = []
    cases = ("valid-no-grant", "fragmented-kvp3", "wrong-name", "wrong-root-pin", "revoked-client",
                     "expired-server", "expired-crl", "missing-client", "bad-alpn", "bad-tls12",
                     "bad-path", "bad-subprotocol", "origin", "text")
    for scenario in ((args.case,) if args.case else cases):
        results.append(run_case(scenario, args.server.resolve(), args.client.resolve()))
        print(json.dumps(results[-1], ensure_ascii=False), flush=True)
    assert len(results) == (1 if args.case else 14)
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps({"scope": "LOCAL_CROSS_LANGUAGE_TLS_WSS_NO_DATA_ADMISSION",
        "policyCreated": False, "grants": 0, "signerInvoked": False, "caInstalled": False,
        "privateKeyFilesWrittenByHarness": False,
        "clientKeyStorage": "temporary named CurrentUser CNG, non-exportable; deletion verified",
        "vpnNativeE2E": False, "cases": results}, indent=2), encoding="utf-8")


def run_case(scenario, server_exe, client_dll):
    fetched = []
    document = b""
    path = f"/{uuid.uuid4().hex}/base.crl"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != path:
                self.send_error(404)
                return
            fetched.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "application/pkix-crl")
            self.send_header("Content-Length", str(len(document)))
            self.send_header("Cache-Control", "no-cache, no-store")
            self.end_headers()
            self.wfile.write(document)

        def log_message(self, *_):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    http.daemon_threads = True
    thread = threading.Thread(target=http.serve_forever, daemon=True)
    thread.start()
    server = None
    client_process = None
    try:
        now = datetime.now(timezone.utc)
        url = f"http://127.0.0.1:{http.server_port}{path}"
        ca_key = ec.generate_private_key(ec.SECP256R1())
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KVP Cross " + uuid.uuid4().hex)])
        root = (x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
            .public_key(ca_key.public_key()).serial_number(100)
            .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
            .sign(ca_key, hashes.SHA256()))

        def issue(name, serial, usage, expired=False, public=None):
            key = ec.generate_private_key(ec.SECP256R1()) if public is None else None
            cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(issuer).public_key(public if public is not None else key.public_key()).serial_number(serial)
                .not_valid_before(now-timedelta(days=1))
                .not_valid_after(now-timedelta(hours=1) if expired else now+timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
                .add_extension(x509.ExtendedKeyUsage([usage]), False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(url)], relative_name=None, reasons=None, crl_issuer=None)]), False)
                .sign(ca_key, hashes.SHA256()))
            return cert, key

        server_cert, server_key = issue("localhost", 10, ExtendedKeyUsageOID.SERVER_AUTH, scenario == "expired-server")
        client_process = subprocess.Popen(["dotnet", str(client_dll), scenario], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        client_queue = queue.Queue()
        threading.Thread(target=lambda: client_queue.put(client_process.stdout.readline()), daemon=True).start()
        spki = json.loads(client_queue.get(timeout=12))["fixtureClientSpki"]
        client_cert, _ = issue("client", 42, ExtendedKeyUsageOID.CLIENT_AUTH,
            public=serialization.load_der_public_key(base64.b64decode(spki)))
        expired = scenario == "expired-crl"
        builder = (x509.CertificateRevocationListBuilder().issuer_name(issuer)
            .last_update(now-timedelta(hours=2) if expired else now-timedelta(minutes=5))
            .next_update(now-timedelta(hours=1) if expired else now+timedelta(hours=1))
            .add_extension(x509.CRLNumber(1), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False))
        if scenario == "revoked-client":
            builder = builder.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(42)
                .revocation_date(now-timedelta(minutes=2)).build())
        document = builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        der = lambda value: value.public_bytes(serialization.Encoding.DER)
        private = lambda value: value.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        server = subprocess.Popen([str(server_exe)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        server.stdin.write(packet(der(root), der(server_cert), private(server_key), document))
        server.stdin.close()
        server.stdin = None
        ready_queue = queue.Queue()
        threading.Thread(target=lambda: ready_queue.put(server.stdout.readline()), daemon=True).start()
        ready = json.loads(ready_queue.get(timeout=12))
        assert ready["grants"] == 0 and ready["policyLoaded"] is False
        client_stdout, client_stderr = client_process.communicate(input=packet(der(root), der(client_cert), str(ready["port"]).encode("ascii")), timeout=12)
        assert client_process.returncode == 0, "C# probe process failed: " + client_stderr.decode("utf-8", errors="replace")
        client_lines = client_stdout.splitlines()
        client = json.loads(client_lines[0])
        assert json.loads(client_lines[1])["fixtureKeyDeleted"] is True
        stdout, stderr = server.communicate(timeout=12)
        assert server.returncode == 0, "Rust probe failed: " + stderr.decode("utf-8", errors="replace")
        peer = json.loads(stdout)
        assert not client["admissionReturned"] and not client["activeTransportCreated"] and not peer["admitted"]
        if scenario in ("valid-no-grant", "fragmented-kvp3"):
            assert client["websocketOpened"] and client["stage"] == "admission", (client, peer, len(fetched))
            assert peer["error"] == "Unauthorized", peer
            assert fetched, "online CRL must actually be fetched"
        elif scenario in ("bad-path", "bad-subprotocol", "origin"):
            assert client["result"] == "http400" and peer["error"] == "Protocol", (client, peer)
        elif scenario == "text":
            assert client["websocketOpened"] and client["result"] == "textClosed" and peer["error"] == "Transport", (client, peer)
        else:
            assert not client["websocketOpened"] and client["result"] == "refused", client
            assert peer["error"] in ("Protocol", "Transport", "Unauthorized", "ProbeTimeout"), peer
            if scenario == "wrong-root-pin":
                assert client["errorType"] == "AuthenticationException" and peer["error"] == "ProbeTimeout", (client, peer)
            else:
                assert peer["error"] != "ProbeTimeout", "wire negative did not reach the Rust endpoint"
        return {"scenario": scenario, "passed": True, "client": client, "server": peer,
            "fixtureCngKeyDeleted": True,
            "crlHttpFetches": len(fetched), "rootSha256": hashlib.sha256(der(root)).hexdigest(),
            "serverSha256": hashlib.sha256(der(server_cert)).hexdigest(),
            "clientSha256": hashlib.sha256(der(client_cert)).hexdigest()}
    finally:
        if server is not None and server.poll() is None:
            server.kill()
            server.wait(timeout=5)
        if client_process is not None and client_process.poll() is None:
            # Closing stdin lets the managed finally delete its fixture CNG key.
            client_process.communicate(timeout=8)
        http.shutdown()
        http.server_close()
        thread.join(timeout=3)


if __name__ == "__main__":
    main()
