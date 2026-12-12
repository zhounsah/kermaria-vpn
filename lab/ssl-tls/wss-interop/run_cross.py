"""C# and Rust WSS interop, with a separate opt-in commercial engine fixture.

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
import select
import socket
import struct
import subprocess
import threading
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

PROXY_CASES = ("proxy-200", "proxy-403", "proxy-407", "proxy-cancel", "proxy-tls-failure", "proxy-backpressure")
CONCURRENT_CASES = ("concurrent-isolation", "concurrent-revocation")
LIVE_CASES = ("live-revoke-server", "live-http-503", "live-crl-replay")
COMMERCIAL_CASES = (
    "commercial-password-l2", "commercial-password-l3",
    "commercial-password-l3-unapproved",
    "commercial-certificate-l2", "commercial-certificate-l3",
    "commercial-password-wrong-password", "commercial-certificate-wrong-pin",
)
COMMERCIAL_TEST = "status::commercial_wss_cross::commercial_wss_cross"
READMISSION_CASE = "commercial-password-l2-readmission"
COMMERCIAL_CHOICES = COMMERCIAL_CASES + (READMISSION_CASE,)
READMISSION_PROXY = "proxy-readmission"



class FixedTargetProxy:
    """Single test's loopback target only; no arbitrary upstream or credentials."""
    def __init__(self, target_port, scenario):
        self.target_port, self.scenario = target_port, scenario
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.pause = threading.Event()
        self.cut_requested = threading.Event()
        self.cut_completed = threading.Event()
        self.tunnels = []
        self.forward_lock = threading.Lock()
        self.observed = {"connections": 0, "targetExact": False, "headersExact": False,
                         "upstreamConnections": 0, "clientEof": False, "clientReset": False, "clientBytesAfterConnect": 0, "pauseAcknowledged": False, "forwardedAfterPause": 0, "receiveBufferRequested": 4096}
        self.failure = None
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        try:
            while not self.stop.is_set():
                try:
                    client, address = self.listener.accept()
                except socket.timeout:
                    continue
                with client:
                    if self.scenario == "proxy-backpressure":
                        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                        self.observed["receiveBufferActual"] = client.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                    self.observed["connections"] += 1
                    assert address[0] == "127.0.0.1"
                    client.settimeout(3)
                    request = b""
                    while not request.endswith(b"\r\n\r\n") and len(request) < 8192:
                        part = client.recv(1)
                        if not part:
                            break
                        request += part
                    authority = f"127.0.0.1:{self.target_port}".encode("ascii")
                    self.observed["targetExact"] = request.startswith(b"CONNECT " + authority + b" HTTP/1.1\r\n")
                    self.observed["headersExact"] = request == b"CONNECT " + authority + b" HTTP/1.1\r\nHost: " + authority + b"\r\n\r\n"
                    if not self.observed["headersExact"]:
                        raise ValueError("CONNECT request is not the exact allowed unauthenticated target")
                    if self.scenario in ("proxy-403", "proxy-407"):
                        code = b"403 Forbidden" if self.scenario == "proxy-403" else b"407 Proxy Authentication Required"
                        client.sendall(b"HTTP/1.1 " + code + b"\r\nContent-Length: 0\r\n\r\n")
                    elif self.scenario == "proxy-cancel":
                        pass
                    else:
                        # The destination is constructed locally, never from the request.
                        with socket.create_connection(("127.0.0.1", self.target_port), timeout=3) as upstream:
                            self.observed["upstreamConnections"] += 1
                            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            tunnel = {
                                "clientSourcePort": address[1],
                                "upstreamSourcePort": upstream.getsockname()[1],
                                "targetPort": upstream.getpeername()[1],
                                "clientBytes": 0, "serverBytes": 0,
                                "headersExact": self.observed["headersExact"],
                            }
                            self.tunnels.append(tunnel)
                            reason = self.relay(client, upstream, tunnel)
                        if self.scenario != READMISSION_PROXY:
                            return
                        client.close()
                        tunnel["closeReason"] = reason
                        if len(self.tunnels) == 1:
                            if reason != "proxy-cut":
                                raise RuntimeError("first tunnel closed before the requested cut")
                            self.cut_completed.set()
                            continue
                        return
                    # Observe closure and ensure no second request/credential bytes.
                    try:
                        data = client.recv(8192)
                    except ConnectionResetError:
                        self.observed["clientReset"] = True
                        continue
                    self.observed["clientEof"] = not data
                    self.observed["clientBytesAfterConnect"] += len(data)
        except Exception as error:
            self.failure = type(error).__name__ + ": " + str(error)

    def relay(self, client, upstream, tunnel):
        client.setblocking(False)
        upstream.setblocking(False)
        while not self.stop.is_set():
            if len(self.tunnels) == 1 and self.cut_requested.is_set():
                # Break only this CONNECT tunnel, with no WebSocket close frame.
                client.shutdown(socket.SHUT_RDWR)
                upstream.shutdown(socket.SHUT_RDWR)
                return "proxy-cut"
            sources = [upstream] if self.pause.is_set() else [client, upstream]
            readable, _, _ = select.select(sources, [], [], 0.1)
            for source in readable:
                # Pause and forwarding share this lock, including after select.
                with self.forward_lock:
                    if source is client and self.pause.is_set():
                        continue
                    try:
                        data = source.recv(65536)
                    except ConnectionResetError:
                        if source is client:
                            self.observed["clientReset"] = True
                        return "client-reset" if source is client else "upstream-reset"
                    except BlockingIOError:
                        continue
                    if not data:
                        if source is client:
                            self.observed["clientEof"] = True
                        return "client-eof" if source is client else "upstream-eof"
                    if source is client:
                        self.observed["clientBytesAfterConnect"] += len(data)
                        tunnel["clientBytes"] += len(data)
                        if self.observed["pauseAcknowledged"]:
                            self.observed["forwardedAfterPause"] += len(data)
                    else:
                        tunnel["serverBytes"] += len(data)
                    (upstream if source is client else client).sendall(data)
        return "proxy-stopped"

    def cut_first_tunnel(self):
        assert self.scenario == READMISSION_PROXY and len(self.tunnels) == 1
        self.cut_requested.set()
        if not self.cut_completed.wait(timeout=3):
            raise RuntimeError(f"proxy did not close the first tunnel: {self.failure}")

    def pause_client(self):
        with self.forward_lock:
            self.pause.set()
            self.observed["pauseAcknowledged"] = True

    def close(self):
        self.thread.join(timeout=0.5)
        self.stop.set()
        self.thread.join(timeout=4)
        self.listener.close()
        if self.thread.is_alive() or self.failure:
            raise RuntimeError("proxy did not finish cleanly: " + str(self.failure))


def packet(*values):
    return b"".join(struct.pack(">I", len(value)) + value for value in values)


def read_commercial_ready(pipe, prefix=b"KVP_CROSS_READY "):
    for line in iter(pipe.readline, b""):
        _, marker, payload = line.partition(prefix)
        if marker:
            return json.loads(payload)
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--case", choices=("valid-no-grant", "fragmented-kvp3", "wrong-name", "wrong-root-pin", "revoked-client", "expired-server", "expired-crl", "missing-client", "bad-alpn", "bad-tls12", "bad-path", "bad-subprotocol", "origin", "text") + PROXY_CASES + LIVE_CASES + CONCURRENT_CASES + COMMERCIAL_CHOICES)
    parser.add_argument("--commercial", action="store_true", help="use the Rust commercial fixture test executable")
    args = parser.parse_args()
    commercial = args.commercial or args.case in COMMERCIAL_CHOICES
    if commercial and args.case and args.case not in COMMERCIAL_CHOICES:
        parser.error("--commercial requires a commercial case")
    results = []
    cases = ("valid-no-grant", "fragmented-kvp3", "wrong-name", "wrong-root-pin", "revoked-client",
                     "expired-server", "expired-crl", "missing-client", "bad-alpn", "bad-tls12",
                     "bad-path", "bad-subprotocol", "origin", "text")
    for scenario in ((args.case,) if args.case else COMMERCIAL_CASES if commercial else cases):
        results.append(run_case(scenario, args.server.resolve(), args.client.resolve()))
        print(json.dumps(results[-1], ensure_ascii=False), flush=True)
    assert len(results) == (1 if args.case else len(COMMERCIAL_CASES) if commercial else len(cases))
    args.evidence.parent.mkdir(parents=True, exist_ok=True)
    args.evidence.write_text(json.dumps({
        "scope": "LOCAL_COMMERCIAL_WSS_CONNECT_FIXTURE" if commercial else "LOCAL_CROSS_LANGUAGE_TLS_WSS_NO_DATA_ADMISSION",
        "ephemeralFixturePolicyCreated": commercial, "operationalSignerInvoked": False, "caInstalled": False,
        **({} if commercial else {"policyCreated": False, "grants": 0, "signerInvoked": False}),
        "privateKeyFilesWrittenByHarness": False,
        "clientKeyStorage": "temporary named CurrentUser CNG, non-exportable; deletion verified",
        "vpnNativeE2E": False, "cases": results}, indent=2), encoding="utf-8")


def run_case(scenario, server_exe, client_dll):
    commercial = scenario in COMMERCIAL_CHOICES
    readmission = scenario == READMISSION_CASE
    fetched = []
    document = b""
    publications = {}
    selected = "crl1"
    transitions = []
    path = f"/{uuid.uuid4().hex}/base.crl"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != path:
                self.send_error(404)
                return
            current = selected
            fetched.append(current)
            if current == "503":
                self.send_error(503)
                return
            body = publications.get(current, document)
            self.send_response(200)
            self.send_header("Content-Type", "application/pkix-crl")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache, no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            nonlocal selected
            if scenario == "proxy-backpressure" and self.path == path + "/pause":
                if proxy is None or proxy.pause.is_set():
                    self.send_error(400)
                    return
                proxy.pause_client()
                self.send_response(204)
                self.end_headers()
                return
            if scenario not in LIVE_CASES or self.path != path + "/transition":
                self.send_error(404)
                return
            value = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("ascii")
            allowed = (["crl2", "crl1"] if scenario == "live-crl-replay" else
                       ["revoked"] if scenario == "live-revoke-server" else ["503"])
            if len(transitions) >= len(allowed) or value != allowed[len(transitions)]:
                self.send_error(400)
                return
            selected = value
            transitions.append(value)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    http.daemon_threads = True
    thread = threading.Thread(target=http.serve_forever, daemon=True)
    thread.start()
    server = None
    client_process = None
    grant_issuer = None
    proxy = None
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
        revoked_client_cert = None
        if scenario == "concurrent-revocation":
            revoked_client_cert, _ = issue("revoked-client", 43, ExtendedKeyUsageOID.CLIENT_AUTH,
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
        if scenario == "concurrent-revocation":
            builder = builder.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(43)
                .revocation_date(now-timedelta(minutes=2)).build())
        document = builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        publications["crl1"] = document
        def next_crl(revoke):
            newer = (x509.CertificateRevocationListBuilder().issuer_name(issuer)
                .last_update(now-timedelta(minutes=1)).next_update(now+timedelta(hours=1))
                .add_extension(x509.CRLNumber(2), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False))
            if revoke:
                newer = newer.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(10)
                    .revocation_date(now-timedelta(seconds=30)).build())
            return newer.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        if scenario in LIVE_CASES:
            publications["crl2"] = next_crl(False)
            publications["revoked"] = next_crl(True)
        der = lambda value: value.public_bytes(serialization.Encoding.DER)
        private = lambda value: value.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        command = [str(server_exe)]
        fixture = [der(root), der(server_cert), private(server_key), document]
        if commercial:
            command.extend(["--ignored", "--exact", COMMERCIAL_TEST, "--nocapture", "--test-threads=1"])
            peer_cert, peer_key = issue("cross-peer", 44, ExtendedKeyUsageOID.CLIENT_AUTH)
            fixture = [scenario.encode("ascii"), *fixture, der(client_cert), der(peer_cert), private(peer_key)]
            if readmission:
                partner_cert, partner_key = issue("cross-witness-partner", 45, ExtendedKeyUsageOID.CLIENT_AUTH)
                fixture.extend((der(partner_cert), private(partner_key)))
        elif scenario in CONCURRENT_CASES:
            command.append("--concurrent")
        server = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        server.stdin.write(packet(*fixture))
        server.stdin.flush()
        if not commercial:
            server.stdin.close()
            server.stdin = None
        ready_queue = queue.Queue()
        def get_ready():
            value = read_commercial_ready(server.stdout) if commercial else server.stdout.readline()
            ready_queue.put(value)
        threading.Thread(target=get_ready, daemon=True).start()
        ready_value = ready_queue.get(timeout=12)
        if not ready_value:
            _, error = server.communicate(timeout=5)
            raise RuntimeError("Rust fixture did not start: " + error.decode("utf-8", errors="replace"))
        ready = ready_value if commercial else json.loads(ready_value)
        if not commercial:
            assert ready["grants"] == 0 and ready["policyLoaded"] is False
        values = [der(root), der(client_cert), str(ready["port"]).encode("ascii")]
        if scenario == "concurrent-revocation":
            values.append(der(revoked_client_cert))
        if scenario in LIVE_CASES:
            values.extend([url.encode("ascii"), str(Path.cwd() / ".codex" / "g4-wss-live-crl-20261114").encode("utf-8")])
        if commercial:
            proxy = FixedTargetProxy(ready["port"], READMISSION_PROXY if readmission else "proxy-200")
            if scenario == "commercial-password-l3":
                grant_issuer = subprocess.Popen(
                    ["dotnet", str(client_dll), "--issue-cross-grant"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                key_queue = queue.Queue()
                threading.Thread(target=lambda: key_queue.put(grant_issuer.stdout.readline()), daemon=True).start()
                spki = key_queue.get(timeout=5).strip()
                assert 0 < len(spki) <= 256 and base64.b64decode(spki, validate=True)
                ready["grantSpki"] = spki.decode("ascii")
            checkpoint_base = Path.cwd() / ".codex" / "builds" / "frank-wss" / "cross-crl"
            values.extend([json.dumps(ready).encode("ascii"), url.encode("ascii"),
                           str(checkpoint_base).encode("utf-8"), str(proxy.port).encode("ascii")])
        if scenario in PROXY_CASES:
            proxy = FixedTargetProxy(ready["port"], scenario)
            values.append(str(proxy.port).encode("ascii"))
            if scenario == "proxy-backpressure":
                values.append((url + "/pause").encode("ascii"))
        if readmission:
            return finish_readmission(server, client_process, proxy, values, fetched)
        if grant_issuer is not None:
            client_process.stdin.write(packet(*values))
            client_process.stdin.close()
            client_process.stdin = None
            requests = queue.Queue()
            threading.Thread(target=lambda: requests.put(
                read_commercial_ready(server.stdout, b"KVP_CROSS_GRANT ")), daemon=True).start()
            request = requests.get(timeout=8)
            assert request and "token" not in request, "live KVP4 coordinates not received"
            envelope, _ = grant_issuer.communicate(input=packet(json.dumps(request).encode("ascii")), timeout=5)
            assert grant_issuer.returncode == 0 and 0 < len(envelope.strip()) <= 8192, "grant issuer failed"
            server.stdin.write(packet(envelope.strip()))
            server.stdin.flush()
        client_stdout, client_stderr = client_process.communicate(
            input=None if grant_issuer is not None else packet(*values), timeout=12)
        assert client_process.returncode == 0, "C# probe process failed: " + client_stderr.decode("utf-8", errors="replace")
        client_lines = client_stdout.splitlines()
        client = json.loads(client_lines[0])
        assert json.loads(client_lines[-1])["fixtureKeyDeleted"] is True
        if commercial:
            assert json.loads(client_lines[1])["checkpointDeleted"] is True
            return finish_commercial(scenario, server, proxy, client, fetched)
        if proxy:
            proxy.close()
        stdout, stderr = server.communicate(timeout=12)
        assert server.returncode == 0, "Rust probe failed: " + stderr.decode("utf-8", errors="replace")
        peer = json.loads(stdout)
        assert not client["admissionReturned"] and not client["activeTransportCreated"] and not peer["admitted"]
        if scenario in CONCURRENT_CASES:
            assert client["simultaneousOpened"] == 3 and client["denied1"] and client["denied2"], (client, peer)
            assert client["idleReadCancelled"], client
            assert client["textClosed"] if scenario == "concurrent-isolation" else client["revokedRefused"], client
            assert peer["acceptLimit"] == 4 and peer["errors"] == ["Transport", "Transport", "Unauthorized", "Unauthorized"], peer
            assert fetched, "online CRL must actually be fetched"
        elif scenario in LIVE_CASES:
            expected = {"live-revoke-server": ("revoked", "CryptographicException", "Certificat révoqué"),
                        "live-http-503": ("503", "HttpRequestException", "503"),
                        "live-crl-replay": ("crl1", "CryptographicException", "CRL antérieure ou incohérente")}[scenario]
            assert client["websocketOpened"] and client["firstCheckPassed"] and client["transitionServed"] and client["checkRejected"], (client, fetched)
            assert client["checkpointCleaned"] and client["checkpointAclRestricted"] and client["socketDisposed"] and client["errorType"] == expected[1] and expected[2] in " ".join(client["errors"]), client
            assert expected[0] in fetched and peer["error"] == "Transport", (client, peer, fetched)
            if scenario == "live-crl-replay":
                assert client["secondCheckPassed"] and transitions == ["crl2", "crl1"] and "crl2" in fetched, (client, fetched)
        elif scenario in PROXY_CASES:
            seen = proxy.observed
            assert seen["connections"] == 1 and seen["targetExact"] and seen["headersExact"], (seen, client, peer, len(fetched))
            if scenario == "proxy-backpressure":
                assert seen["upstreamConnections"] == 1 and seen["pauseAcknowledged"] and seen["forwardedAfterPause"] == 0, (seen, client)
                assert client["websocketOpened"] and client["pauseAck"] and client["pendingBeforeCancel"], client
                assert client["cancelled"] and client["cancelElapsedMs"] <= 2000 and not client["canWriteAfterCancel"], client
                assert peer["error"] == "Transport" and fetched, (peer, fetched)
            elif scenario == "proxy-200":
                assert seen["upstreamConnections"] == 1 and client["websocketOpened"] and client["stage"] == "admission", (seen, client)
                assert peer["error"] == "Unauthorized" and fetched, (peer, len(fetched))
            elif scenario == "proxy-tls-failure":
                assert seen["upstreamConnections"] == 1 and seen["clientBytesAfterConnect"] > 0 and (seen["clientEof"] or seen["clientReset"]), seen
                assert not client["websocketOpened"] and client["result"] == "refused" and peer["error"] != "ProbeTimeout", (client, peer)
            else:
                assert seen["upstreamConnections"] == 0 and seen["clientBytesAfterConnect"] == 0 and (seen["clientEof"] or seen["clientReset"]), seen
                assert not client["websocketOpened"] and client["result"] == "refused" and peer["error"] == "ProbeTimeout", (client, peer)
                if scenario == "proxy-cancel":
                    assert client["elapsedMs"] < 4000 and "Canceled" in client["errorType"], client
                else:
                    assert scenario[-3:] in " ".join(client["errors"]), client
        elif scenario in ("valid-no-grant", "fragmented-kvp3"):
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
            "fixtureCngKeyDeleted": True, "proxy": proxy.observed if proxy else None,
            "crlHttpFetches": len(fetched), "crlPublicationsServed": fetched, "transitions": transitions, "rootSha256": hashlib.sha256(der(root)).hexdigest(),
            "serverSha256": hashlib.sha256(der(server_cert)).hexdigest(),
            "clientSha256": hashlib.sha256(der(client_cert)).hexdigest()}
    except Exception as error:
        if readmission:
            for name, process in (("Rust", server), (".NET", client_process)):
                if process is not None and process.poll() is not None and process.stderr and not process.stderr.closed:
                    diagnostic = process.stderr.read().decode("utf-8", errors="replace").strip()
                    if diagnostic:
                        error.add_note(f"{name} fixture: {diagnostic}")
        raise
    finally:
        if grant_issuer is not None and grant_issuer.poll() is None:
            grant_issuer.kill()
            grant_issuer.wait(timeout=5)
        if proxy and proxy.thread.is_alive():
            proxy.close()
        if server is not None and server.poll() is None:
            server.kill()
            server.wait(timeout=5)
        if client_process is not None and client_process.poll() is None:
            # Closing stdin lets the managed finally delete its fixture CNG key.
            client_process.communicate(timeout=8)
        http.shutdown()
        http.server_close()
        thread.join(timeout=3)


def finish_commercial(scenario, server, proxy, client, fetched):
    proxy.close()
    stdout, stderr = server.communicate(input=packet(b"complete"), timeout=12)
    assert server.returncode == 0, (stdout + stderr).decode("utf-8", errors="replace")
    prefix = b"KVP_CROSS_RESULT "
    peer, = (json.loads(line[len(prefix):]) for line in stdout.splitlines() if line.startswith(prefix))
    seen = proxy.observed
    assert seen["connections"] == seen["upstreamConnections"] == 1 and seen["headersExact"], seen
    assert seen["clientBytesAfterConnect"] > 0, seen
    if scenario.endswith(("-l2", "-l3")):
        layer = int(scenario[-1])
        assert client["admitted"] and client["revalidated"] and client["transport"] == "wss_data", client
        assert client["layer"] == layer and client["payloadBytes"] == peer["peerPayloadBytes"] == 60, (client, peer)
        assert client["signedRouteAndDns"] == (scenario == "commercial-password-l3"), client
        assert peer["admitted"] and peer["observedWss"] and peer["routed"] == (layer == 3), peer
        assert fetched, "CRL must be fetched"
    else:
        stage = "tls-pin" if scenario.endswith("wrong-pin") else "admission"
        assert not client["admitted"] and client["stage"] == stage, client
        assert not peer["admitted"] and not peer["observedWss"] and peer["peerPayloadBytes"] == 0, peer
    return {"scenario": scenario, "passed": True, "client": client, "server": peer,
            "fixtureCngKeyDeleted": True, "proxy": seen, "crlHttpFetches": len(fetched)}


def await_stage(read, name):
    messages = queue.Queue()

    def receive():
        try:
            messages.put(read())
        except (OSError, ValueError) as error:
            messages.put(error)

    threading.Thread(target=receive, daemon=True).start()
    try:
        message = messages.get(timeout=6)
    except queue.Empty as error:
        raise RuntimeError(f"timeout waiting for {name}") from error
    if isinstance(message, Exception):
        raise RuntimeError(f"invalid fixture data for {name}") from message
    if not message:
        raise RuntimeError(f"fixture closed before {name}")
    return message


def finish_readmission(server, client, proxy, values, fetched):
    def engine(stage):
        prefix = f"KVP_CROSS_{stage} ".encode("ascii")
        result = await_stage(lambda: read_commercial_ready(server.stdout, prefix), stage)
        assert result["pid"] == server.pid, result
        return result

    def windows(stage):
        result = json.loads(await_stage(client.stdout.readline, stage))
        assert result["stage"] == stage, result
        return result

    client.stdin.write(packet(*values))
    client.stdin.flush()
    before = engine("BEFORE_CUT")
    client_before = windows("before-cut")
    assert before["generation"] == client_before["generation"] and server.poll() is None
    proxy.cut_first_tunnel()
    closed = windows("closed")
    assert closed["closure"] in ("eof", "websocket-closed-prematurely"), closed
    outage = engine("OUTAGE")
    assert outage["removedGeneration"] == before["generation"], outage
    assert len(proxy.tunnels) == 1 and server.poll() is None
    client.stdin.write(packet(b"reconnect"))
    client.stdin.flush()
    after = engine("READMITTED")
    client_after = windows("readmitted")
    assert before["generation"] != after["generation"] == client_after["generation"]
    assert client_before["subjectHash"] == client_after["subjectHash"]
    assert before["witness"] == outage["witness"] == after["witness"]
    assert all(phase["witnessBytesEachDirection"] == 60 for phase in (before, outage, after))
    for engine_phase, windows_phase in ((before, client_before), (after, client_after)):
        assert windows_phase["revalidated"]
        assert engine_phase["clientBytesEachDirection"] == windows_phase["bytesSent"] == windows_phase["bytesReceived"] == 60

    client_stdout, client_stderr = client.communicate(timeout=6)
    assert client.returncode == 0, client_stderr.decode("utf-8", errors="replace")
    checkpoint, key = map(json.loads, client_stdout.splitlines())
    assert checkpoint["checkpointDeleted"] and key["fixtureKeyDeleted"]
    proxy.close()
    first, second = proxy.tunnels
    assert proxy.observed["connections"] == proxy.observed["upstreamConnections"] == 2, proxy.observed
    assert first["closeReason"] == "proxy-cut" and second["closeReason"] in ("client-eof", "client-reset"), proxy.tunnels
    assert first["targetPort"] == second["targetPort"] == proxy.target_port
    assert first["clientSourcePort"] != second["clientSourcePort"], proxy.tunnels
    assert first["upstreamSourcePort"] != second["upstreamSourcePort"], proxy.tunnels
    assert all(tunnel["headersExact"] and tunnel["clientBytes"] > 0 and tunnel["serverBytes"] > 0
               for tunnel in proxy.tunnels), proxy.tunnels
    stdout, stderr = server.communicate(input=packet(b"complete"), timeout=6)
    assert server.returncode == 0, (stdout + stderr).decode("utf-8", errors="replace")
    assert fetched, "CRL must be fetched"
    return {
        "scenario": READMISSION_CASE, "passed": True,
        "client": {"pid": client.pid, "before": client_before, "closed": closed, "after": client_after},
        "engine": {"before": before, "during": outage, "after": after},
        "proxy": {"port": proxy.port, **proxy.observed, "tunnels": proxy.tunnels},
        "fixtureCngKeyDeleted": True, "crlHttpFetches": len(fetched),
    }


if __name__ == "__main__":
    main()
