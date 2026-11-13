#!/usr/bin/env python3
"""LAB_ONLY: fixture CRL et X509Chain Windows, sans secrets écrits sur disque."""
import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import phase10_guest_fixture as fixture


def generate(directory, port, loopback, revoke_server=False, first_reachable=False):
    artifacts = {}
    with contextlib.redirect_stdout(io.StringIO()), patch.object(fixture, "emit", side_effect=lambda base, name, value: artifacts.update({name: value})):
        fixture.main(directory, mac_a="7E:40:3C:AF:22:8E", mac_b="02:10:20:30:40:50",
                     crl_port=port, _loopback_test=loopback, _revoke_server_test=revoke_server,
                     _loopback_first_reachable=first_reachable)
    ca = x509.load_der_x509_certificate(artifacts["ca.der"])
    crl = x509.load_der_x509_crl(artifacts["ca.crl"])
    ca.public_key().verify(crl.signature, crl.tbs_certlist_bytes, padding.PKCS1v15(), hashes.SHA256())
    assert crl.issuer == ca.subject and len(crl) == (1 if revoke_server else 0)
    urls = json.loads(artifacts["crl-endpoints.json"])["urls"]
    for name in ("server.der", "clientA.der", "clientB.der"):
        cert = x509.load_der_x509_certificate(artifacts[name])
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        assert [p.full_name[0].value for p in points] == urls
    policy = json.loads(artifacts["policy.json"])
    assert policy["bindings"][0]["source_mac"] == [0x7e, 0x40, 0x3c, 0xaf, 0x22, 0x8e]
    assert policy["bindings"][1]["source_mac"] == [2, 0x10, 0x20, 0x30, 0x40, 0x50]
    return artifacts, urls


def probe(directory, artifacts):
    root = Path(directory) / "public-ca.der"
    leaf = Path(directory) / "public-server.der"
    root.write_bytes(artifacts["ca.der"])
    leaf.write_bytes(artifacts["server.der"])
    script = Path(__file__).with_name("phase10_chain_probe.ps1")
    result = subprocess.run(["pwsh", "-NoProfile", "-File", str(script), "-RootPath", str(root),
                             "-LeafPath", str(leaf)], text=True, capture_output=True, timeout=25, check=True)
    return json.loads(result.stdout)


def main():
    if os.name != "nt":
        raise SystemExit("Windows requis pour X509Chain")
    with tempfile.TemporaryDirectory(prefix="kvp-crl-public-") as tmp:
        # Capture every generated item in memory, including private keys.
        for bad in ("01:00:00:00:00:01", "00:00:00:00:00:01", "invalid"):
            try:
                fixture.parse_mac(bad)
            except ValueError:
                pass
            else:
                raise AssertionError("MAC invalide acceptée")
        try:
            fixture.main(tmp, mac_a="7E:40:3C:AF:22:8E", mac_b="7E:40:3C:AF:22:8E")
        except ValueError:
            pass
        else:
            raise AssertionError("MAC dupliquée acceptée")
        artifacts, urls = generate(tmp, 18080, False)
        assert len(urls) == 2 and urls[0].startswith("http://198.18.10.1:18080/")
        assert urls[1].startswith("http://198.18.20.1:18080/")
        assert urls[0].split("/", 3)[3] == urls[1].split("/", 3)[3]
        del artifacts

        class Handler(http.server.BaseHTTPRequestHandler):
            requests = 0
            def do_GET(self):
                if self.path != self.server.crl_path:
                    self.send_error(404); return
                type(self).requests += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/pkix-crl")
                self.send_header("Content-Length", str(len(self.server.crl)))
                self.end_headers()
                self.wfile.write(self.server.crl)
            def log_message(self, *args):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
            artifacts, urls = generate(tmp, httpd.server_port, True, first_reachable=True)
            httpd.crl = artifacts["ca.crl"]
            httpd.crl_path = "/" + urls[0].split("/", 3)[3]
            worker = threading.Thread(target=httpd.serve_forever, daemon=True)
            worker.start()
            try:
                start = time.monotonic()
                result = probe(tmp, artifacts)
                assert result["Valid"] is True and not result["Status"], result
                assert Handler.requests > 0, "Première CRL non consultée"
                print(f"PASS Online premiere URL CRL boucle locale secondes={time.monotonic()-start:.3f}")
            finally:
                httpd.shutdown(); worker.join(timeout=5)

        (Path(tmp) / "public-ca.der").unlink()
        (Path(tmp) / "public-server.der").unlink()
        Handler.requests = 0
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
            artifacts, urls = generate(tmp, httpd.server_port, True)
            httpd.crl = artifacts["ca.crl"]
            httpd.crl_path = "/" + urls[1].split("/", 3)[3]
            worker = threading.Thread(target=httpd.serve_forever, daemon=True)
            worker.start()
            try:
                start = time.monotonic()
                result = probe(tmp, artifacts)
                assert result["Valid"] is True and not result["Status"], result
                assert Handler.requests > 0, "CRL non consultée"
                print(f"PASS Online seconde URL CRL boucle locale requetes={Handler.requests} secondes={time.monotonic()-start:.3f}")
            finally:
                httpd.shutdown(); worker.join(timeout=5)

        (Path(tmp) / "public-ca.der").unlink()
        (Path(tmp) / "public-server.der").unlink()
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
            artifacts, urls = generate(tmp, httpd.server_port, True, revoke_server=True)
            httpd.crl = artifacts["ca.crl"]
            httpd.crl_path = "/" + urls[1].split("/", 3)[3]
            worker = threading.Thread(target=httpd.serve_forever, daemon=True)
            worker.start()
            try:
                result = probe(tmp, artifacts)
                assert result["Valid"] is False and "Revoked" in result["Status"], result
                print("PASS certificat serveur révoqué refusé")
            finally:
                httpd.shutdown(); worker.join(timeout=5)

        # Fresh URL and CA: the previous CRL cannot make this test succeed from cache.
        with contextlib.closing(socket.socket()) as reserve:
            reserve.bind(("127.0.0.1", 0))
            unused = reserve.getsockname()[1]
        # probe() wrote only public certs; remove them before generating a new fixture.
        (Path(tmp) / "public-ca.der").unlink()
        (Path(tmp) / "public-server.der").unlink()
        artifacts, _ = generate(tmp, unused, True)
        result = probe(tmp, artifacts)
        assert result["Valid"] is False and any("RevocationStatusUnknown" in x for x in result["Status"]), result
        print("PASS refus fermé CRL indisponible: " + ",".join(result["Status"]))
    print("PASS MAC unicast locales et URL LAB_ONLY des deux segments")


if __name__ == "__main__":
    main()
