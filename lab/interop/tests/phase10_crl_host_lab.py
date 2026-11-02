#!/usr/bin/env python3
"""Hôte CRL public à deux adresses explicites, réservé au laboratoire."""
import argparse
import datetime as dt
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import sys
import threading
from urllib.parse import urlsplit
from cryptography import x509

MAX_CRL = 1024 * 1024
ROUTE = re.compile(r"/kvp-p10-[0-9a-f]{32}\.crl\Z")


def regular_file(path, maximum):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > maximum or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Fichier public invalide, trop grand ou point de réanalyse")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise ValueError("Fichier public trop grand")
    return data


def prepare(public_dir, expected_hash, loopback):
    directory = Path(public_dir)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Répertoire public invalide ou point de réanalyse")
    if {p.name for p in directory.iterdir()} != {"ca.crl", "crl-endpoints.json"}:
        raise ValueError("Répertoire public dédié requis avec uniquement ca.crl et crl-endpoints.json")
    raw = regular_file(directory / "ca.crl", MAX_CRL)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash):
        raise ValueError("SHA-256 attendu invalide")
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected_hash.lower()):
        raise ValueError("SHA-256 CRL différent")
    try:
        crl = x509.load_der_x509_crl(raw)
        now = dt.datetime.now(dt.timezone.utc)
        if crl.next_update_utc is None or not crl.last_update_utc <= now < crl.next_update_utc:
            raise ValueError("CRL hors période de validité")
    except ValueError as error:
        raise ValueError("CRL DER invalide ou hors période de validité") from error
    metadata = json.loads(regular_file(directory / "crl-endpoints.json", 4096))
    if not isinstance(metadata, dict) or set(metadata) != {"mode", "urls"} or metadata["mode"] != "LAB_ONLY":
        raise ValueError("Manifeste CRL invalide")
    urls = metadata["urls"]
    if not isinstance(urls, list) or len(urls) != 2 or not all(isinstance(u, str) for u in urls):
        raise ValueError("Deux URL CRL explicites requises")
    parsed = [urlsplit(u) for u in urls]
    expected = {"127.0.0.1", "127.0.0.2"} if loopback else {"198.18.10.1", "198.18.20.1"}
    try:
        if ({p.hostname for p in parsed} != expected or any(p.scheme != "http" or p.username or p.password or
            p.query or p.fragment or not ROUTE.fullmatch(p.path) or p.port is None or p.port == 0 or
            p.netloc != f"{p.hostname}:{p.port}" for p in parsed) or
            parsed[0].path != parsed[1].path or parsed[0].port != parsed[1].port):
            raise ValueError("URL CRL hors périmètre LAB_ONLY")
    except ValueError as error:
        raise ValueError("URL CRL hors périmètre LAB_ONLY") from error
    return raw, digest, parsed[0].path, [(p.hostname, p.port) for p in parsed], crl.next_update_utc


class PublicServer(http.server.HTTPServer):
    allow_reuse_address = False
    def server_bind(self):
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()
    def get_request(self):
        client, address = super().get_request()
        client.settimeout(2)
        return client, address


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != self.server.crl_path:
            self.send_error(404)
            return
        if dt.datetime.now(dt.timezone.utc) >= self.server.crl_expires:
            self.send_error(503)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/pkix-crl")
        self.send_header("Content-Length", str(len(self.server.crl)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(self.server.crl)
        print(json.dumps({"event": "crl_served", "local": self.server.server_address[0]}), flush=True)
    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser(description="Hôte public CRL LAB_ONLY ; deux écoutes explicites")
    parser.add_argument("--lab-only", required=True)
    parser.add_argument("--public-dir", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--provisioning-authorization")
    parser.add_argument("--loopback-test", action="store_true")
    parser.add_argument("--stop-on-stdin-eof", action="store_true")
    args = parser.parse_args()
    if args.lab_only != "LAB_ONLY":
        raise ValueError("Opt-in LAB_ONLY requis")
    if not args.loopback_test and (not args.provisioning_authorization or
        not args.provisioning_authorization.strip() or len(args.provisioning_authorization) > 256 or
        any(ord(c) < 32 for c in args.provisioning_authorization)):
        raise ValueError("Référence de provisionnement autorisé requise")
    crl, digest, path, endpoints, crl_expires = prepare(args.public_dir, args.sha256, args.loopback_test)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    servers = []
    workers = []
    try:
        # Complete both binds before announcing readiness or accepting traffic.
        for address in endpoints:
            server = PublicServer(address, Handler)
            server.crl = crl
            server.crl_path = path
            server.crl_expires = crl_expires
            servers.append(server)
        for server in servers:
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            worker.start()
            workers.append(worker)
        print(json.dumps({"event": "ready", "mode": "LAB_ONLY", "sha256": digest,
                          "listeners": [list(s.server_address) for s in servers], "path": path}), flush=True)
        if args.stop_on_stdin_eof:
            def read_until_eof():
                while sys.stdin.buffer.read(4096):
                    pass
                stop.set()
            threading.Thread(target=read_until_eof, daemon=True).start()
        stop.wait()
    finally:
        for server in servers[:len(workers)]:
            server.shutdown()
        for worker in workers:
            worker.join()
        for server in servers:
            server.server_close()
    print(json.dumps({"event": "stopped", "listeners_closed": len(servers)}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(json.dumps({"event": "error", "type": type(error).__name__, "message": str(error)}), file=sys.stderr, flush=True)
        raise SystemExit(1)
