#!/usr/bin/env python3
"""LAB_ONLY: bounded read-only evidence export on the isolated Speed8 link."""
import argparse
import http.server
import ipaddress
import os
from pathlib import Path
import threading
import uuid

BASE = Path("/root/kvp-speed8")
ALLOWED = {
    "/server-results.json": ("server-results.json", "application/json"),
    "/protocol-traces.log": ("protocol-traces.log", "text/plain; charset=utf-8"),
}
SERVER = "198.18.90.1"
CLIENT = "198.18.90.2"
EXPECTED_UUID = uuid.UUID("ee094c5c-0dd3-49cc-b040-d5a3a8811dea")
MAX_BYTES = 16 * 1024 * 1024


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.client_address[0] not in (SERVER, CLIENT):
            self.send_error(403)
            return
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return
        item = ALLOWED.get(self.path)
        if item is None:
            self.send_error(404)
            return
        target = BASE / item[0]
        try:
            with target.open("rb") as source:
                data = source.read(MAX_BYTES + 1)
        except FileNotFoundError:
            self.send_error(404)
            return
        if len(data) > MAX_BYTES:
            self.send_error(413)
            return
        self.send_response(200)
        self.send_header("Content-Type", item[1])
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--lab-only", required=True, action="store_true")
    p.add_argument("--minutes", type=int, default=45)
    args = p.parse_args()
    actual = uuid.UUID(Path("/sys/class/dmi/id/product_uuid").read_text().strip())
    if (os.geteuid() != 0 or actual != EXPECTED_UUID
            or ipaddress.ip_address(SERVER) not in ipaddress.ip_network("198.18.90.0/30")
            or not 1 <= args.minutes <= 60):
        raise SystemExit("LAB_ONLY identity or lifetime rejected")
    server = http.server.ThreadingHTTPServer((SERVER, 8082), Handler)
    server.daemon_threads = True
    timer = threading.Timer(args.minutes * 60, server.shutdown)
    timer.daemon = True
    timer.start()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
