#!/usr/bin/env python3
"""LAB_ONLY: real Unix policy server and framed loopback-only datagram relay."""
import json
import os
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def main():
    if len(sys.argv) != 6:
        raise ValueError("usage: full_server_wsl.py server ca server-cert server-key client-cert")
    server_bin, ca, server_cert, server_key, client_cert = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="kvp-full-interop-") as directory:
        base = Path(directory)
        for name, src in (("ca.der", ca), ("server.der", server_cert),
                          ("key.der", server_key), ("client.der", client_cert)):
            shutil.copyfile(src, base / name)
            os.chmod(base / name, 0o600)
        now = int(time.time())
        policy = {"version": 2, "lab_only": True, "organization_id": "lab-org", "revision": 1,
                  "issued_at": now - 60, "expires_at": now + 600, "revoked_subjects": [],
                  "max_sessions": 2, "queue_capacity": 8,
                  "bindings": [{"certificate_der": list((base / "client.der").read_bytes()),
                                "organization_id": "lab-org", "hub_id": "lab", "port_id": 1,
                                "vlan_id": 10, "source_mac": [2, 0, 0, 0, 0, 1]}], "rules": []}
        raw = json.dumps(policy, separators=(",", ":")).encode()
        key = ed25519.Ed25519PrivateKey.generate()
        (base / "policy.json").write_bytes(raw)
        (base / "policy.sig").write_bytes(key.sign(raw))
        (base / "public.bin").write_bytes(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        (base / "journal-key").write_bytes(os.urandom(32))
        env = os.environ.copy()
        env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(base / "journal"),
                   KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key"))
        # No optional admin/status service or peers may leak from caller environment.
        for name in list(env):
            if name.startswith("KVPN_LAB_") and name not in {"KVPN_LAB_POLICY_ORGANIZATION", "KVPN_LAB_POLICY_STATE", "KVPN_LAB_POLICY_JOURNAL_KEY"}:
                del env[name]
        process = subprocess.Popen([server_bin, "127.0.0.1:0", str(base / "server.der"), str(base / "key.der"),
                                    str(base / "ca.der"), str(base / "policy.json"), str(base / "policy.sig"),
                                    str(base / "public.bin")], stdout=subprocess.PIPE, stderr=sys.stderr, text=True, env=env)
        try:
            line = process.stdout.readline().strip()
            if not line.startswith("LAB_ONLY READY 127.0.0.1:"):
                raise RuntimeError("serveur non prêt : " + line)
            port = int(line.rsplit(":", 1)[1])
            with socket.socket() as listener, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, selectors.DefaultSelector() as sel:
                listener.bind(("127.0.0.1", 0)); listener.listen(1)
                udp.connect(("127.0.0.1", port))
                print("READY", listener.getsockname()[1], flush=True)
                sel.register(sys.stdin, selectors.EVENT_READ, "stop")
                sel.register(listener, selectors.EVENT_READ, "listen")
                tcp = None
                buffered = bytearray()
                while process.poll() is None:
                    for selected, _ in sel.select(timeout=0.5):
                        if selected.data == "stop":
                            return
                        if selected.data == "listen":
                            if tcp is not None:
                                raise RuntimeError("une seule connexion de relais autorisée")
                            tcp, peer = listener.accept()
                            if peer[0] != "127.0.0.1": raise RuntimeError("pair non local")
                            sel.register(tcp, selectors.EVENT_READ, "tcp")
                            sel.register(udp, selectors.EVENT_READ, "udp")
                        elif selected.data == "tcp":
                            chunk = tcp.recv(65536)
                            if not chunk: return
                            buffered.extend(chunk)
                            while len(buffered) >= 2:
                                length = struct.unpack("!H", buffered[:2])[0]
                                if length == 0: raise RuntimeError("datagramme vide")
                                if len(buffered) < length + 2: break
                                udp.send(buffered[2:2 + length]); del buffered[:2 + length]
                        else:
                            packet = udp.recv(65535)
                            tcp.sendall(struct.pack("!H", len(packet)) + packet)
                raise RuntimeError("serveur arrêté prématurément")
        finally:
            process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait()


if __name__ == "__main__":
    main()
