#!/usr/bin/env python3
"""LAB_ONLY: actual policy server plus two independent localhost UDP/TCP relays."""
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
    if len(sys.argv) != 8 or sys.argv[7] not in ("allow", "deny"):
        raise ValueError("usage: server ca server-cert server-key client-a client-b allow|deny")
    server, ca, cert, key, client_a, client_b, mode = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="kvp-dual-v3-server-") as directory:
        base = Path(directory)
        for name, path in (("ca.der", ca), ("server.der", cert), ("key.der", key),
                           ("a.der", client_a), ("b.der", client_b)):
            shutil.copyfile(path, base / name)
            os.chmod(base / name, 0o600)
        now = int(time.time())
        bindings = [{"certificate_der": list((base / name).read_bytes()),
                     "organization_id": "lab-org", "hub_id": "lab", "port_id": port,
                     "vlan_id": 10, "source_mac": [2, 0, 0, 0, 0, port]}
                    for name, port in (("a.der", 1), ("b.der", 2))]
        rules = ([{"organization_id": "lab-org", "hub_id": "lab", "from_port": src, "to_port": dst}
                  for src, dst in ((1, 2), (2, 1))] if mode == "allow" else [])
        policy = {"version": 2, "lab_only": True, "organization_id": "lab-org", "revision": 1,
                  "issued_at": now-60, "expires_at": now+600, "revoked_subjects": [],
                  "max_sessions": 2, "queue_capacity": 8, "bindings": bindings, "rules": rules}
        raw = json.dumps(policy, separators=(",", ":")).encode()
        signing_key = ed25519.Ed25519PrivateKey.generate()
        (base / "policy.json").write_bytes(raw)
        (base / "policy.sig").write_bytes(signing_key.sign(raw))
        (base / "public.bin").write_bytes(signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        (base / "journal-key").write_bytes(os.urandom(32))
        env = {k: v for k, v in os.environ.items() if not k.startswith("KVPN_LAB_")}
        env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(base / "journal"),
                   KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key"))
        process = subprocess.Popen([server, "127.0.0.1:0", str(base / "server.der"), str(base / "key.der"),
                                    str(base / "ca.der"), str(base / "policy.json"), str(base / "policy.sig"),
                                    str(base / "public.bin")], stdout=subprocess.PIPE, stderr=sys.stderr,
                                   text=True, env=env)
        sockets = []
        try:
            line = process.stdout.readline().strip()
            if not line.startswith("LAB_ONLY READY 127.0.0.1:"):
                raise RuntimeError("serveur non prêt : " + line)
            server_port = int(line.rsplit(":", 1)[1])
            selector = selectors.DefaultSelector()
            with selector:
                selector.register(sys.stdin, selectors.EVENT_READ, ("stop", None))
                endpoints = []
                for _ in range(2):
                    listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen(1)
                    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.connect(("127.0.0.1", server_port))
                    sockets.extend((listener, udp))
                    endpoint = {"listener": listener, "udp": udp, "tcp": None, "buffer": bytearray()}
                    endpoints.append(endpoint); selector.register(listener, selectors.EVENT_READ, ("listen", endpoint))
                ports = [ep["udp"].getsockname()[1] for ep in endpoints]
                if ports[0] == ports[1]: raise RuntimeError("ports UDP WSL identiques")
                print("READY", *(ep["listener"].getsockname()[1] for ep in endpoints), *ports, flush=True)
                while process.poll() is None:
                    for selected, _ in selector.select(timeout=0.5):
                        kind, ep = selected.data
                        if kind == "stop": return
                        if kind == "listen":
                            tcp, peer = ep["listener"].accept()
                            if ep["tcp"] is not None or peer[0] != "127.0.0.1": raise RuntimeError("relais refusé")
                            ep["tcp"] = tcp; sockets.append(tcp)
                            selector.register(tcp, selectors.EVENT_READ, ("tcp", ep))
                            selector.register(ep["udp"], selectors.EVENT_READ, ("udp", ep))
                        elif kind == "tcp":
                            chunk = ep["tcp"].recv(65536)
                            if not chunk: return
                            ep["buffer"].extend(chunk)
                            while len(ep["buffer"]) >= 2:
                                length = struct.unpack("!H", ep["buffer"][:2])[0]
                                if not length: raise RuntimeError("datagramme vide")
                                if len(ep["buffer"]) < length+2: break
                                ep["udp"].send(ep["buffer"][2:2+length]); del ep["buffer"][:2+length]
                        else:
                            packet = ep["udp"].recv(65535)
                            ep["tcp"].sendall(struct.pack("!H", len(packet))+packet)
                raise RuntimeError("serveur arrêté prématurément")
        finally:
            for item in sockets: item.close()
            process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired: process.kill(); process.wait()


if __name__ == "__main__":
    main()
