#!/usr/bin/env python3
"""LAB_ONLY: one native Windows policy server, two loopback listeners."""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def main():
    if len(sys.argv) != 8 or sys.argv[7] not in ("allow", "deny", "missing", "occupied", "same-ip"):
        raise ValueError("usage: server ca server-cert server-key client-a client-b allow|deny|missing|occupied|same-ip")
    server, ca, cert, key, client_a, client_b, mode = sys.argv[1:]
    # Parent was created by the harness with a protected current-user/SYSTEM
    # DACL; inherit it for keys and the explicitly provisioned journal.
    with tempfile.TemporaryDirectory(prefix="server-", dir=Path(ca).parent) as directory:
        base = Path(directory)
        for name, path in (("ca.der", ca), ("server.der", cert), ("key.der", key),
                           ("a.der", client_a), ("b.der", client_b)):
            shutil.copyfile(path, base / name)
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
        # Provision a fresh LAB_ONLY journal explicitly. The missing case
        # deliberately omits it to verify that startup fails closed.
        if mode != "missing":
            (base / "journal").write_bytes(b"")
        env = {k: v for k, v in os.environ.items() if not k.startswith("KVPN_LAB_")}
        env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(base / "journal"),
                   KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key"))
        if os.environ.get("KVPN_LAB_TEST_ENABLE_CONTROL") == "1":
            (base / "control-journal").write_bytes(b"")
            env.update(KVPN_LAB_CONTROL_ORGANIZATION="lab-org",
                       KVPN_LAB_CONTROL_JOURNAL=str(base / "control-journal"),
                       KVPN_LAB_CONTROL_TOKEN=secrets.token_hex(32))
        blocker = None
        first_address = "127.0.0.1:0"
        second_address = "127.0.0.2:0"
        if mode == "same-ip":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as two:
                one.bind(("127.0.0.1", 0)); two.bind(("127.0.0.1", 0))
                first_port, second_port = one.getsockname()[1], two.getsockname()[1]
            if first_port == second_port: raise RuntimeError("ports de test identiques")
            first_address = "127.0.0.1:" + str(first_port)
            second_address = "127.0.0.1:" + str(second_port)
        if mode == "occupied":
            blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            blocker.bind(("127.0.0.2", 0))
            second_address = "127.0.0.2:" + str(blocker.getsockname()[1])
        process = subprocess.Popen([server, first_address, str(base / "server.der"), str(base / "key.der"),
                                    str(base / "ca.der"), str(base / "policy.json"), str(base / "policy.sig"),
                                    str(base / "public.bin"), "--second-listen", second_address], stdout=subprocess.PIPE, stderr=sys.stderr,
                                   text=True, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            line = process.stdout.readline().strip()
            if mode in ("occupied", "same-ip"):
                if line:
                    raise RuntimeError("READY publié pour un second écouteur interdit : " + line)
                process.wait(timeout=5)
                if process.returncode == 0:
                    raise RuntimeError("second écouteur interdit accepté")
                if mode == "occupied": print("OCCUPIED_DENIED", flush=True)
                else: print("SAME_IP_DENIED", first_port, second_port, flush=True)
                return
            if not line.startswith("LAB_ONLY READY 127.0.0.1:"):
                raise RuntimeError("serveur non prêt : " + line)
            second = process.stdout.readline().strip()
            if not second.startswith("LAB_ONLY LISTEN 127.0.0.2:"):
                raise RuntimeError("second écouteur non prêt : " + second)
            print("READY", int(line.rsplit(":", 1)[1]), int(second.rsplit(":", 1)[1]), process.pid, flush=True)
            sys.stdin.buffer.read()
        finally:
            if blocker is not None:
                blocker.close()
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill(); process.wait()


if __name__ == "__main__":
    main()
