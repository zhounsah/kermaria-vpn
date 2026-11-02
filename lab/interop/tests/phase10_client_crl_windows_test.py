#!/usr/bin/env python3
"""CRL client Rust mTLS : cas valides et dégradés, Windows loopback."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

import phase10_guest_fixture as fixture
import phase10_crl_windows_test as chain_test
import phase10_crl_rust_windows_test as net
import phase10_split_mtls_windows_test as split


def generate(empty, port, **kwargs):
    out = {}
    with contextlib.redirect_stdout(io.StringIO()), patch.object(fixture, "emit", side_effect=lambda _, n, v: out.update({n: v})):
        fixture.main(empty, mac_a="7E:40:3C:AF:22:8E", mac_b="02:10:20:30:40:50",
                     crl_port=port, _loopback_test=True, _loopback_first_reachable=True, **kwargs)
    return out


def scenario(host_bin, server_bin, mode):
    with tempfile.TemporaryDirectory(prefix="kvp-client-crl-") as tmp:
        base = Path(tmp); empty = base / "empty"; private = base / "private"; public = base / "public"; probe = base / "probe"
        for p in (empty, private, public, probe): p.mkdir()
        split.protect(private)
        port = net.port_free()
        data = generate(empty, port, _revoke_client_a_test=mode == "revoked", _expired_crl_test=mode == "expired")
        for name in ("ca.crl", "crl-endpoints.json"): (public / name).write_bytes(data[name])
        for name in ("server-a.der", "server-a.key.der", "server-b.der", "server-b.key.der", "ca.der", "clientA.der",
                     "clientA.key.der", "clientB.der", "clientB.key.der", "policy.json", "policy.sig", "public.bin",
                     "policy-journal", "journal-key.bin"):
            (private / name).write_bytes(data[name])
        if mode == "unknown":
            client_crl = generate(empty, port)["ca.crl"]
        elif mode == "malformed": client_crl = b"not-a-crl"
        elif mode == "missing": client_crl = None
        else: client_crl = data.get("client-test.crl", data["ca.crl"])
        if client_crl is not None: (private / "client.crl").write_bytes(client_crl)
        crl_hash = hashlib.sha256(data["ca.crl"]).hexdigest()
        host = subprocess.Popen([str(host_bin), "--lab-only", "LAB_ONLY", "--public-dir", str(public), "--sha256",
                                 crl_hash, "--loopback-test", "--stop-on-stdin-eof"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        host_lines, host_thread = split.reader(host)
        server = None
        try:
            assert '"ready"' in host_lines.get(timeout=10)
            server_chain_fixture = dict(data); server_chain_fixture["server.der"] = data["server-a.der"]
            chain = chain_test.probe(probe, server_chain_fixture)
            assert chain["Valid"] and not chain["Status"], "CRL serveur Windows incorrecte : " + str(chain)
            env = {k: v for k, v in os.environ.items() if not k.startswith("KVPN_LAB_")}
            env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(private / "policy-journal"),
                       KVPN_LAB_POLICY_JOURNAL_KEY=str(private / "journal-key.bin"),
                       KVPN_LAB_REQUIRE_CLIENT_CRL="LAB_ONLY", KVPN_LAB_CLIENT_CRL=str(private / "client.crl"))
            if mode == "incomplete": del env["KVPN_LAB_CLIENT_CRL"]
            args = [str(server_bin), "127.0.0.1:0", *(str(private / x) for x in
                ("server-a.der", "server-a.key.der", "ca.der", "policy.json", "policy.sig", "public.bin")),
                "--second-listen", "127.0.0.2:0", "--second-server-cert", str(private / "server-b.der"),
                "--second-server-key", str(private / "server-b.key.der")]
            server = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            if mode in ("malformed", "missing", "incomplete"):
                stdout, _ = server.communicate(timeout=10)
                assert server.returncode != 0 and "READY" not in stdout, mode
                assert (private / "policy-journal").read_bytes() == b"", "journal modifié avant refus CRL"
                print("PASS CRL client " + mode + " : démarrage refusé")
                return
            lines, _ = split.reader(server)
            first, second = lines.get(timeout=10), lines.get(timeout=10)
            assert first.startswith("LAB_ONLY READY 127.0.0.1:") and second.startswith("LAB_ONLY LISTEN 127.0.0.2:")
            dll = Path(__file__).parent.parent / "split-cdp-test" / "bin" / "Release" / "net10.0-windows" / "SplitCdpTest.dll"
            def connect(role):
                return subprocess.run(["dotnet", str(dll), str(private), first.rsplit(":", 1)[1],
                                       second.rsplit(":", 1)[1], role], capture_output=True, text=True, timeout=20)
            result = connect("A")
            if mode == "valid":
                assert result.returncode == 0 and "admission KVP3 A" in result.stdout, result.stderr
            else:
                assert result.returncode != 0 and "admission KVP3 A" not in result.stdout, mode
            if mode == "revoked":
                allowed = connect("B")
                assert allowed.returncode == 0 and "admission KVP3 B" in allowed.stdout, allowed.stderr
            print("PASS CRL client " + mode + (" : admission A" if mode == "valid" else " : A refusé") +
                  (", B non révoqué admis" if mode == "revoked" else ""))
        finally:
            if server and server.poll() is None: server.kill(); server.wait(timeout=10)
            if server and mode not in ("malformed", "missing", "incomplete"):
                log = server.stderr.read()
                assert '"event":"client_crl_mode","enforced":true' in log, log
            host.stdin.close()
            try: exit_code = host.wait(timeout=10)
            except subprocess.TimeoutExpired: host.kill(); host.wait(); raise
            host_thread.join(timeout=3)
            assert exit_code == 0


if __name__ == "__main__":
    if len(sys.argv) != 3: raise SystemExit("Usage: phase10_client_crl_windows_test.py CRL_HOST SERVER")
    for name in ("valid", "revoked", "expired", "unknown", "malformed", "missing", "incomplete"):
        scenario(Path(sys.argv[1]), Path(sys.argv[2]), name)
