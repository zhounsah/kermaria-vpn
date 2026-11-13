#!/usr/bin/env python3
"""Banc mTLS .NET -> deux écouteurs Rust, identités éphémères locales."""
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading

import phase10_crl_windows_test as fixtures
import phase10_crl_rust_windows_test as net


def protect(directory):
    script = r'''
$ErrorActionPreference='Stop'
$d=$env:KVP_SPLIT_TEST_DIR
$user=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$sys=[System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl=[System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($user); $acl.SetAccessRuleProtection($true,$false)
$inherit=[System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
foreach($sid in @($user,$sys)) { $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow')) }
Set-Acl -LiteralPath $d -AclObject $acl
$actual=Get-Acl -LiteralPath $d
if(-not $actual.AreAccessRulesProtected) { throw 'DACL non protégée' }
foreach($rule in $actual.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
  if($rule.AccessControlType -ne 'Allow' -or ($rule.IdentityReference -ne $user -and $rule.IdentityReference -ne $sys)) { throw 'DACL inattendue' }
}
'''
    env = os.environ.copy(); env["KVP_SPLIT_TEST_DIR"] = str(directory)
    subprocess.run(["pwsh", "-NoProfile", "-Command", script], env=env, check=True, timeout=15)


def reader(process):
    result = queue.Queue()
    thread = threading.Thread(target=lambda: [result.put(line.strip()) for line in process.stdout], daemon=True)
    thread.start()
    return result, thread


def main(crl_host, server):
    if os.name != "nt" or not Path(crl_host).is_file() or not Path(server).is_file():
        raise SystemExit("Windows et deux binaires locaux requis")
    with tempfile.TemporaryDirectory(prefix="kvp-split-mtls-") as tmp:
        root = Path(tmp); empty = root / "empty"; public = root / "public"; private = root / "private"
        for folder in (empty, public, private): folder.mkdir()
        protect(private)
        port = net.port_free()
        artifacts, _ = fixtures.generate(empty, port, True, first_reachable=True)
        for name in ("ca.crl", "crl-endpoints.json"):
            (public / name).write_bytes(artifacts[name])
        for name in ("server-a.der", "server-a.key.der", "server-b.der", "server-b.key.der", "ca.der",
                     "clientA.der", "clientA.key.der", "clientB.der", "clientB.key.der", "policy.json",
                     "policy.sig", "public.bin", "policy-journal", "journal-key.bin", "ca.crl"):
            (private / name).write_bytes(artifacts[name])
        digest = hashlib.sha256(artifacts["ca.crl"]).hexdigest()
        host = subprocess.Popen([str(crl_host), "--lab-only", "LAB_ONLY", "--public-dir", str(public),
                                 "--sha256", digest, "--loopback-test", "--stop-on-stdin-eof"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        host_lines, host_thread = reader(host)
        server_process = None
        try:
            assert json.loads(host_lines.get(timeout=10))["event"] == "ready"
            env = {key: value for key, value in os.environ.items() if not key.startswith("KVPN_LAB_")}
            env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org", KVPN_LAB_POLICY_STATE=str(private / "policy-journal"),
                       KVPN_LAB_POLICY_JOURNAL_KEY=str(private / "journal-key.bin"),
                       KVPN_LAB_REQUIRE_CLIENT_CRL="LAB_ONLY", KVPN_LAB_CLIENT_CRL=str(private / "ca.crl"))
            server_args = [str(server), "127.0.0.1:0", *(str(private / x) for x in
                ("server-a.der", "server-a.key.der", "ca.der", "policy.json", "policy.sig", "public.bin")),
                "--second-listen", "127.0.0.2:0", "--second-server-cert", str(private / "server-b.der"),
                "--second-server-key", str(private / "server-b.key.der")]
            incomplete = subprocess.run(server_args[:-2], capture_output=True, text=True, env=env, timeout=10)
            assert incomplete.returncode != 0 and "READY" not in incomplete.stdout, "clé de la deuxième écoute non requise"
            server_process = subprocess.Popen(server_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
            server_lines, _ = reader(server_process)
            first = server_lines.get(timeout=10); second = server_lines.get(timeout=10)
            assert first.startswith("LAB_ONLY READY 127.0.0.1:") and second.startswith("LAB_ONLY LISTEN 127.0.0.2:")
            dll = Path(__file__).parent.parent / "split-cdp-test" / "bin" / "Release" / "net10.0-windows" / "SplitCdpTest.dll"
            result = subprocess.run(["dotnet", str(dll), str(private), first.rsplit(":", 1)[1],
                                     second.rsplit(":", 1)[1]], capture_output=True, text=True, timeout=25)
            if result.returncode: raise RuntimeError(result.stdout + "\n" + result.stderr)
            print(result.stdout, end="")
            events = [json.loads(host_lines.get(timeout=5)), json.loads(host_lines.get(timeout=5))]
            assert [event["local"] for event in events] == ["127.0.0.1", "127.0.0.2"], events
            print("PASS deux certificats distincts présentés sur les écouteurs attendus, CRL locales consultées")
        finally:
            if server_process and server_process.poll() is None:
                server_process.kill(); server_process.wait(timeout=10)
            host.stdin.close()
            try: code = host.wait(timeout=10)
            except subprocess.TimeoutExpired: host.kill(); host.wait(); raise
            host_thread.join(timeout=3)
            if code != 0: raise RuntimeError("arrêt hôte CRL échoué")


if __name__ == "__main__":
    if len(sys.argv) != 3: raise SystemExit("Usage: phase10_split_mtls_windows_test.py CRL_HOST_EXE SERVER_EXE")
    main(sys.argv[1], sys.argv[2])
