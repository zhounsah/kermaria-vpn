#!/usr/bin/env python3
"""LAB_ONLY: exercise Web API -> real Rust request -> separate signer -> applied policy."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "lab/interop/tests/phase10_guest_fixture.py"
# Racine privee des fixtures. %LOCALAPPDATA%\KermariaVPN n'est plus un espace
# de travail du projet : la racine vit par defaut sous le dossier du projet, et
# reste surchargeable pour un emplacement a ACL restreintes.
# Racine privee des fixtures. La cle de signature Ed25519 est conservee pour ce
# banc : le generateur exige alors un dossier dedie hors arbre Git, dont les ACL
# sont verifiees par Phase10-PolicySigning-LAB.ps1. C'est la racine durable
# KVPN_LAB_SECRETS_ROOT, et plus %LOCALAPPDATA%\KermariaVPN, que les consignes
# du projet proscrivent comme espace de travail.
PRIVATE_ROOT = Path(os.environ.get("KVPN_LAB_SECRETS_ROOT", r"C:\LAB_ONLY-KVP\pki"))
# Le generateur relit cette variable pour verifier que le dossier de campagne
# est bien un enfant direct de la racine protegee : la lui transmettre evite
# qu'il retombe sur l'ancien chemin par defaut.
os.environ["KVPN_LAB_SECRETS_ROOT"] = str(PRIVATE_ROOT)
TARGET = Path(os.environ.get("KVPN_SPRINT11_TARGET",
                             ROOT / ".build/cargo-gnu/release"))
SERVER = Path(os.environ.get("KVPN_SPRINT11_SERVER_BIN", TARGET / "kvp-server-lab.exe"))
APPROVER = Path(os.environ.get("KVPN_SPRINT11_APPROVER_BIN", TARGET / "kvp-enrollment-approve-lab.exe"))
PROBE = Path(os.environ.get("KVPN_SPRINT11_PROBE_BIN", TARGET / "kvp-probe-lab.exe"))
API = Path(os.environ.get("KVPN_SPRINT11_API_DLL", ROOT / "server/control-api/Kermaria.ControlApi/bin/Release/net10.0/Kermaria.ControlApi.dll"))


def port(udp=False):
    """Port libre sur la boucle locale, en TCP ou en UDP.

    Windows reserve des plages de ports par protocole, notamment pour Hyper-V.
    Un port libre en TCP peut donc etre interdit en UDP : le moteur echouait
    alors au bind avec l'erreur 10013. Le port QUIC doit etre reserve sur le
    protocole qui sera reellement utilise.
    """
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(url, token, method="GET", value=None, headers=None):
    data = None if value is None else json.dumps(value, separators=(",", ":")).encode()
    fields = {} if token is None else {"Authorization": "Bearer " + token}
    if data is not None:
        fields["Content-Type"] = "application/json"
    fields.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=fields, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, None


def wait_http(url, token, process, deadline=15):
    until = time.monotonic() + deadline
    while time.monotonic() < until:
        if process.poll() is not None:
            raise RuntimeError("Process exited before readiness")
        try:
            status, value = request(url, token)
            if status == 200:
                return value
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        time.sleep(0.1)
    raise TimeoutError("HTTP readiness")


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main(first_port=False):
    for binary in (SERVER, APPROVER, PROBE, API):
        if not binary.is_file():
            raise FileNotFoundError(binary)
    PRIVATE_ROOT.mkdir(parents=True, exist_ok=True)
    base = PRIVATE_ROOT / ("sprint11-" + uuid.uuid4().hex)
    base.mkdir()
    if base.resolve().parent != PRIVATE_ROOT.resolve() or base.is_symlink():
        raise RuntimeError("Unsafe fixture directory")
    server = api = probe = None
    try:
        subprocess.run([sys.executable, str(FIXTURE), str(base), "--retain-signer"], check=True, stdout=subprocess.DEVNULL)
        policy_path = base / "policy.json"
        policy = json.loads(policy_path.read_bytes())
        policy["bindings"] = policy["bindings"][:1]
        policy["rules"] = []
        signer = serialization.load_der_private_key((base / "policy-signing-private.der").read_bytes(), password=None)
        if not isinstance(signer, Ed25519PrivateKey):
            raise RuntimeError("Unexpected signer")
        policy_bytes = json.dumps(policy, separators=(",", ":")).encode()
        policy_path.write_bytes(policy_bytes)
        (base / "policy.sig").write_bytes(signer.sign(policy_bytes))
        (base / "signer-journal").write_bytes(b"")
        (base / "signer-secret").write_bytes(secrets.token_bytes(32))
        http_ports = set()
        while len(http_ports) < 2:
            http_ports.add(port())
        engine_port, api_port = sorted(http_ports)
        quic_port = port(udp=True)
        while quic_port in http_ports:
            quic_port = port(udp=True)
        admin, auditor = (base64.b64encode(secrets.token_bytes(32)).decode("ascii") for _ in range(2))
        engine_token, control = (secrets.token_urlsafe(32) for _ in range(2))
        server_env = os.environ.copy()
        server_env.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org",
                          KVPN_LAB_POLICY_STATE=str(base / "policy-journal"),
                          KVPN_LAB_POLICY_JOURNAL_KEY=str(base / "journal-key.bin"),
                          KVPN_LAB_ENGINE_TOKEN=engine_token,
                          KVPN_LAB_ENGINE_ORGANIZATION="lab-org",
                          KVPN_LAB_ENGINE_PORT=str(engine_port),
                          KVPN_LAB_CONTROL_TOKEN=control,
                          KVPN_LAB_CONTROL_ORGANIZATION="lab-org",
                          KVPN_LAB_CONTROL_JOURNAL=str(base / "control-journal"))
        def start_server():
            with (base / "server.log").open("ab") as log:
                child = subprocess.Popen([str(SERVER), f"127.0.0.1:{quic_port}", str(base / "server.der"),
                    str(base / "server.key.der"), str(base / "ca.der"), str(policy_path),
                    str(base / "policy.sig"), str(base / "public.bin")], env=server_env, cwd=ROOT,
                    stdout=log, stderr=log)
            try:
                wait_http(f"http://127.0.0.1:{engine_port}/internal/v1/status?organization=lab-org", engine_token, child)
            except Exception as error:
                tail = (base / "server.log").read_text(encoding="utf-8", errors="replace")[-500:]
                raise RuntimeError("Server readiness failed: " + tail) from error
            return child
        server = start_server()
        api_env = os.environ.copy()
        api_env.update(KVPN_LAB_ADMIN_TOKEN=admin, KVPN_LAB_AUDITOR_TOKEN=auditor,
                       KVPN_LAB_ORGANIZATION="lab-org", KVPN_LAB_AUDIT_PATH=str(base / "audit.jsonl"),
                       KVPN_LAB_PORT=str(api_port), KVPN_LAB_ENGINE_TOKEN=engine_token,
                       KVPN_LAB_ENGINE_PORT=str(engine_port), KVPN_LAB_CONTROL_TOKEN=control,
                       KVPN_LAB_WEB_ORIGIN=f"http://127.0.0.1:{api_port}",
                       Logging__LogLevel__Default="Warning")
        with (base / "api.log").open("ab") as log:
            api = subprocess.Popen(["dotnet", str(API)], env=api_env, cwd=ROOT, stdout=log, stderr=log)
        api_root = f"http://127.0.0.1:{api_port}/api/v1"
        health = wait_http(api_root + "/health", admin, api)
        if health.get("engineState") != "available":
            raise AssertionError("Engine unavailable")
        origin = f"http://127.0.0.1:{api_port}"
        login_request = urllib.request.Request(api_root + "/admin-session/login", data=b"",
            headers={"Authorization": "Bearer " + admin, "Origin": origin, "X-KVPN-Login": "1"}, method="POST")
        with urllib.request.urlopen(login_request, timeout=5) as login_response:
            if login_response.status != 200:
                raise AssertionError("Admin session login failed")
            session = json.load(login_response)
            cookie = login_response.headers.get("Set-Cookie", "")
        if session.get("mode") != "LAB_ONLY" or len(session.get("csrf", "")) != 43 or \
                "httponly" not in cookie.lower() or "samesite=strict" not in cookie.lower():
            raise AssertionError("Admin session protection missing")
        session_headers = {"Cookie": cookie.split(";", 1)[0], "Origin": origin,
                           "X-KVPN-CSRF": session["csrf"]}
        without_csrf, _ = request(api_root + "/engine/hubs", None, "POST",
                                  {"id": "forbidden-hub", "name": "Refused"},
                                  {"Cookie": session_headers["Cookie"], "Origin": origin,
                                   "Idempotency-Key": str(uuid.uuid4()), "X-Action-Reason": "test CSRF labo"})
        if without_csrf != 403:
            raise AssertionError("Mutation without CSRF accepted")
        if first_port:
            created, hub = request(api_root + "/engine/hubs", None, "POST",
                                   {"id": "new-hub", "name": "Premier hub isolé"},
                                   {**session_headers, "Idempotency-Key": str(uuid.uuid4()),
                                    "X-Action-Reason": "test premier port labo"})
            if created != 201 or hub.get("id") != "new-hub":
                raise AssertionError(f"Administrative hub not created: {created}")
        cert = (base / "clientB.der").read_bytes()
        body = {"hubId": "new-hub" if first_port else "lab", "portId": 1 if first_port else 2,
                "vlanId": 20 if first_port else 10, "clientId": "client-b",
                "mac": "02:00:00:00:00:02", "certificateThumbprint": hashlib.sha256(cert).hexdigest(),
                "certificateDerBase64": base64.b64encode(cert).decode(),
                "acl": [] if first_port else [{"fromPort": 1, "toPort": 2}, {"fromPort": 2, "toPort": 1}]}
        headers = {"Idempotency-Key": str(uuid.uuid4()), "X-Action-Reason": "test integration labo"}
        denied, _ = request(api_root + "/enrollments", auditor, "POST", body, headers)
        if denied != 403:
            raise AssertionError("Auditor write was not denied")
        status, requested = request(api_root + "/enrollments", None, "POST", body, {**headers, **session_headers})
        if status != 201 or requested.get("state") != "requested":
            raise AssertionError(f"Request not journaled: {status}")
        replay, _ = request(api_root + "/enrollments", None, "POST", body, {**headers, **session_headers})
        if replay != 200:
            raise AssertionError("Idempotent replay failed")
        changed = dict(body, clientId="different")
        conflict, _ = request(api_root + "/enrollments", None, "POST", changed, {**headers, **session_headers})
        if conflict != 409:
            raise AssertionError("Modified replay accepted")
        pending_status, pending = request(
            f"http://127.0.0.1:{engine_port}/internal/v1/enrollments/pending?organization=lab-org&clientId=client-b",
            control)
        if pending_status != 200 or pending.get("clientId") != "client-b":
            raise AssertionError("Pending request not available")
        wrong_scope = dict(pending, organization="other-org")
        scope_status, _ = request(f"http://127.0.0.1:{engine_port}/internal/v1/enrollments",
                                  control, "POST", wrong_scope)
        if scope_status != 403:
            raise AssertionError("Engine accepted cross-organization request")
        pending_path = base / "pending.json"
        pending_path.write_text(json.dumps(pending, separators=(",", ":")), encoding="utf-8")
        expiry = str(int(time.time()) + 3600)
        approval = subprocess.run([str(APPROVER), str(pending_path), str(policy_path), str(base / "policy.sig"),
            str(base / "public.bin"), str(base / "policy-signing-private.der"),
            str(base / "signer-journal"), str(base / "signer-secret"), expiry,
            str(base / "next-policy.json"), str(base / "next-policy.sig")],
            capture_output=True, text=True)
        if approval.returncode != 0:
            raise RuntimeError("Signer refused: " + approval.stderr[:500])
        stop(server)
        server = None
        os.replace(base / "next-policy.json", policy_path)
        os.replace(base / "next-policy.sig", base / "policy.sig")
        server = start_server()
        confirmed_status, confirmed = request(api_root + "/enrollments/confirm", None, "POST", body, {**headers, **session_headers})
        if confirmed_status != 200 or confirmed.get("state") != "applied" or confirmed.get("revision") != 2:
            raise AssertionError(f"Signed policy not confirmed: {confirmed_status}")
        snapshot_status, snapshot = request(api_root + "/engine/status", None, headers=session_headers)
        hubs = {hub["id"]: hub for hub in snapshot.get("hubs", [])}
        expected_hub = "new-hub" if first_port else "lab"
        expected_ports = [1] if first_port else [1, 2]
        if snapshot_status != 200 or expected_hub not in hubs or [p["id"] for p in hubs[expected_hub]["ports"]] != expected_ports:
            raise AssertionError("Real engine port not visible")
        probe = subprocess.Popen([str(PROBE), f"127.0.0.1:{quic_port}", "kvp-p10-server.lab.invalid",
                                  str(base / "ca.der"), str(base / "clientB.der"),
                                  str(base / "clientB.key.der"), "lab-org", expected_hub],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 cwd=ROOT)
        effective = None
        until = time.monotonic() + 10
        while time.monotonic() < until:
            if probe.poll() is not None:
                raise RuntimeError("QUIC probe exited: " + probe.stderr.read().decode(errors="replace")[:300])
            effective_status, effective = request(
                f"http://127.0.0.1:{engine_port}/internal/v1/effective-sessions?organization=lab-org", control)
            if effective_status != 200 or not isinstance(effective, dict):
                raise AssertionError(f"Effective session endpoint unavailable: {effective_status}")
            matches = [s for s in effective.get("sessions", []) if s.get("hubId") == expected_hub and
                       s.get("portId") == body["portId"] and s.get("certificateThumbprint") == body["certificateThumbprint"]]
            if effective_status == 200 and len(matches) == 1:
                break
            time.sleep(0.1)
        else:
            raise AssertionError("Authenticated client certificate not observed in effective session")
        listing_status, listing = request(api_root + "/enrollments", None, headers=session_headers)
        observed = [entry for entry in (listing or {}).get("enrollments", []) if entry.get("clientId") == "client-b"]
        if listing_status != 200 or len(observed) != 1 or observed[0].get("lastConfirmedState") != "applied" or \
                observed[0].get("portSession") != "connected" or observed[0].get("clientSession") != "connected":
            raise AssertionError("Admin did not attribute authenticated client session")
        probe.stdin.write(b"CLOSE\n")
        probe.stdin.flush()
        if probe.wait(timeout=5) != 0:
            raise AssertionError("QUIC probe did not close cleanly")
        probe = None
        until = time.monotonic() + 5
        while time.monotonic() < until:
            listing_status, listing = request(api_root + "/enrollments", None, headers=session_headers)
            observed = [entry for entry in (listing or {}).get("enrollments", []) if entry.get("clientId") == "client-b"]
            if listing_status == 200 and len(observed) == 1 and observed[0].get("clientSession") == "not_observed":
                break
            time.sleep(0.1)
        else:
            raise AssertionError("Admin kept stale connected client after QUIC close")
        print(json.dumps({"utc": datetime.now(timezone.utc).isoformat(), "mode": "LAB_ONLY", "result": "PASS", "runtime": "Windows loopback",
            "path": "Web API -> Rust request -> separate Ed25519 signer -> Rust restart/apply -> Web API confirm",
            "firstIsolatedPort": first_port,
            "adminCookieCsrf": True,
            "auditor403": True, "crossOrg403": True, "replay200": True, "changed409": True, "revision": confirmed["revision"],
            "ports": expected_ports, "authenticatedQuicIdentity": True,
            "adminObservedClient": True, "adminClearedAfterClose": True,
            "nativeWpfOrNdis": False}, separators=(",", ":")))
    finally:
        stop(probe)
        stop(api)
        stop(server)
        if base.resolve().parent != PRIVATE_ROOT.resolve() or base.is_symlink() or not base.name.startswith("sprint11-"):
            raise RuntimeError("Refusing unsafe fixture cleanup")
        shutil.rmtree(base)


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--first-port"]):
        raise SystemExit("Usage: test-sprint11-real-control.py [--first-port]")
    main(first_port=sys.argv[1:] == ["--first-port"])
