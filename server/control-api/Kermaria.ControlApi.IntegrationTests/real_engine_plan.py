"""LAB_ONLY: moteur Rust et client QUIC réels, API .NET réelle, loopback uniquement.
Nécessite Windows + WSL Ubuntu-26.04, Python cryptography et les binaires Rust construits.
Les clés et jetons éphémères restent dans un répertoire temporaire supprimé à la fin.
"""
import base64
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[3]
WSL = ["wsl.exe", "-d", "Ubuntu-26.04", "--"]

def linux(path):
    p = Path(path).resolve()
    if p.drive.lower() != "c:":
        raise RuntimeError("fixture uniquement sur C:")
    return "/mnt/c/" + p.as_posix()[3:]

def write(path, data):
    path.write_bytes(data)
    return linux(path)

def spawn(exe, args, values):
    env = os.environ.copy()
    env.update(values)
    env["WSLENV"] = ":".join(name + "/u" for name in values)
    supervisor = Path(__file__).with_name("real_engine_process_supervisor.py")
    return subprocess.Popen(WSL + ["python3", linux(supervisor), exe, *args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, bufsize=1)

def reader(stream, lines, output=None):
    for line in iter(stream.readline, ""):
        lines.append(line)
        if output is not None:
            output.put(line.strip())


def engine_authority(port, token):
    """Read the installed source on loopback; never print its control token."""
    connection = http.client.HTTPConnection("127.0.0.1", int(port), timeout=3)
    try:
        connection.request("GET", "/internal/v1/provider-authority?organization=org-a",
                           headers={"Authorization": "Bearer " + token})
        response = connection.getresponse()
        data = response.read(131073)
        if response.status != 200 or len(data) > 131072 or response.getheader("Cache-Control") != "no-store":
            raise RuntimeError("inventaire moteur réel indisponible ou non borné")
        return json.loads(data)
    finally:
        connection.close()

def stop(process):
    if process is None:
        return
    if process.poll() is None:
        try:
            process.stdin.write("STOP\n")
            process.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            process.stdin.close()
    try:
        result = process.wait(timeout=8)
    except subprocess.TimeoutExpired as exc:
        # This targets the existing Windows wsl.exe process handle, never a
        # numeric Linux PID. Closing stdin also asks the supervisor to stop.
        process.kill()
        process.wait(timeout=5)
        raise RuntimeError("arrêt du superviseur WSL non confirmé") from exc
    if result != 0:
        raise RuntimeError("superviseur WSL terminé en erreur")

def assert_plan_correlation(events, outcomes):
    """Exact bijection of two authenticated engine events and API audit outcomes."""
    if len(events) != 2 or len(outcomes) != 2:
        raise RuntimeError("nombre d'événements API/moteur inattendu")
    def indexed(values, field):
        result = {}
        for value in values:
            identifier = value.get(field)
            if not isinstance(identifier, str) or re.fullmatch(r"[0-9a-f]{32}", identifier) is None or identifier in result:
                raise RuntimeError("corrélation API/moteur absente, invalide ou dupliquée")
            result[identifier] = value
        return result
    engine = indexed(events, "correlation_id")
    api = indexed(outcomes, "CorrelationId")
    if engine.keys() != api.keys():
        raise RuntimeError("identifiants API/moteur non corrélés exactement")
    for identifier, event in engine.items():
        outcome = api[identifier]
        if (event.get("event") != "provider_plan" or event.get("mode") != "LAB_ONLY" or
            event.get("status") != 503 or event.get("organization") != "org-a" or
            outcome.get("Organization") != event["organization"] or
            outcome.get("Action") != "engine.provider.plan" or outcome.get("Result") != "engine_refused_unavailable"):
            raise RuntimeError("événements API/moteur incohérents")


def main():
    browser_mode = "--browser" in sys.argv[1:]
    # Keep artifacts and compiler temporaries in this checkout; /tmp can be a
    # small shared tmpfs, and another agent must not share these build outputs.
    target = linux(ROOT / "server/control-api/.artifacts/authority-wsl")
    now = dt.datetime.now(dt.timezone.utc)
    subject = lambda text: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = subject("Kermaria test CA")
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
          .sign(ca_key, hashes.SHA256()))
    def issue(name, usage):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(subject(name)).issuer_name(ca_name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=1))
                .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),critical=False)
                .add_extension(x509.ExtendedKeyUsage([usage]),critical=False).sign(ca_key,hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.DER), key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    server_cert, server_key = issue("localhost", ExtendedKeyUsageOID.SERVER_AUTH)
    client_cert, client_key = issue("client", ExtendedKeyUsageOID.CLIENT_AUTH)
    digest = hashlib.sha256(client_cert).hexdigest()
    expiry = int(time.time()) + 600
    route = {"prefix":"10.2.0.0/24", "next_hop":"10.1.0.1"}
    dns = {"suffix":"internal.example", "servers":["10.2.0.53"]}
    policy = {"version":2,"lab_only":True,"organization_id":"org-a","revision":2,"issued_at":int(time.time())-10,"expires_at":expiry,"max_sessions":4,"queue_capacity":4,
      "bindings":[{"certificate_der":list(client_cert),"organization_id":"org-a","hub_id":"hub-a","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]},
                  {"certificate_der":[2],"organization_id":"org-a","hub_id":"hub-b","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
      "rules":[{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},{"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],"revoked_subjects":[],
      "router":{"interfaces":[{"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
          {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
          "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],"client_networks":[{"hub_id":"hub-a","port_id":1,"certificate_sha256":digest,"routes":[route],"dns":[dns]}]},
      "provider_grants":[{"organization_id":"org-a","certificate_sha256":digest,"hub_id":"hub-a","port_id":1,"provider_id":"quic-lab","protocol":"quic","layer":"l3","routes":[route],"dns":[dns],"policy_revision":2,"policy_expires_at":expiry}]}
    signer = ed25519.Ed25519PrivateKey.generate()
    document = json.dumps(policy,separators=(",",":")).encode()
    read_token = base64.b64encode(secrets.token_bytes(32)).decode()
    control_token = base64.b64encode(secrets.token_bytes(32)).decode()
    engine = probe = None
    with tempfile.TemporaryDirectory(prefix="kvp-real-plan-") as folder:
        folder = Path(folder)
        try:
            build_script = folder / "build-engine.sh"
            build_script.write_text('set -eu\ncd "$KVP_FIXTURE_ROOT"\nmkdir -p "$KVP_FIXTURE_TARGET/tmp"\nexport CARGO_HOME="$KVP_FIXTURE_CARGO_HOME" CARGO_TARGET_DIR="$KVP_FIXTURE_TARGET" TMPDIR="$KVP_FIXTURE_TARGET/tmp" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0\nexec cargo build -p kvp-server --bin kvp-server-lab --bin kvp-probe-lab --locked --offline\n', encoding="utf-8", newline="\n")
            build_env = os.environ.copy()
            build_env.update({"KVP_FIXTURE_ROOT":linux(ROOT), "KVP_FIXTURE_CARGO_HOME":linux(Path.home()/".cargo"), "KVP_FIXTURE_TARGET":target})
            build_env["WSLENV"] = "KVP_FIXTURE_ROOT/u:KVP_FIXTURE_CARGO_HOME/u:KVP_FIXTURE_TARGET/u"
            if "--prebuilt" not in sys.argv[1:]:
                build = subprocess.run(WSL + ["/bin/sh", linux(build_script)],env=build_env,capture_output=True,text=True,timeout=180)
                if build.returncode:
                    raise RuntimeError("build moteur Rust verrouillé impossible : " + build.stderr[-4000:])
            else:
                # Explicit operator choice, never an automatic fallback after failure.
                # Hashes identify the exact binaries used, not their source provenance.
                for name in ("kvp-server-lab", "kvp-probe-lab"):
                    image = ROOT / "server/control-api/.artifacts/authority-wsl/debug" / name
                    if not image.is_file():
                        raise RuntimeError("binaire précompilé du worktree absent : " + name)
                    print("LAB_ONLY binaire précompilé explicite " + name + " sha256=" + hashlib.sha256(image.read_bytes()).hexdigest())
            paths = {name: write(folder/name, content) for name, content in {
                "server.der":server_cert,"server-key.der":server_key,"ca.der":ca.public_bytes(serialization.Encoding.DER),
                "client.der":client_cert,"client-key.der":client_key,"policy.json":document,"signature.bin":signer.sign(document),
                "public.bin":signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw),"journal-key":secrets.token_bytes(32)}.items()}
            env = {"KVPN_LAB_POLICY_ORGANIZATION":"org-a","KVPN_LAB_POLICY_STATE":linux(folder/"revisions"),"KVPN_LAB_POLICY_JOURNAL_KEY":paths["journal-key"],
                   "KVPN_LAB_ENGINE_TOKEN":read_token,"KVPN_LAB_ENGINE_ORGANIZATION":"org-a","KVPN_LAB_ENGINE_PORT":"0",
                   "KVPN_LAB_CONTROL_TOKEN":control_token,"KVPN_LAB_CONTROL_ORGANIZATION":"org-a","KVPN_LAB_CONTROL_JOURNAL":linux(folder/"control")}
            supervisor = Path(__file__).with_name("real_engine_process_supervisor.py")
            safety = subprocess.run(WSL + ["python3", linux(supervisor), "--self-test"], capture_output=True, text=True, timeout=15)
            if safety.returncode:
                raise RuntimeError("test pidfd impossible : " + safety.stderr[-2000:])
            print(safety.stdout.strip())
            engine = spawn(target + "/debug/kvp-server-lab",["127.0.0.1:0",paths["server.der"],paths["server-key.der"],paths["ca.der"],paths["policy.json"],paths["signature.bin"],paths["public.bin"]],env)
            output, errors, q = [], [], queue.Queue()
            threading.Thread(target=reader,args=(engine.stdout,output,q),daemon=True).start()
            threading.Thread(target=reader,args=(engine.stderr,errors),daemon=True).start()
            try:
                ready, status = q.get(timeout=20), q.get(timeout=20)
            except queue.Empty as exc:
                raise RuntimeError("moteur sans READY : " + "".join(errors)) from exc
            if not ready.startswith("LAB_ONLY READY 127.0.0.1:") or not status.startswith("LAB_ONLY STATUS 127.0.0.1:"):
                raise RuntimeError("démarrage moteur réel impossible : " + "".join(errors))
            address, port = ready.split()[-1], status.split(":")[-1]
            before = engine_authority(port, control_token)
            if before.get("inventory", {}).get("sessionsObserved") != 0:
                raise RuntimeError("session inventée avant admission QUIC")
            probe = spawn(target + "/debug/kvp-probe-lab",[address,"localhost",paths["ca.der"],paths["client.der"],paths["client-key.der"],"org-a","hub-a"],{})
            pout, perr, pq = [], [], queue.Queue()
            threading.Thread(target=reader,args=(probe.stdout,pout,pq),daemon=True).start()
            threading.Thread(target=reader,args=(probe.stderr,perr),daemon=True).start()
            if pq.get(timeout=20) != "LAB_ONLY CONNECTED":
                raise RuntimeError("admission QUIC du test indisponible")
            deadline = time.monotonic() + 5
            while True:
                observed = engine_authority(port, control_token)
                inventory = observed.get("inventory", {})
                admitted = [p for p in inventory.get("ports", []) if p.get("session") == "admitted"]
                if len(admitted) == 1 or time.monotonic() >= deadline:
                    break
                time.sleep(.05)
            if (observed.get("scope") != "engine_virtual_resources" or
                observed.get("machineOwnership") != "unavailable" or observed.get("activation") != "unavailable" or
                inventory.get("sessionsObserved") != 1 or len(admitted) != 1 or
                inventory.get("policySha256") != hashlib.sha256(document).hexdigest() or
                inventory.get("epoch", 0) <= before["inventory"]["epoch"] or
                re.fullmatch(r"[0-9a-f]{32}", admitted[0].get("generation", "")) is None):
                raise RuntimeError("propriété moteur non corrélée à la session mTLS réelle")
            managed_env = os.environ.copy()
            managed_env.update({"KVP_REAL_ENGINE_PORT":port,"KVP_REAL_ENGINE_TOKEN":read_token,"KVP_REAL_CONTROL_TOKEN":control_token,"Logging__LogLevel__Default":"Warning"})
            if "--browser" in sys.argv[1:]:
                api_project = ROOT / "server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj"
                api_build = subprocess.run(["dotnet","build",str(api_project),"-c","Release","-warnaserror"],cwd=ROOT,capture_output=True,text=True,timeout=90)
                if api_build.returncode:
                    raise RuntimeError("build API impossible : " + api_build.stdout[-3000:] + api_build.stderr[-3000:])
                audit_path = folder / "browser-audit.jsonl"
                managed_env.update({"KVP_REAL_BROWSER_E2E":"LAB_ONLY", "KVP_E2E_ADMIN_TOKEN":base64.b64encode(secrets.token_bytes(32)).decode(),
                    "KVP_E2E_AUDITOR_TOKEN":base64.b64encode(secrets.token_bytes(32)).decode(), "KVP_E2E_AUDIT_PATH":str(audit_path),
                    "KVP_E2E_API_DLL":str(ROOT / "server/control-api/Kermaria.ControlApi/bin/Release/net10.0/Kermaria.ControlApi.dll")})
                command = ["node", str(ROOT / "server/web/tests/real-engine-plan.e2e.mjs")]
                cwd = ROOT / "server/web"
            else:
                command = ["dotnet","run","--project",str(ROOT/"server/control-api/Kermaria.ControlApi.IntegrationTests/Kermaria.ControlApi.IntegrationTests.csproj"),"-c","Release","--","--real-engine-plan"]
                cwd = ROOT
            if "--browser" in sys.argv[1:]:
                import windows_job
                test = windows_job.run(command,cwd,managed_env,timeout=120)
            else:
                test = subprocess.run(command,cwd=cwd,env=managed_env,capture_output=True,text=True,timeout=120)
            if test.returncode:
                raise RuntimeError("test API réel en échec : " + test.stdout[-4000:] + test.stderr[-4000:] + " événements moteur : " + "".join(x for x in errors if '"event":"provider_plan"' in x))
            expected_count = 2 if "--browser" in sys.argv[1:] else 1
            deadline = time.monotonic()+5
            def plan_events():
                events = []
                for line in errors:
                    try: value = json.loads(line)
                    except json.JSONDecodeError: continue
                    if value.get("event") == "provider_plan": events.append(value)
                return events
            while time.monotonic()<deadline and len(plan_events()) < expected_count:
                time.sleep(.05)
            events = plan_events()
            if len(events) < expected_count or any(e.get("status") != 503 or e.get("organization") != "org-a" or
                e.get("blocker") != "machine_ownership_unavailable" for e in events):
                raise RuntimeError("refus 503 du moteur Rust réel absent ou incohérent")
            if "--browser" in sys.argv[1:]:
                audit = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
                outcomes = [a for a in audit if a.get("Action") == "engine.provider.plan" and a.get("Result") == "engine_refused_unavailable"]
                assert_plan_correlation(events, outcomes)
                print("LAB_ONLY corrélation exacte par ID : deux requêtes distinctes, deux refus moteur 503 et deux résultats audit concordants")
            print(test.stdout.strip())
            print("LAB_ONLY moteur Rust réel : source installée, propriété corrélée à mTLS, provider_plan 503 machine_ownership_unavailable ; aucun provider activé")
        finally:
            cleanup_errors = []
            for process in (probe, engine):
                try:
                    stop(process)
                except Exception as exc:
                    cleanup_errors.append(str(exc))
            if cleanup_errors:
                raise RuntimeError("nettoyage non confirmé : " + "; ".join(cleanup_errors))
        print("LAB_ONLY nettoyage pidfd confirmé : moteur et sonde terminés et récoltés")

if __name__ == "__main__":
    main()
