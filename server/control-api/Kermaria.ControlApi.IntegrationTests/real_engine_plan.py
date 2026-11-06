"""LAB_ONLY: moteur Rust et client QUIC réels, API .NET réelle, loopback uniquement.
Nécessite Windows + WSL Ubuntu-26.04, Python cryptography et les binaires Rust construits.
Les clés et jetons éphémères restent dans un répertoire temporaire supprimé à la fin.
"""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import tempfile
import threading
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[3]
ENGINE = "/tmp/kvp-api-real-plan-engine/debug/kvp-server-lab"
PROBE = "/tmp/kvp-api-real-plan-engine/debug/kvp-probe-lab"
WSL = ["wsl.exe", "-d", "Ubuntu-26.04", "--"]

def linux(path):
    p = Path(path).resolve()
    if p.drive.lower() != "c:":
        raise RuntimeError("fixture uniquement sur C:")
    return "/mnt/c/" + p.as_posix()[3:]

def write(path, data):
    path.write_bytes(data)
    return linux(path)

def spawn(exe, args, values, pidpath):
    env = os.environ.copy()
    env.update(values)
    env["KVP_FIXTURE_PID"] = linux(pidpath)
    env["WSLENV"] = ":".join(name + "/u" for name in [*values, "KVP_FIXTURE_PID"])
    runner = pidpath.parent / "fixture-runner.sh"
    runner.write_text('#!/bin/sh\nprintf "%s" "$$" > "$KVP_FIXTURE_PID"\nexec "$@"\n', encoding="utf-8", newline="\n")
    return subprocess.Popen(WSL + ["/bin/sh", linux(runner), exe, *args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, bufsize=1)

def reader(stream, lines, output=None):
    for line in iter(stream.readline, ""):
        lines.append(line)
        if output is not None:
            output.put(line.strip())

def stop(process, pidpath):
    if process is None:
        return
    if process.poll() is None and pidpath.exists():
        pid = pidpath.read_text().strip()
        if pid.isdigit():
            subprocess.run(WSL + ["kill", "-INT", pid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        if pidpath.exists() and pidpath.read_text().strip().isdigit():
            subprocess.run(WSL + ["kill", "-KILL", pidpath.read_text().strip()], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        process.kill()
        process.wait(timeout=5)

def main():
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
        server_pid, probe_pid = folder / "server.pid", folder / "probe.pid"
        try:
            build_script = folder / "build-engine.sh"
            build_script.write_text('set -eu\ncd "$KVP_FIXTURE_ROOT"\nexport CARGO_HOME="$KVP_FIXTURE_CARGO_HOME" CARGO_TARGET_DIR=/tmp/kvp-api-real-plan-engine CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0\nexec cargo build -p kvp-server --bin kvp-server-lab --bin kvp-probe-lab --locked --offline\n', encoding="utf-8", newline="\n")
            build_env = os.environ.copy()
            build_env.update({"KVP_FIXTURE_ROOT":linux(ROOT), "KVP_FIXTURE_CARGO_HOME":linux(Path.home()/".cargo")})
            build_env["WSLENV"] = "KVP_FIXTURE_ROOT/u:KVP_FIXTURE_CARGO_HOME/u"
            build = subprocess.run(WSL + ["/bin/sh", linux(build_script)],env=build_env,capture_output=True,text=True,timeout=180)
            if build.returncode:
                raise RuntimeError("build moteur Rust verrouillé impossible : " + build.stderr[-4000:])
            paths = {name: write(folder/name, content) for name, content in {
                "server.der":server_cert,"server-key.der":server_key,"ca.der":ca.public_bytes(serialization.Encoding.DER),
                "client.der":client_cert,"client-key.der":client_key,"policy.json":document,"signature.bin":signer.sign(document),
                "public.bin":signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw),"journal-key":secrets.token_bytes(32)}.items()}
            env = {"KVPN_LAB_POLICY_ORGANIZATION":"org-a","KVPN_LAB_POLICY_STATE":linux(folder/"revisions"),"KVPN_LAB_POLICY_JOURNAL_KEY":paths["journal-key"],
                   "KVPN_LAB_ENGINE_TOKEN":read_token,"KVPN_LAB_ENGINE_ORGANIZATION":"org-a","KVPN_LAB_ENGINE_PORT":"0",
                   "KVPN_LAB_CONTROL_TOKEN":control_token,"KVPN_LAB_CONTROL_ORGANIZATION":"org-a","KVPN_LAB_CONTROL_JOURNAL":linux(folder/"control")}
            engine = spawn(ENGINE,["127.0.0.1:0",paths["server.der"],paths["server-key.der"],paths["ca.der"],paths["policy.json"],paths["signature.bin"],paths["public.bin"]],env,server_pid)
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
            probe = spawn(PROBE,[address,"localhost",paths["ca.der"],paths["client.der"],paths["client-key.der"],"org-a","hub-a"],{},probe_pid)
            pout, perr, pq = [], [], queue.Queue()
            threading.Thread(target=reader,args=(probe.stdout,pout,pq),daemon=True).start()
            threading.Thread(target=reader,args=(probe.stderr,perr),daemon=True).start()
            if pq.get(timeout=20) != "LAB_ONLY CONNECTED":
                raise RuntimeError("admission QUIC du test indisponible")
            managed_env = os.environ.copy()
            managed_env.update({"KVP_REAL_ENGINE_PORT":port,"KVP_REAL_ENGINE_TOKEN":read_token,"KVP_REAL_CONTROL_TOKEN":control_token,"Logging__LogLevel__Default":"Warning"})
            test = subprocess.run(["dotnet","run","--project",str(ROOT/"server/control-api/Kermaria.ControlApi.IntegrationTests/Kermaria.ControlApi.IntegrationTests.csproj"),"-c","Release","--","--real-engine-plan"],cwd=ROOT,env=managed_env,capture_output=True,text=True,timeout=90)
            if test.returncode:
                raise RuntimeError("test API réel en échec : " + test.stdout[-4000:] + test.stderr[-4000:] + " événements moteur : " + "".join(x for x in errors if '"event":"provider_plan"' in x))
            deadline = time.monotonic()+5
            while time.monotonic()<deadline and not any('"event":"provider_plan"' in s and '"status":503' in s for s in errors):
                time.sleep(.05)
            if not any('"event":"provider_plan"' in s and '"status":503' in s for s in errors):
                raise RuntimeError("aucun refus 503 observé dans les événements du moteur Rust réel")
            print(test.stdout.strip())
            print("LAB_ONLY moteur Rust réel : événement provider_plan status=503 vérifié ; aucun provider activé")
        finally:
            stop(probe,probe_pid)
            stop(engine,server_pid)

if __name__ == "__main__":
    main()
