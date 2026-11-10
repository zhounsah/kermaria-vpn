#!/usr/bin/env python3
"""Prepare a private, one-client gateway and PKI for the exact offline LAB VM."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess as sp
from run_linux_lab import BASE, RUNTIME, run, write


def cert(ca, target, name, san, usage):
    target.mkdir(mode=0o700)
    run(["openssl", "req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", target / "identity.key", "-out", target / "identity.csr", "-subj", "/CN=" + name])
    (target / "identity.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=" + usage + "\nsubjectAltName=" + san + "\ncrlDistributionPoints=URI:http://198.18.90.1:8080/lab.crl\n")
    run(["openssl", "x509", "-req", "-in", target / "identity.csr", "-CA", ca / "ca.crt", "-CAkey", ca / "ca.key", "-CAcreateserial", "-days", "1", "-sha256", "-extfile", target / "identity.ext", "-out", target / "identity.crt"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", action="store_true", required=True)
    args = parser.parse_args()
    run(["mount", "--make-rprivate", "/"])
    mount = BASE / "disk"
    run(["mount", "-o", "loop,nosuid", RUNTIME / "lab.ext4", mount])
    try:
        directory = mount / "windows-gateway-01"
        directory.mkdir(mode=0o700)
        root = directory / "root"
        run(["cp", "-a", mount / "template", root])
        payload = RUNTIME / "payload"
        payload.mkdir(exist_ok=True)
        ca = directory / "ca"
        ca.mkdir(mode=0o700)
        run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", ca / "ca.key", "-out", ca / "ca.crt", "-days", "2", "-sha256", "-subj", "/CN=Kermaria LAB_ONLY native protocols 20261110", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
        cert(ca, directory / "server", "vpn-gw.lab.invalid", "DNS:vpn-gw.lab.invalid,IP:198.18.90.1", "serverAuth,1.3.6.1.5.5.8.2.2")
        cert(ca, directory / "client", "KVP-NATIVE-LAB", "DNS:KVP-NATIVE-LAB,IP:198.18.90.2", "clientAuth,1.3.6.1.5.5.8.2.2")
        pfx_password = secrets.token_urlsafe(32)
        (payload / "client-pfx-password.secret").write_text(pfx_password)
        run(["openssl", "pkcs12", "-export", "-inkey", directory / "client/identity.key", "-in", directory / "client/identity.crt", "-certfile", ca / "ca.crt", "-out", payload / "client.pfx", "-passout", "file:" + str(payload / "client-pfx-password.secret")])
        shutil.copy2(ca / "ca.crt", payload / "ca.crt")
        for source, target in [(directory / "server/identity.key", root / "etc/swanctl/private/server.pem"),
                               (directory / "server/identity.crt", root / "etc/swanctl/x509/server.pem"),
                               (ca / "ca.crt", root / "etc/swanctl/x509ca/ca.pem")]:
            shutil.copy2(source, target)
        public = root / "run/pki-public"
        public.mkdir(mode=0o755)
        (ca / "index.txt").write_text("")
        (ca / "crlnumber").write_text("1000\n")
        (ca / "ca.conf").write_text(f"[ ca ]\ndefault_ca = local\n[ local ]\ndatabase = {ca}/index.txt\ncertificate = {ca}/ca.crt\nprivate_key = {ca}/ca.key\ncrlnumber = {ca}/crlnumber\ndefault_md = sha256\ndefault_crl_days = 1\n")
        run(["openssl", "ca", "-gencrl", "-config", ca / "ca.conf", "-out", ca / "lab.crl.pem"])
        run(["openssl", "crl", "-in", ca / "lab.crl.pem", "-outform", "DER", "-out", public / "lab.crl"])
        shutil.copy2(ca / "ca.crt", public / "ca.crt")
        secret = secrets.token_hex(32)
        (payload / "ppp-password.secret").write_text(secret)
        write(root, "etc/ppp/chap-secrets", f'"lab-client" "lab-server" "{secret}" *\n', True)
        write(root, "etc/ppp/options.kvp", "ipcp-accept-local\nipcp-accept-remote\nrequire-mschap-v2\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrefuse-eap\nname lab-server\nmtu 1280\nmru 1280\nnodefaultroute\nnoipv6\nnoccp\nnoipdefault\nhide-password\nlogfile /var/log/ppp.log\n", True)
        write(root, "etc/xl2tpd/xl2tpd.conf", "[global]\nport=1701\n[lns default]\nip range=10.254.85.2-10.254.85.2\nlocal ip=10.254.85.1\nrequire authentication=yes\npppoptfile=/etc/ppp/options.kvp\nlength bit=yes\n")
        connections = []
        for version in [1, 2]:
            name = "l2tp" if version == 1 else "ikev2"
            local_ts = "198.18.90.1[17/1701]" if version == 1 else "10.254.84.1/32"
            remote_ts = "198.18.90.2[17/1701]" if version == 1 else "dynamic"
            connections.append(f""" {name} {{
  version = {version}
  local_addrs = 198.18.90.1
  remote_addrs = 198.18.90.2
  proposals = aes256-sha256-modp2048,aes256-sha256-ecp256
  {'pools = windows' if version == 2 else ''}
  local {{
   auth = pubkey
   certs = server.pem
   id = {'198.18.90.1' if version == 1 else 'vpn-gw.lab.invalid'}
  }}
  remote {{
   auth = pubkey
   id = %any
  }}
  children {{
   data-{name} {{
    local_ts = {local_ts}
    remote_ts = {remote_ts}
    mode = {'transport' if version == 1 else 'tunnel'}
    esp_proposals = aes256-sha256
    start_action = none
    dpd_action = clear
   }}
  }}
 }}
""")
        write(root, "etc/swanctl/swanctl.conf", "connections {\n" + "".join(connections) + "}\npools {\n windows {\n  addrs = 10.254.84.2\n }\n}\n")
        wg = root / "usr/bin/wg"
        server_private = run([wg, "genkey"]).stdout
        server_public = run([wg, "pubkey"], data=server_private).stdout.decode().strip()
        client_private = run([wg, "genkey"]).stdout
        client_public = run([wg, "pubkey"], data=client_private).stdout.decode().strip()
        (payload / "wg-client.key").write_bytes(client_private)
        write(root, "run/wg.conf", f"[Interface]\nPrivateKey = {server_private.decode().strip()}\nListenPort = 51820\n[Peer]\nPublicKey = {client_public}\nAllowedIPs = 10.254.86.2/32\n", True)
        fingerprint = run(["openssl", "x509", "-in", directory / "server/identity.crt", "-noout", "-fingerprint", "-sha1"]).stdout.decode().strip().split("=", 1)[1].replace(":", "")
        config = {"machineId": (RUNTIME / "windows-machine-id.txt").read_text().strip(), "serverName": "vpn-gw.lab.invalid", "serverAddress": "198.18.90.1",
                  "wireguardPublicKey": server_public, "wireguardLibrarySha256": hashlib.sha256((payload / "wireguard.dll").read_bytes()).hexdigest().upper(),
                  "serverCertificateThumbprint": fingerprint}
        (payload / "lab-config.json").write_text(json.dumps(config, indent=2))
        # Public preparation facts only.
        (RUNTIME / "windows-gateway-public.json").write_text(json.dumps({"mode": "LAB_ONLY", "machine_id": config["machineId"], "endpoint": config["serverAddress"], "wireguard_dll_sha256": config["wireguardLibrarySha256"], "server_certificate_thumbprint": fingerprint}, indent=2))
        (BASE / "tools").mkdir(exist_ok=True)
        shutil.copy2(root / "usr/bin/genisoimage", BASE / "tools/genisoimage")
        print("LAB_ONLY gateway material prepared; fresh certificates/CRL/keys; no listener started; no secret printed")
    finally:
        run(["umount", mount])
