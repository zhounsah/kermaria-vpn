#!/usr/bin/env python3
"""LAB_ONLY. Generate fresh isolated gateway credentials; never print secrets.

The destination must already exist, be empty, and have restrictive OS ACLs.
This script does not install or copy credentials to another machine.
"""
import argparse
import base64
import datetime as dt
import ipaddress
import json
import secrets
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier


def pem_private(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def write(path, data):
    path.write_bytes(data if isinstance(data, bytes) else data.encode())


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--lab-only", action="store_true", required=True)
    p.add_argument("--runtime", type=Path, required=True)
    args = p.parse_args()
    root = args.runtime.resolve(strict=True)
    if not root.is_dir() or any(root.iterdir()) or root.name != "SERVER-private-pki-01":
        raise SystemExit("LAB_ONLY: destination privée neuve et vide requise")
    ca_dir, server, client = (root / x for x in ("ca", "server", "client-payload"))
    for d in (ca_dir, server, client):
        d.mkdir(mode=0o700)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kermaria Speed8 LAB_ONLY CA")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
        .sign(ca_key, hashes.SHA256()))
    write(ca_dir / "ca.key", pem_private(ca_key))
    write(ca_dir / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM))

    def issue(cn, dns, ip, eku):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([eku, ObjectIdentifier("1.3.6.1.5.5.8.2.2")]), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns), x509.IPAddress(ipaddress.ip_address(ip))]), False)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier("http://198.18.90.1:8080/lab.crl")],
                relative_name=None, reasons=None, crl_issuer=None)]), False)
            .sign(ca_key, hashes.SHA256()))
        return key, cert

    sk, sc = issue("vpn-gw.lab.invalid", "vpn-gw.lab.invalid", "198.18.90.1", ExtendedKeyUsageOID.SERVER_AUTH)
    ck, cc = issue("KVP-NATIVE-LAB", "KVP-NATIVE-LAB", "198.18.90.2", ExtendedKeyUsageOID.CLIENT_AUTH)
    write(server / "server.key", pem_private(sk))
    write(server / "server.crt", sc.public_bytes(serialization.Encoding.PEM))
    write(server / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM))
    crl = (x509.CertificateRevocationListBuilder().issuer_name(ca_name)
           .last_update(now).next_update(now + dt.timedelta(days=1)).sign(ca_key, hashes.SHA256()))
    write(server / "lab.crl", crl.public_bytes(serialization.Encoding.DER))
    pw = secrets.token_urlsafe(32)
    write(client / "client-pfx-password.secret", pw)
    write(client / "client.pfx", pkcs12.serialize_key_and_certificates(
        b"KVP-NATIVE-LAB", ck, cc, [ca_cert], serialization.BestAvailableEncryption(pw.encode())))
    write(client / "ca.crt", ca_cert.public_bytes(serialization.Encoding.PEM))
    ppp = secrets.token_hex(32)
    write(client / "ppp-password.secret", ppp)
    write(server / "chap-secrets", f'"lab-client" "lab-server" "{ppp}" *\n')

    def wg_key():
        key = x25519.X25519PrivateKey.generate()
        priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()
    spriv, spub = wg_key()
    cpriv, cpub = wg_key()
    write(client / "wg-client.key", cpriv + "\n")
    write(server / "wg.conf", f"[Interface]\nPrivateKey = {spriv}\nListenPort = 51820\n"
          f"[Peer]\nPublicKey = {cpub}\nAllowedIPs = 10.254.86.2/32\n")
    public = {"mode": "LAB_ONLY", "serverName": "vpn-gw.lab.invalid",
              "serverAddress": "198.18.90.1", "wireguardPublicKey": spub,
              "serverCertificateThumbprint": sc.fingerprint(hashes.SHA1()).hex().upper(),
              "notAfterUtc": sc.not_valid_after_utc.isoformat(),
              "clientMachineId": None, "wireguardLibrarySha256": None}
    write(client / "lab-config.incomplete.json", json.dumps(public, indent=2) + "\n")
    print("LAB_ONLY: PKI, CRL et secrets generes; configuration client volontairement incomplete.")


if __name__ == "__main__":
    main()
