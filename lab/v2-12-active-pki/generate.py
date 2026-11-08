#!/usr/bin/env python3
"""Isolated ACTIVE_CANDIDATE PKI fixture; never a production identity source."""
import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def protected_empty(path):
    path = Path(path).absolute()
    if os.name != "nt" or not path.is_dir() or any(path.iterdir()):
        raise ValueError("Répertoire Windows protégé, existant et vide requis")
    if any(p.is_symlink() or (p.stat().st_file_attributes & 0x400) for p in (path, *path.parents)):
        raise ValueError("Point de réanalyse interdit")
    command = r'''$p=$env:KVP_V12_PKI_DIR;$acl=Get-Acl -LiteralPath $p;$me=[Security.Principal.WindowsIdentity]::GetCurrent().User;$sys=[Security.Principal.SecurityIdentifier]::new('S-1-5-18');if(-not $acl.AreAccessRulesProtected){exit 2};$owner=([Security.Principal.NTAccount]::new($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]);if($owner -ne $me -and $owner -ne $sys){exit 3};foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($rule.AccessControlType -ne 'Allow' -or ($rule.IdentityReference -ne $me -and $rule.IdentityReference -ne $sys)){exit 4}}'''
    subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                   env=dict(os.environ, KVP_V12_PKI_DIR=str(path)), capture_output=True, check=True)
    git = subprocess.run(["git", "-C", str(path), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True)
    if git.returncode == 0 and git.stdout.strip() == "true":
        raise ValueError("Clés privées interdites dans Git")
    return path


def write(base, name, data):
    with (base / name).open("xb") as stream:
        stream.write(data)


def private_ip(value):
    ip = ipaddress.ip_address(value)
    if not isinstance(ip, ipaddress.IPv4Address) or not ip.is_private or ip in ipaddress.ip_network("198.18.0.0/15"):
        raise ValueError("IPv4 privée hors benchmarking requise")
    return ip


def main():
    parser = argparse.ArgumentParser(description="PKI de qualification ACTIVE_CANDIDATE")
    parser.add_argument("output")
    for name in ("server-a", "server-b", "client-a", "client-b", "organization", "hub"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    base = protected_empty(args.output)
    ips = [private_ip(getattr(args, name.replace("-", "_"))) for name in ("server-a", "server-b", "client-a", "client-b")]
    sa, sb, ca, cb = ips
    if (sa == sb or ca == cb or sa == ca or sb == cb or
        sa.packed[:3] != ca.packed[:3] or sb.packed[:3] != cb.packed[:3] or sa.packed[:3] == sb.packed[:3]):
        raise ValueError("Deux segments /24 privés distincts et une paire client/serveur par segment sont requis")
    if not all(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value) for value in (args.organization, args.hub)):
        raise ValueError("Identifiants organisation/hub invalides")
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "KVP V2-12 isolated CA")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .sign(ca_key, hashes.SHA256()))
    write(base, "ca.der", ca_cert.public_bytes(serialization.Encoding.DER))
    write(base, "ca-key.der", ca_key.private_bytes(serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    crl_path = "/kvp-v12-" + secrets.token_hex(16) + ".crl"
    urls = [f"http://{ip}:18080{crl_path}" for ip in (sa, sb)]
    points = [x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier(url)],
        relative_name=None, reasons=None, crl_issuer=None) for url in urls]

    def issue(name, eku, sans=()):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, args.organization)])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
            .add_extension(x509.CRLDistributionPoints(points), critical=False))
        if sans:
            builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        return key, builder.sign(ca_key, hashes.SHA256())

    server_name = "kvp-v12-server.lab.invalid"
    identities = {}
    for label, purpose, sans in (
        ("server", ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName(server_name), x509.IPAddress(sa), x509.IPAddress(sb)]),
        ("clientA", ExtendedKeyUsageOID.CLIENT_AUTH, []),
        ("clientB", ExtendedKeyUsageOID.CLIENT_AUTH, []),
    ):
        key, cert = issue(server_name if label == "server" else "KVP V2-12 " + label, purpose, sans)
        identities[label] = (key, cert)
        write(base, label + ".der", cert.public_bytes(serialization.Encoding.DER))
        if label == "server":
            write(base, "server-key.der", key.private_bytes(serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        password = secrets.token_urlsafe(32).encode("ascii")
        write(base, label + ".password.txt", password)
        write(base, label + ".pfx", pkcs12.serialize_key_and_certificates(label.encode(), key, cert, [ca_cert],
            serialization.BestAvailableEncryption(password)))

    def crl(revoked, number):
        builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_name)
            .last_update(now - dt.timedelta(minutes=1)).next_update(now + dt.timedelta(days=1))
            .add_extension(x509.CRLNumber(number), critical=False))
        for cert in revoked:
            builder = builder.add_revoked_certificate(x509.RevokedCertificateBuilder()
                .serial_number(cert.serial_number).revocation_date(now).build())
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    write(base, "ca.crl", crl([], 1))
    write(base, "ca-revoke-clientA.crl", crl([identities["clientA"][1]], 2))
    write(base, "crl-endpoints.json", json.dumps({"mode": "ACTIVE_CANDIDATE", "urls": urls}, separators=(",", ":")).encode())
    macs = ([2, 18, 0, 0, 0, 1], [2, 18, 0, 0, 0, 2])
    bindings = [{"certificate_der": list(identities[label][1].public_bytes(serialization.Encoding.DER)),
        "organization_id": args.organization, "hub_id": args.hub, "port_id": i,
        "vlan_id": 10, "source_mac": macs[i - 1]} for i, label in ((1, "clientA"), (2, "clientB"))]
    policy = {"version": 2, "lab_only": False, "organization_id": args.organization,
        "revision": 1, "issued_at": int(now.timestamp()) - 60,
        "expires_at": int((now + dt.timedelta(hours=12)).timestamp()), "revoked_subjects": [],
        "max_sessions": 2, "queue_capacity": 8, "bindings": bindings,
        "rules": [{"organization_id": args.organization, "hub_id": args.hub,
                   "from_port": a, "to_port": b} for a, b in ((1, 2), (2, 1))]}
    raw = json.dumps(policy, separators=(",", ":")).encode()
    signer = ed25519.Ed25519PrivateKey.generate()
    write(base, "policy-signing-private.der", signer.private_bytes(serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    write(base, "policy.json", raw)
    write(base, "policy.sig", signer.sign(raw))
    write(base, "public.bin", signer.public_key().public_bytes(serialization.Encoding.Raw,
        serialization.PublicFormat.Raw))
    write(base, "journal-key.bin", secrets.token_bytes(32))
    write(base, "policy-state", b"")
    print(json.dumps({"mode": "ACTIVE_CANDIDATE", "organization": args.organization, "hub": args.hub,
        "server": [str(sa), str(sb)], "clients": [str(ca), str(cb)],
        "ca_sha256": ca_cert.fingerprint(hashes.SHA256()).hex().upper(),
        "policy_expires_utc": (now + dt.timedelta(hours=12)).isoformat(),
        "private_material_location": str(base)}))


if __name__ == "__main__":
    main()
