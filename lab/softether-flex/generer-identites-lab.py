#!/usr/bin/env python3
"""LAB_ONLY : certificats et politique éphémères hors dépôt, quota signé explicite."""

import json
import argparse
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def write(directory: Path, name: str, data: bytes) -> None:
    path = directory / name
    path.write_bytes(data)
    path.chmod(0o600)


def certificate(name: str, key, issuer: x509.Certificate, issuer_key, usage, now):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if usage == ExtendedKeyUsageOID.SERVER_AUTH:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--routed", action="store_true")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="répertoire neuf absolu hors dépôt et réservé à ce laboratoire")
    parser.add_argument("--queue-capacity", type=int, default=1024)
    parser.add_argument("--unicast-fps", type=int, default=65536)
    args = parser.parse_args()
    if not (1 <= args.unicast_fps <= 65536 and 1 <= args.queue_capacity <= 1024):
        parser.error("quota ou capacité hors limites du générateur")
    if not args.output_dir.is_absolute():
        parser.error("le répertoire de sortie doit être absolu")
    directory = args.output_dir.resolve()
    repository = Path(__file__).resolve().parents[2]
    if directory == repository or repository in directory.parents:
        parser.error("le répertoire de sortie doit être hors du dépôt")
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    directory.chmod(0o700)
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kermaria LAB CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    write(directory, "ca.der", ca.public_bytes(serialization.Encoding.DER))
    identities = {}
    for name, usage in [
        ("server", ExtendedKeyUsageOID.SERVER_AUTH),
        ("client-a", ExtendedKeyUsageOID.CLIENT_AUTH),
        ("client-b", ExtendedKeyUsageOID.CLIENT_AUTH),
    ]:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = certificate(
            "localhost" if name == "server" else name, key, ca, ca_key, usage, now
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        write(directory, f"{name}.der", der)
        write(
            directory,
            f"{name}-key.der",
            key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        identities[name] = der
    bindings = []
    for number, name in [(1, "client-a"), (2, "client-b")]:
        bindings.append(
            {
                "certificate_der": list(identities[name]),
                "organization_id": "org-lab",
                "hub_id": "l2",
                "port_id": number,
                "vlan_id": 10,
                "source_mac": [2, 0, 0, 0, 0, number],
                "max_unicast_frames_per_second": args.unicast_fps,
            }
        )
    policy = {
        "version": 2,
        "lab_only": True,
        "organization_id": "org-lab",
        "revision": 1,
        "issued_at": int(now.timestamp()) - 60,
        "expires_at": int(now.timestamp()) + 86400,
        "revoked_subjects": [],
        "max_sessions": 2,
        "queue_capacity": args.queue_capacity,
        "bindings": bindings,
        "rules": [
            {"organization_id": "org-lab", "hub_id": "l2", "from_port": 1, "to_port": 2},
            {"organization_id": "org-lab", "hub_id": "l2", "from_port": 2, "to_port": 1},
        ],
    }
    if args.routed:
        policy["bindings"][0]["hub_id"] = "l2-a"
        policy["bindings"][1]["hub_id"] = "l2-b"
        policy["rules"] = [
            {"organization_id": "org-lab", "hub_id": hub, "from_port": source, "to_port": dest}
            for hub, source, dest in [("l2-a",1,100),("l2-a",100,1),("l2-b",2,200),("l2-b",200,2)]
        ]
        policy["router"] = {
            "interfaces": [
                {"id": "a", "hub_id": "l2-a", "port_id": 100, "vlan_id": 10, "address": "192.0.2.1", "network": "192.0.2.0", "prefix": 24, "mac": [2,0,0,0,1,1], "mtu": 1500, "neighbors": [{"address":"192.0.2.2", "mac":[2,0,0,0,0,1]}]},
                {"id": "b", "hub_id": "l2-b", "port_id": 200, "vlan_id": 10, "address": "192.0.3.1", "network": "192.0.3.0", "prefix": 24, "mac": [2,0,0,0,1,2], "mtu": 1500, "neighbors": [{"address":"192.0.3.2", "mac":[2,0,0,0,0,2]}]},
            ], "permits": [{"from":"a", "to":"b"}, {"from":"b", "to":"a"}]
        }
    document = json.dumps(policy, separators=(",", ":")).encode("utf-8")
    write(directory, "journal-key.bin", secrets.token_bytes(32))
    signing_key = ed25519.Ed25519PrivateKey.generate()
    write(directory, "policy.json", document)
    write(directory, "policy.sig", signing_key.sign(document))
    write(
        directory,
        "policy-public.bin",
        signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ),
    )
    print(directory)


if __name__ == "__main__":
    main()
