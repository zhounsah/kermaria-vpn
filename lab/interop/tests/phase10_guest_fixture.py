#!/usr/bin/env python3
"""Ephemeral signed identity fixtures for an isolated Phase 10 lab."""
import datetime as dt
import argparse
import ipaddress
import json
import os
import re
import secrets
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

def emit(base, filename, payload):
    with (base / filename).open("xb") as f:
        f.write(payload)

def subject(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

def parse_mac(value):
    if not re.fullmatch(r"[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}", value):
        raise ValueError("MAC LAB_ONLY invalide")
    mac = bytes(int(part, 16) for part in re.split("[:-]", value))
    if (mac[0] & 3) != 2:
        raise ValueError("MAC LAB_ONLY doit être une adresse unicast locale")
    return list(mac)


def main(destination, retain_signer=False, mac_a=None, mac_b=None, crl_port=18080, *,
         _loopback_test=False, _revoke_server_test=False, _loopback_first_reachable=False,
         _revoke_client_a_test=False, _expired_crl_test=False):
    base = Path(destination)
    if not base.is_dir() or base.is_symlink() or any(base.iterdir()):
        raise ValueError("Empty preprotected directory required")
    if retain_signer:
        if os.name != "nt" or base.resolve().parent != (Path(os.environ["LOCALAPPDATA"]) / "KermariaVPN" / "Phase10PolicySigning").resolve():
            raise ValueError("Retained signer requires the dedicated Windows LAB_ONLY directory")
    if (mac_a is None) != (mac_b is None):
        raise ValueError("Les deux MAC LAB_ONLY doivent être fournies ensemble")
    macs = ([parse_mac(mac_a), parse_mac(mac_b)] if mac_a is not None else
            [[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]])
    if macs[0] == macs[1]:
        raise ValueError("MAC LAB_ONLY A et B identiques")
    if not isinstance(crl_port, int) or isinstance(crl_port, bool) or not 1 <= crl_port <= 65535:
        raise ValueError("Port CRL LAB_ONLY invalide")
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ca_name = subject("KVP Phase 10 isolated CA")
    ca_cert = (x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=8))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .sign(ca_key, hashes.SHA256()))
    emit(base, "ca.der", ca_cert.public_bytes(serialization.Encoding.DER))
    # A distinct path per CA avoids confusing cached CRLs from prior fixtures.
    path = "/kvp-p10-" + secrets.token_hex(16) + ".crl"
    hosts = ["127.0.0.2", "127.0.0.1"] if _loopback_test else ["198.18.10.1", "198.18.20.1"]
    if _loopback_test and _loopback_first_reachable:
        hosts.reverse()
    urls = [f"http://{host}:{crl_port}{path}" for host in hosts]
    points = [x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier(url)],
        relative_name=None, reasons=None, crl_issuer=None) for url in urls]
    if (_revoke_server_test or _revoke_client_a_test or _expired_crl_test) and not _loopback_test:
        raise ValueError("Révocation de test limitée à loopback")

    def issue(label, purpose, san=(), cdp=None):
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        builder = (x509.CertificateBuilder().subject_name(subject(label))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(hours=4))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                key_encipherment=True, data_encipherment=False, key_agreement=False,
                key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([purpose]), critical=False)
            .add_extension(x509.CRLDistributionPoints(points if cdp is None else cdp), critical=False))
        if san:
            builder = builder.add_extension(x509.SubjectAlternativeName(list(san)), critical=False)
        return key, builder.sign(ca_key, hashes.SHA256())
    sans = [x509.DNSName("kvp-p10-server.lab.invalid"),
            x509.IPAddress(ipaddress.ip_address("198.18.10.1")),
            x509.IPAddress(ipaddress.ip_address("198.18.20.1"))]
    server_key, server_cert = issue("kvp-p10-server.lab.invalid", ExtendedKeyUsageOID.SERVER_AUTH, sans)
    emit(base, "server.der", server_cert.public_bytes(serialization.Encoding.DER))
    emit(base, "server.key.der", server_key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    # One server identity per listener: neither endpoint relies on a CDP from
    # the opposite isolated segment. The legacy combined certificate remains
    # available for older local tests and is not the split-CDP recipe.
    for index, name in enumerate(("server-a", "server-b")):
        split_key, split_cert = issue("kvp-p10-server.lab.invalid", ExtendedKeyUsageOID.SERVER_AUTH,
                                      sans, cdp=[points[index]])
        emit(base, name + ".der", split_cert.public_bytes(serialization.Encoding.DER))
        emit(base, name + ".key.der", split_key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    client_certs = []
    client_objects = []
    for letter in ("A", "B"):
        key, cert = issue("KVP Phase 10 Client " + letter, ExtendedKeyUsageOID.CLIENT_AUTH)
        emit(base, "client" + letter + ".der", cert.public_bytes(serialization.Encoding.DER))
        emit(base, "client" + letter + ".key.der", key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        client_certs.append(cert.public_bytes(serialization.Encoding.DER))
        client_objects.append(cert)

    crl_builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_name)
        .last_update(now - dt.timedelta(minutes=1)).next_update(now + dt.timedelta(hours=4))
        .add_extension(x509.CRLNumber(1), critical=False))
    if _revoke_server_test:
        revoked = (x509.RevokedCertificateBuilder().serial_number(server_cert.serial_number)
            .revocation_date(now - dt.timedelta(seconds=30)).build())
        crl_builder = crl_builder.add_revoked_certificate(revoked)
    crl = crl_builder.sign(ca_key, hashes.SHA256())
    emit(base, "ca.crl", crl.public_bytes(serialization.Encoding.DER))
    if _revoke_client_a_test or _expired_crl_test:
        next_update = now - dt.timedelta(minutes=1) if _expired_crl_test else now + dt.timedelta(hours=4)
        last_update = now - dt.timedelta(minutes=2) if _expired_crl_test else now - dt.timedelta(minutes=1)
        test_builder = (x509.CertificateRevocationListBuilder().issuer_name(ca_name)
            .last_update(last_update).next_update(next_update).add_extension(x509.CRLNumber(2), critical=False))
        if _revoke_client_a_test:
            revoked = (x509.RevokedCertificateBuilder().serial_number(client_objects[0].serial_number)
                .revocation_date(now - dt.timedelta(seconds=30)).build())
            test_builder = test_builder.add_revoked_certificate(revoked)
        emit(base, "client-test.crl", test_builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    emit(base, "crl-endpoints.json", json.dumps({"mode": "LAB_ONLY", "urls": urls}, separators=(",", ":")).encode())

    bindings = [{"certificate_der": list(raw), "organization_id": "lab-org",
                 "hub_id": "lab", "port_id": index, "vlan_id": 10,
                 "source_mac": macs[index - 1]}
                for index, raw in enumerate(client_certs, start=1)]
    rules = [{"organization_id": "lab-org", "hub_id": "lab",
              "from_port": source, "to_port": dest}
             for source, dest in ((1, 2), (2, 1))]
    current = int(now.timestamp())
    policy = {"version": 2, "lab_only": True, "organization_id": "lab-org",
              "revision": 1, "issued_at": current - 60, "expires_at": current + 7200,
              "revoked_subjects": [], "max_sessions": 2, "queue_capacity": 8,
              "bindings": bindings, "rules": rules}
    policy_bytes = json.dumps(policy, separators=(",", ":")).encode("utf-8")
    signer = ed25519.Ed25519PrivateKey.generate()
    if retain_signer:
        emit(base, "policy-signing-private.der", signer.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    emit(base, "policy.json", policy_bytes)
    emit(base, "policy.sig", signer.sign(policy_bytes))
    emit(base, "public.bin", signer.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    emit(base, "journal-key.bin", os.urandom(32))
    emit(base, "policy-journal", b"")
    emit(base, "control-journal", b"")
    # The CA key is never retained. The signer is opt-in for revocation trials.
    print("LAB_ONLY_FIXTURES_CREATED", len(list(base.iterdir())))

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Identités éphémères LAB_ONLY")
    parser.add_argument("destination")
    parser.add_argument("--retain-signer", action="store_true")
    parser.add_argument("--mac-a")
    parser.add_argument("--mac-b")
    parser.add_argument("--crl-port", type=int, default=18080)
    args = parser.parse_args()
    main(args.destination, args.retain_signer, args.mac_a, args.mac_b, args.crl_port)
