"""Independent, disposable G1/G2 qualification fixture. Never a product default.

Run only in a pre-created, ACL-restricted ignored directory. No historical keys,
policies or journals are read. Every invocation creates a new fixture directory.
"""
import argparse
import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def tap_mac(text: str) -> bytes:
    if not re.fullmatch(r"[a-fA-F0-9]{12}", text):
        raise argparse.ArgumentTypeError("TAP MAC must be twelve hexadecimal digits")
    mac = bytes.fromhex(text)
    if not any(mac) or mac[0] & 1:
        raise argparse.ArgumentTypeError("TAP MAC must be nonzero unicast")
    return mac


def create(destination: Path, server_ip: str, port: int, crl_port: int,
           allowed_peers: list[str], tap_macs: tuple[bytes, bytes] | None = None):
    macs = tap_macs or (bytes.fromhex("020000000001"), bytes.fromhex("020000000002"))
    destination.mkdir(exist_ok=False)
    now = dt.datetime.now(dt.timezone.utc)
    expiry = now + dt.timedelta(hours=3)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Independent G1G2 fixture")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(expiry)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    def write(name, data):
        (destination / name).write_bytes(data)
    write("ca.der", ca.public_bytes(serialization.Encoding.DER))
    issued = {}
    for role in ("server", "a", "b", "unbound"):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, role + ".g1g2.invalid")])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(minutes=1)).not_valid_after(expiry)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if role == "server" else ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(role + ".g1g2.invalid")]), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                    [x509.UniformResourceIdentifier(f"http://{server_ip}:{crl_port}/ca.crl")], None, None, None)]), False)
                .sign(ca_key, hashes.SHA256()))
        der = cert.public_bytes(serialization.Encoding.DER)
        write(role + ".der", der)
        if role == "server":
            write("server-key.der", key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        else:
            write(role + ".pfx", pkcs12.serialize_key_and_certificates(role.encode(), key, cert, [ca], serialization.NoEncryption()))
        issued[role] = cert
    for number, (filename, revoked) in enumerate((("ca.crl", []), ("client-revoked.crl", [issued["b"]]),
                                                ("server-revoked.crl", [issued["b"], issued["server"]])), 1):
        crl = (x509.CertificateRevocationListBuilder().issuer_name(name)
               .last_update(now - dt.timedelta(seconds=30)).next_update(expiry)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
               .add_extension(x509.CRLNumber(number), False))
        for cert in revoked:
            crl = crl.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(now).build())
        write(filename, crl.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    signing = ed25519.Ed25519PrivateKey.generate()
    write("public.bin", signing.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    policy = dict(version=2, lab_only=False, organization_id="independent-g1g2-fixture", revision=1,
                  issued_at=int(now.timestamp())-1, expires_at=int(expiry.timestamp()), revoked_subjects=[],
                  router=None, max_sessions=8, queue_capacity=128,
                  bindings=[dict(certificate_der=list(issued[r].public_bytes(serialization.Encoding.DER)),
                                 organization_id="independent-g1g2-fixture", hub_id="fixture", port_id=i,
                                 vlan_id=10, source_mac=list(macs[i-1]), max_unicast_frames_per_second=None)
                            for i, r in enumerate(("a", "b"), 1)],
                  rules=[dict(organization_id="independent-g1g2-fixture", hub_id="fixture", from_port=a, to_port=b)
                         for a, b in ((1, 2), (2, 1))])
    for filename, change in (("policy", {}), ("revoked", dict(revision=2, revoked_subjects=[hashlib.sha256(issued["b"].public_bytes(serialization.Encoding.DER)).hexdigest()])),
                             ("expired", dict(expires_at=int(now.timestamp())-1, issued_at=int(now.timestamp())-100))):
        doc = json.dumps(policy | change, separators=(",", ":")).encode()
        write(filename + ".json", doc)
        write(filename + ".sig", signing.sign(doc))
    write("journal-key", __import__("os").urandom(32))
    write("revisions", b"")
    write("listeners.json", json.dumps(dict(schema_version=1, revision=1, listeners=[dict(
        id="fixture-tls", enabled=True, type="tls_tcp", bind=server_ip, port=port, certificate_ref="configured")])).encode())
    write("allowed-peers.json", json.dumps(allowed_peers).encode())
    write("provenance.json", json.dumps(dict(mode="INDEPENDENT_LAB_FIXTURE_ONLY", productionAuthorization=False,
        generatedUtc=now.isoformat(), expiresUtc=expiry.isoformat(), historicalMaterialUsed=False,
        certificateSha256={r: hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest() for r,c in issued.items()}), indent=2).encode())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("destination", type=Path)
    p.add_argument("--server-ip", required=True)
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--crl-port", required=True, type=int)
    p.add_argument("--allowed-peer", required=True, action="append")
    p.add_argument("--tap-macs", nargs=2, type=tap_mac, metavar=("ROLE_A", "ROLE_B"),
                   help="native TAP MACs in role order; preserve assigned MACs")
    a = p.parse_args()
    if not all(0 < n < 65536 for n in (a.port, a.crl_port)) or a.port == a.crl_port:
        p.error("distinct explicit ports required")
    if a.tap_macs is not None and a.tap_macs[0] == a.tap_macs[1]:
        p.error("the two TAP MACs must be distinct")
    create(a.destination, a.server_ip, a.port, a.crl_port, a.allowed_peer,
           tuple(a.tap_macs) if a.tap_macs is not None else None)
