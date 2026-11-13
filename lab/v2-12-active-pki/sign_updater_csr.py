#!/usr/bin/env python3
"""Sign one LAB_ONLY updater CSR with the isolated V2-12 CA; no private client key."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID


def regular(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink() or (path.stat().st_file_attributes & 0x400):
        raise ValueError("Fichier absent ou redirigé : " + str(path))
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description="Émission updater LAB_ONLY isolée")
    for name in ("csr", "ca-cert", "ca-key", "endpoints", "output", "organization", "client-id"):
        parser.add_argument("--" + name, required=True)
    a = parser.parse_args()
    csr_bytes = regular(a.csr)
    if hashlib.sha256(csr_bytes).hexdigest().upper() != "B0F93488440B102D7F700B3E320C1075E6D18A7AAE07480DD3EA40A4C2D8DB89":
        raise ValueError("Empreinte CSR C2 V2-12 inattendue")
    csr = x509.load_der_x509_csr(csr_bytes)
    if not csr.is_signature_valid or not isinstance(csr.public_key(), ec.EllipticCurvePublicKey) or not isinstance(csr.public_key().curve, ec.SECP256R1):
        raise ValueError("CSR ou clé P-256 invalide")
    expected = f"urn:kermaria:update:LAB_ONLY:{a.organization}:{a.client_id}"
    sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    eku = csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    if len(csr.extensions) != 2 or list(sans) != [x509.UniformResourceIdentifier(expected)] or list(eku) != [ExtendedKeyUsageOID.CLIENT_AUTH]:
        raise ValueError("Identité ou usage CSR invalide")
    ca = x509.load_der_x509_certificate(regular(a.ca_cert))
    key = serialization.load_der_private_key(regular(a.ca_key), None)
    now = dt.datetime.now(dt.timezone.utc)
    if (not isinstance(key, rsa.RSAPrivateKey) or
        key.public_key().public_numbers() != ca.public_key().public_numbers() or
        ca.not_valid_before_utc > now or ca.not_valid_after_utc <= now + dt.timedelta(hours=2)):
        raise ValueError("CA isolée invalide")
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
    urls = json.loads(regular(a.endpoints))["urls"]
    if len(urls) != 2 or any(not u.startswith("http://10.253.") for u in urls):
        raise ValueError("CDP hors banc isolé")
    points = [x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier(u)], relative_name=None,
        reasons=None, crl_issuer=None) for u in urls]
    cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca.subject)
        .public_key(csr.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(min(now + dt.timedelta(hours=20), ca.not_valid_after_utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
            encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(expected)]), critical=False)
        .add_extension(x509.CRLDistributionPoints(points), critical=False)
        .sign(key, hashes.SHA256()))
    output = Path(a.output)
    if output.exists() or output.parent.is_symlink():
        raise ValueError("Sortie existante ou redirigée")
    with output.open("xb") as file:
        file.write(cert.public_bytes(serialization.Encoding.DER))
    print(json.dumps({"csr_sha256": hashlib.sha256(csr_bytes).hexdigest().upper(),
        "certificate_sha256": cert.fingerprint(hashes.SHA256()).hex().upper(),
        "serial": format(cert.serial_number, "X"), "not_after_utc": cert.not_valid_after_utc.isoformat()}))


if __name__ == "__main__":
    main()
