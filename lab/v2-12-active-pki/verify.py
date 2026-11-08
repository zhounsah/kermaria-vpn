#!/usr/bin/env python3
"""Read-only verification of one isolated ACTIVE_CANDIDATE fixture."""
import json
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding
from cryptography.hazmat.primitives.serialization import pkcs12


def verify(base):
    base = Path(base)
    ca = x509.load_der_x509_certificate((base / "ca.der").read_bytes())
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
    certs = {}
    for name in ("server", "clientA", "clientB"):
        cert = x509.load_der_x509_certificate((base / (name + ".der")).read_bytes())
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
        password = (base / (name + ".password.txt")).read_bytes()
        key, pfxcert, chain = pkcs12.load_key_and_certificates((base / (name + ".pfx")).read_bytes(), password)
        if (key is None or pfxcert is None or
            key.public_key().public_numbers() != cert.public_key().public_numbers() or
            pfxcert.fingerprint(hashes.SHA256()) != cert.fingerprint(hashes.SHA256()) or
            not chain or chain[0].fingerprint(hashes.SHA256()) != ca.fingerprint(hashes.SHA256())):
            raise ValueError("PFX incohérent : " + name)
        certs[name] = cert
    for name, serials in (("ca.crl", []), ("ca-revoke-clientA.crl", [certs["clientA"].serial_number])):
        crl = x509.load_der_x509_crl((base / name).read_bytes())
        ca.public_key().verify(crl.signature, crl.tbs_certlist_bytes, padding.PKCS1v15(), crl.signature_hash_algorithm)
        if [item.serial_number for item in crl] != serials:
            raise ValueError("CRL incohérente : " + name)
    raw = (base / "policy.json").read_bytes()
    public = ed25519.Ed25519PublicKey.from_public_bytes((base / "public.bin").read_bytes())
    public.verify((base / "policy.sig").read_bytes(), raw)
    policy = json.loads(raw)
    org = policy["organization_id"]
    hub = policy["bindings"][0]["hub_id"]
    if (policy["version"] != 2 or policy["lab_only"] is not False or
        policy["revision"] != 1 or len(policy["bindings"]) != 2 or
        any(item["hub_id"] != hub or item["organization_id"] != org for item in policy["bindings"]) or
        any(item["hub_id"] != hub or item["organization_id"] != org for item in policy["rules"])):
        raise ValueError("Mode de politique incorrect")
    for binding, name in zip(policy["bindings"], ("clientA", "clientB"), strict=True):
        if bytes(binding["certificate_der"]) != certs[name].public_bytes(serialization.Encoding.DER):
            raise ValueError("Liaison certificat-politique incorrecte")
    return {"result": "PASS", "ca_sha256": ca.fingerprint(hashes.SHA256()).hex().upper(),
            "clients": [certs[name].fingerprint(hashes.SHA256()).hex().upper() for name in ("clientA", "clientB")],
            "revoked_serial": format(certs["clientA"].serial_number, "X")}


if __name__ == "__main__":
    print(json.dumps(verify(sys.argv[1]), separators=(",", ":")))
