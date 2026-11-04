"""Read only validation of public LAB_ONLY PKI material; never opens private keys."""

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def verify_rsa_signed(object_, issuer_cert):
    key = issuer_cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Unexpected non-RSA CA public key")
    key.verify(
        object_.signature,
        object_.tbs_certlist_bytes if isinstance(object_, x509.CertificateRevocationList) else object_.tbs_certificate_bytes,
        padding.PKCS1v15(),
        object_.signature_hash_algorithm,
    )


def certificate_info(name: str, data: bytes, ca: x509.Certificate, now: datetime):
    cert = x509.load_der_x509_certificate(data)
    if cert.issuer != ca.subject or not (cert.not_valid_before_utc <= now < cert.not_valid_after_utc):
        raise ValueError(f"Certificate issuer or lifetime mismatch: {name}")
    verify_rsa_signed(cert, ca)
    eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
    expected_eku = ExtendedKeyUsageOID.CLIENT_AUTH if name.startswith("client") else ExtendedKeyUsageOID.SERVER_AUTH
    if expected_eku not in eku:
        raise ValueError(f"EKU mismatch: {name}")
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        san_dns = san.get_values_for_type(x509.DNSName)
        san_ip = [str(value) for value in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        san_dns = []
        san_ip = []
    if name.startswith("server") and not (san_dns or san_ip):
        raise ValueError(f"Server SAN missing: {name}")
    try:
        cdp = cert.extensions.get_extension_for_oid(ExtensionOID.CRL_DISTRIBUTION_POINTS).value
        urls = [str(item.value) for point in cdp for item in (point.full_name or [])]
    except x509.ExtensionNotFound:
        urls = []
    return {
        "name": name,
        "sha256": sha256(data),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before_utc": cert.not_valid_before_utc.isoformat(),
        "not_after_utc": cert.not_valid_after_utc.isoformat(),
        "eku_oids": [oid.dotted_string for oid in eku],
        "san_dns": san_dns,
        "san_ip": san_ip,
        "cdp_urls": urls,
    }


def main(root: Path):
    now = datetime.now(timezone.utc)
    public_names = [
        "ca.der", "clientA.der", "clientB.der", "server-a.der", "server-b.der",
        "ca.crl", "policy.json", "policy.sig", "public.bin", "crl-endpoints.json",
    ]
    public = {name: (root / name).read_bytes() for name in public_names}
    ca = x509.load_der_x509_certificate(public["ca.der"])
    if ca.subject != ca.issuer or not (ca.not_valid_before_utc <= now < ca.not_valid_after_utc):
        raise ValueError("CA identity/lifetime mismatch")
    verify_rsa_signed(ca, ca)
    certs = [certificate_info(name, public[f"{name}.der"], ca, now) for name in ("clientA", "clientB", "server-a", "server-b")]

    crl = x509.load_der_x509_crl(public["ca.crl"])
    if crl.issuer != ca.subject or not (crl.last_update_utc <= now < crl.next_update_utc):
        raise ValueError("CRL issuer/lifetime mismatch")
    verify_rsa_signed(crl, ca)

    policy = json.loads(public["policy.json"])
    ed25519.Ed25519PublicKey.from_public_bytes(public["public.bin"]).verify(public["policy.sig"], public["policy.json"])
    issued = datetime.fromtimestamp(policy["issued_at"], timezone.utc)
    expires = datetime.fromtimestamp(policy["expires_at"], timezone.utc)
    if not (issued <= now < expires) or policy.get("lab_only") is not True or policy.get("organization_id") != "lab-org" or policy.get("max_sessions") != 2:
        raise ValueError("Policy mode/lifetime mismatch")
    expected_macs = [bytes.fromhex("C66DDDFE5AFB"), bytes.fromhex("BAE834219C57")]
    bindings = policy["bindings"]
    if len(bindings) != 2:
        raise ValueError("Expected exactly two policy bindings")
    binding_summaries = []
    for index, binding in enumerate(bindings):
        name = "clientA" if index == 0 else "clientB"
        if (
            bytes(binding["certificate_der"]) != public[f"{name}.der"]
            or bytes(binding["source_mac"]) != expected_macs[index]
            or binding.get("organization_id") != "lab-org"
            or binding.get("hub_id") != "lab"
            or binding.get("port_id") != index + 1
            or binding.get("vlan_id") != 10
        ):
            raise ValueError(f"Policy binding mismatch: {name}")
        binding_summaries.append({"client": name, "port": index + 1, "vlan": 10, "mac": expected_macs[index].hex(":").upper()})
    rules = {(rule["from_port"], rule["to_port"]) for rule in policy["rules"] if rule["organization_id"] == "lab-org" and rule["hub_id"] == "lab"}
    if rules != {(1, 2), (2, 1)} or len(policy["rules"]) != 2:
        raise ValueError("Policy ACL mismatch")

    return {
        "utc": now.isoformat(),
        "result": "PUBLIC_PKI_VERIFIED",
        "public_sha256": {name: sha256(data) for name, data in public.items()},
        "ca": {"subject": ca.subject.rfc4514_string(), "not_before_utc": ca.not_valid_before_utc.isoformat(), "not_after_utc": ca.not_valid_after_utc.isoformat()},
        "certificates": certs,
        "crl": {"issuer": crl.issuer.rfc4514_string(), "last_update_utc": crl.last_update_utc.isoformat(), "next_update_utc": crl.next_update_utc.isoformat(), "revoked_count": len(crl)},
        "policy": {"signature_valid": True, "revision": policy["revision"], "issued_utc": issued.isoformat(), "expires_utc": expires.isoformat(), "organization": policy["organization_id"], "max_sessions": policy["max_sessions"], "bindings": binding_summaries, "rules": sorted([list(rule) for rule in rules])},
        "crl_endpoints": json.loads(public["crl-endpoints.json"]),
        "private_material_read": False,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: Verify-PkiPublic.py <LAB_ONLY fixture directory>")
    print(json.dumps(main(Path(sys.argv[1])), indent=2))
