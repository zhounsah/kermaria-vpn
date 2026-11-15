"""Prepare public review material. Never signs, publishes, or opens private journals."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs/evidence/certs90-g0-g8-20261114"
OUT = ROOT / "docs/evidence/plan-g0-g8-20261114/p0"
EXPECTED_CA = "feb7efcd197400543841fcad35aecd4e115bc6ebcd2d0098531713a2eca74319"
EXPECTED_BASE = "79ff4e4b0895afc9f334487b47062898340b6f2a9d5220ad77c542c64a3e5444"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate public field: " + key)
        result[key] = value
    return result


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def prepare(evidence=EVIDENCE, output=OUT, now=None):
    now = now or datetime.now(timezone.utc)
    trust = evidence / "public-trust"
    raw = (trust / "policy.json").read_bytes()
    public = (trust / "policy.pub").read_bytes()
    reference = ROOT / "lab/evidence/rc1-rust-speed8-20261113/policies/policy.ed25519.pub"
    if public != reference.read_bytes() or sha(raw) != EXPECTED_BASE:
        raise ValueError("Preserve a different base or authority")
    Ed25519PublicKey.from_public_bytes(public).verify((trust / "policy.sig").read_bytes(), raw)
    base = json.loads(raw, object_pairs_hook=unique)
    if base["revision"] != 2 or base["organization_id"] != "org-lab" or base["lab_only"] is not True:
        raise ValueError("Unexpected signed LAB base")
    ca_bytes = (trust / "ca.cer").read_bytes()
    if sha(ca_bytes) != EXPECTED_CA:
        raise ValueError("Unexpected CA")
    ca = x509.load_der_x509_certificate(ca_bytes)
    profile_doc = read(output / "installed-profiles.json")
    profiles = [p for p in profile_doc["Profiles"] if p["Id"] == "speed8-l3"]
    if len(profiles) != 1 or profiles[0]["Organization"] != "org-lab" or profiles[0]["Hub"] != "speed8-l3":
        raise ValueError("Unexpected installed profile")
    profile = profiles[0]
    profile_hash = (output / "profile.sha256").read_text(encoding="utf-8-sig").strip()
    if len(profile_hash) != 64 or any(c not in "0123456789ABCDEF" for c in profile_hash):
        raise ValueError("Typed InstalledPolicy.Hash output required")
    replacements = []
    for role, port, mac_field, eku in (("controller", 800, "PeerMac", "1.3.6.1.5.5.7.3.1"), ("client", 801, "LocalMac", "1.3.6.1.5.5.7.3.2")):
        bindings = [b for b in base["bindings"] if b["port_id"] == port and b["hub_id"] == "speed8-l3"]
        if len(bindings) != 1:
            raise ValueError("Unexpected existing binding")
        binding = bindings[0]
        if bytes(binding["source_mac"]).hex().lower() != profile[mac_field].lower() or binding["vlan_id"] != profile["Vlan"]:
            raise ValueError("Existing MAC/VLAN differs from installed profile")
        certificate_bytes = (evidence / f"certificates/{role}.cer").read_bytes()
        certificate = x509.load_der_x509_certificate(certificate_bytes)
        certificate.verify_directly_issued_by(ca)
        proof = read(evidence / f"certificates/{role}-system-proof.json")
        if not proof["pass"] or proof["keyExportPolicy"] != "None" or sha(certificate_bytes).upper() != proof["sha256"]:
            raise ValueError("Native key possession evidence does not match")
        if x509.ObjectIdentifier(eku) not in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError("Certificate purpose differs")
        if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
            raise ValueError("Renewed certificate outside validity")
        if role == "client" and sha(certificate_bytes).upper() != profile["ClientSha256"].upper():
            raise ValueError("Client certificate is not the installed identity")
        replacements.append({
            "role": role, "organization": binding["organization_id"], "hub": binding["hub_id"],
            "port": port, "vlan": binding["vlan_id"], "mac": bytes(binding["source_mac"]).hex(),
            "previous_certificate_sha256": sha(bytes(binding["certificate_der"])),
            "requested_certificate_sha256": sha(certificate_bytes),
            "public_certificate": f"docs/evidence/certs90-g0-g8-20261114/certificates/{role}.cer",
            "certificate_not_after": certificate.not_valid_after_utc.isoformat(),
        })
    return {
        "schema": "kermaria-policy-approval-request-v1", "created_at": now.isoformat(),
        "status": "UNAPPROVED_PUBLIC_REQUEST_ONLY", "is_authorization": False, "submitted": False,
        "authority": {"historical_entrypoint": "kvp-port-change-approve-lab", "reference": "docs/DEMONSTRATION_RC1_RUST_SPEED8.md",
                      "authorized_operator_or_service_identified": False, "rev3_refusal_still_applies": True,
                      "signer_invoked": False, "private_key_or_private_journal_opened": False,
                      "public_key_sha256": sha(public)},
        "base": {"revision": base["revision"], "policy_sha256": sha(raw), "signature_verified": True,
                 "expired_at_collection": base["expires_at"] < now.timestamp(), "not_a_current_permission": True},
        "requested_revision": base["revision"] + 1, "requested_transport": "TLS1.3_TCP443_mTLS_kermaria/3",
        "binding_changes_for_review": replacements, "revoked_subjects_to_preserve": base["revoked_subjects"],
        "acl_to_preserve": base["rules"], "max_sessions_to_preserve": base["max_sessions"],
        "queue_capacity_to_preserve": base["queue_capacity"], "router_to_preserve": base["router"],
        "local_authorization": {"profile_id": profile["Id"], "typed_profile_sha256": profile_hash,
                                "raw_profile_file_sha256": sha((output / "installed-profiles.json").read_bytes()),
                                "guest_smbios_uuid": "ad8b4d49-9fc3-420a-885f-636d2980675c",
                                "must_be_approved_and_renewed_separately": True, "issued": False},
        "local_authorization_prerequisites": read(output / "local-authorization-prerequisites.json"),
        "approval_prerequisites": [
            "Identify the legitimate authorized operator/service; execution refusal must be explicitly resolved in its own approval process.",
            "Authority verifies its existing signer journal, revision floor and external anti-rollback checkpoint without resets or copied journals.",
            "Approve both replacement TLS identities and preserve every prior revocation, hub, port, MAC, VLAN and ACL.",
            "Choose a fresh bounded policy lifetime within both certificates; do not reuse times from this request or the expired base.",
            "Issue exact policy bytes and detached signature using the existing Ed25519 authority; no key replacement or TLS key substitution.",
            "Renew the separate LAB profile authorization against the typed profile hash and current controller identity.",
            "Provision the approved current controller public leaf in the client's protected TrustedPeople bootstrap store after chain/pin verification; this public trust prerequisite alone never grants VPN rights.",
            "Before native admission, verify signatures, issuer pins, scope, monotone revision and current validity, then publish through the authorized path.",
        ],
        "admission_g1_g2": "BLOCKED_EXTERNAL", "vpn_permission_created": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Validate the existing public request without rewriting it")
    args = parser.parse_args()
    target = OUT / "approval-request.json"
    if args.check:
        saved = read(target)
        expected = prepare(now=datetime.fromisoformat(saved["created_at"]))
        if saved != expected:
            raise SystemExit("Public request differs from its signed/public source evidence")
        print("PASS: unsigned request, both renewed identities, historical revocations/ACL and typed profile hash")
    else:
        request = prepare()
        with target.open("x", encoding="utf-8") as stream:
            json.dump(request, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        print(target)
