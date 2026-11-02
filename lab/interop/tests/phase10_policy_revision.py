#!/usr/bin/env python3
"""LAB_ONLY backend: create a signed revocation candidate in a protected directory."""
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def revoke(base: Path, client: str):
    if client not in ("A", "B"):
        raise ValueError("client LAB_ONLY invalide")
    candidates = [(1, base / "policy.json", base / "policy.sig")]
    for file in base.glob("policy-rev-*.json"):
        match = re.fullmatch(r"policy-rev-([1-9][0-9]*)\.json", file.name)
        if not match:
            raise ValueError("nom de révision invalide")
        n = int(match.group(1))
        candidates.append((n, file, base / f"policy-rev-{n}.sig"))
    revision, source, signature = max(candidates, key=lambda item: item[0])
    if revision >= 2**64 - 1:
        raise ValueError("révision épuisée")
    signer = serialization.load_der_private_key((base / "policy-signing-private.der").read_bytes(), password=None)
    if not isinstance(signer, Ed25519PrivateKey):
        raise ValueError("clé Ed25519 requise")
    public = signer.public_key()
    if public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != (base / "public.bin").read_bytes():
        raise ValueError("clé de signature incohérente")
    raw = source.read_bytes()
    public.verify(signature.read_bytes(), raw)
    policy = json.loads(raw)
    now = int(time.time())
    if (policy.get("lab_only") is not True or policy.get("version") != 2 or
            policy.get("organization_id") != "lab-org" or policy.get("revision") != revision or
            not policy.get("issued_at", 0) <= now < policy.get("expires_at", 0)):
        raise ValueError("politique expirée ou incohérente")
    certificate = (base / f"client{client}.der").read_bytes()
    if not any(bytes(b["certificate_der"]) == certificate for b in policy["bindings"]):
        raise ValueError("certificat absent des bindings")
    fingerprint = hashlib.sha256(certificate).hexdigest()
    revoked = policy["revoked_subjects"]
    if fingerprint in revoked:
        raise ValueError("certificat déjà révoqué")
    policy["revoked_subjects"] = [*revoked, fingerprint]
    policy["revision"] = revision + 1
    raw = json.dumps(policy, separators=(",", ":")).encode("utf-8")
    # Never replace live policy, existing candidates, or the anti-replay journal.
    with (base / f"policy-rev-{revision + 1}.json").open("xb") as f:
        f.write(raw)
    with (base / f"policy-rev-{revision + 1}.sig").open("xb") as f:
        f.write(signer.sign(raw))
    print(f"LAB_ONLY_REVOCATION_CANDIDATE revision={revision + 1} client={client}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: phase10_policy_revision.py PROTECTED_DIR A|B")
    revoke(Path(sys.argv[1]), sys.argv[2])
