"""Issue LAB_ONLY policy revision 2 from the protected existing signer and certificates."""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


BASE = Path(os.environ["LOCALAPPDATA"]) / "KermariaVPN" / "Phase10PolicySigning" / "mvp-20261104-1615"
OUTPUT_JSON = BASE / "policy-rev-2.json"
OUTPUT_SIG = BASE / "policy-rev-2.sig"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def main() -> None:
    if not BASE.is_dir() or BASE.is_symlink() or OUTPUT_JSON.exists() or OUTPUT_SIG.exists():
        raise RuntimeError("Protected fixture absent or revision 2 already exists")
    source = (BASE / "policy.json").read_bytes()
    public = (BASE / "public.bin").read_bytes()
    signer = serialization.load_der_private_key((BASE / "policy-signing-private.der").read_bytes(), password=None)
    if not isinstance(signer, Ed25519PrivateKey):
        raise RuntimeError("Unexpected signing key")
    expected_public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if expected_public != public:
        raise RuntimeError("Signing key mismatch")
    Ed25519PublicKey.from_public_bytes(public).verify((BASE / "policy.sig").read_bytes(), source)
    policy = json.loads(source)
    if (policy.get("revision") != 1 or policy.get("version") != 2 or policy.get("lab_only") is not True or
            policy.get("organization_id") != "lab-org" or policy.get("revoked_subjects") != [] or
            len(policy.get("bindings", [])) != 2):
        raise RuntimeError("Original policy shape mismatch")
    expected = (("clientA.der", [198, 109, 221, 254, 90, 251]),
                ("clientB.der", [186, 232, 52, 33, 156, 87]))
    for binding, (name, mac) in zip(policy["bindings"], expected, strict=True):
        if bytes(binding["certificate_der"]) != (BASE / name).read_bytes() or binding["source_mac"] != mac:
            raise RuntimeError("Certificate/MAC binding mismatch")
    now = dt.datetime.now(dt.timezone.utc)
    certs = [x509.load_der_x509_certificate((BASE / name).read_bytes())
             for name in ("clientA.der", "clientB.der", "server-a.der", "server-b.der")]
    expiry = min(now + dt.timedelta(minutes=90),
                 min(cert.not_valid_after_utc for cert in certs) - dt.timedelta(minutes=15))
    if expiry <= now + dt.timedelta(minutes=30):
        raise RuntimeError("Certificates too near expiry")
    policy["revision"] = 2
    policy["issued_at"] = int(now.timestamp()) - 60
    policy["expires_at"] = int(expiry.timestamp())
    raw = json.dumps(policy, separators=(",", ":")).encode("utf-8")
    signature = signer.sign(raw)
    Ed25519PublicKey.from_public_bytes(public).verify(signature, raw)
    with OUTPUT_JSON.open("xb") as stream:
        stream.write(raw)
    with OUTPUT_SIG.open("xb") as stream:
        stream.write(signature)
    proof = {"utc": now.isoformat(), "revision": 2, "expires_utc": expiry.isoformat(),
             "policy_sha256": sha256(raw), "signature_sha256": sha256(signature),
             "public_key_sha256": sha256(public), "binding_macs": ["C6-6D-DD-FE-5A-FB", "BA-E8-34-21-9C-57"],
             "signature_verified": True, "private_key_exported": False}
    print(json.dumps(proof, ensure_ascii=False))


if __name__ == "__main__":
    main()
