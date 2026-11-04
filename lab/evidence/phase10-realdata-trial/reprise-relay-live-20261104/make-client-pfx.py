#!/usr/bin/env python3
"""Create one password protected LAB_ONLY PFX in an existing protected run folder.

The password is emitted only to the calling PowerShell wrapper's captured stdout.
Never run this file directly in a terminal or log its stdout.
"""
import os
import pathlib
import secrets
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] != "REPRISE_20261104_0640":
        raise SystemExit("run ID LAB_ONLY inattendu")
    base = pathlib.Path(os.environ["LOCALAPPDATA"]) / "KermariaVPN" / "Phase10PolicySigning" / sys.argv[1]
    if not base.is_dir() or base.is_symlink():
        raise SystemExit("dossier protégé absent")
    target = base / "clientA.pfx"
    if target.exists():
        raise SystemExit("PFX déjà présent")
    key = serialization.load_der_private_key((base / "clientA.key.der").read_bytes(), password=None)
    cert = x509.load_der_x509_certificate((base / "clientA.der").read_bytes())
    ca = x509.load_der_x509_certificate((base / "ca.der").read_bytes())
    password = secrets.token_bytes(32).hex().encode("ascii")
    payload = pkcs12.serialize_key_and_certificates(
        b"KVP Phase 10 Client A", key, cert, [ca], serialization.BestAvailableEncryption(password)
    )
    with target.open("xb") as stream:
        stream.write(payload)
    loaded_key, loaded_cert, _ = pkcs12.load_key_and_certificates(payload, password)
    if loaded_key is None or loaded_cert is None or loaded_cert.fingerprint(
        hashes.SHA256()
    ) != cert.fingerprint(hashes.SHA256()):
        raise SystemExit("PFX de retour invalide")
    sys.stdout.write(password.decode("ascii"))


if __name__ == "__main__":
    main()
