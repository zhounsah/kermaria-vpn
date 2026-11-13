#!/usr/bin/env python3
"""Initialise une autorité éphémère LAB_ONLY dans un dossier Windows déjà protégé."""

import argparse
import json
import re
import sys
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from enrollment import digest, now_utc, output, make_crl


def initialize(directory: Path, run_id: str, password: bytes, purpose="Default"):
    if purpose not in ("Default", "UpdateMtls"):
        raise ValueError("usage invalide")
    if not re.fullmatch(r"[A-Za-z0-9-]{8,48}", run_id, re.ASCII):
        raise ValueError("identifiant de campagne LAB_ONLY invalide")
    if len(password) < 40 or len(password) > 256 or b"\n" in password or b"\r" in password:
        raise ValueError("secret d'enveloppe insuffisant ou invalide")
    directory = Path(directory)
    resolved = directory.resolve(strict=True)
    if directory.is_symlink() or not resolved.is_dir() or any((parent / ".git").exists()
            for parent in [resolved, *resolved.parents]):
        raise ValueError("dossier émetteur absent, redirigé ou situé dans Git")
    existing = list(resolved.iterdir())
    if existing and (len(existing) != 1 or existing[0].name != "passphrase.dpapi" or
                     existing[0].is_symlink() or not existing[0].is_file()):
        raise ValueError("dossier émetteur non vide : aucun écrasement ou nettoyage implicite")
    now = now_utc()
    ca_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Kermaria Core LAB_ONLY {run_id}")])
    ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=48))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    ca_der = ca.public_bytes(serialization.Encoding.DER)
    encrypted = serialization.BestAvailableEncryption(password)
    ca_private = ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encrypted)
    # Les fichiers privés héritent de l'ACL protégée créée et contrôlée par le wrapper.
    # Une erreur laisse le dossier partiel intact pour inspection : aucune suppression implicite.
    output(resolved / "ca-key-encrypted.pem", ca_private)
    output(resolved / "ca.der", ca_der)
    manifest = {"scope": "LAB_ONLY", "run_id": run_id, "created_at_utc": now.isoformat(),
                "ca_expires_at_utc": ca.not_valid_after_utc.isoformat(),
                "ca_sha256": digest(ca_der)}
    if purpose == "Default":
        signer = ed25519.Ed25519PrivateKey.generate()
        signer_public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        signer_private = signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encrypted)
        output(resolved / "policy-key-encrypted.pem", signer_private)
        output(resolved / "policy-public.bin", signer_public)
        manifest.update(policy_signer_sha256=digest(signer_public),
                        files=["ca.der", "ca-key-encrypted.pem", "policy-key-encrypted.pem", "policy-public.bin"])
    else:
        crl = make_crl(ca, ca_key, None, [], now).public_bytes(serialization.Encoding.DER)
        output(resolved / "crl.der", crl)
        manifest.update(purpose=purpose, crl_sha256=digest(crl), files=["ca.der", "ca-key-encrypted.pem", "crl.der"])
    output(resolved / "authority-public.json", json.dumps(manifest, indent=2).encode())
    return manifest


def main():
    parser = argparse.ArgumentParser(description="Initialisation CA et signataire LAB_ONLY hors Git")
    parser.add_argument("--scope", required=True, choices=["LAB_ONLY"])
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--purpose", choices=["Default", "UpdateMtls"], default="Default")
    args = parser.parse_args()
    password = sys.stdin.buffer.readline(257).rstrip(b"\r\n")
    try:
        manifest = initialize(args.output_dir, args.run_id, password, args.purpose)
        result = {"scope": manifest["scope"], "run_id": manifest["run_id"], "ca_sha256": manifest["ca_sha256"]}
        if args.purpose == "Default":
            result["policy_signer_sha256"] = manifest["policy_signer_sha256"]
        else:
            result.update(purpose="UpdateMtls", crl_sha256=manifest["crl_sha256"])
        print(json.dumps(result))
    except (ValueError, OSError) as exc:
        print("Refus :", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
