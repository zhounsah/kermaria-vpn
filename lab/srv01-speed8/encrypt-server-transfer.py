#!/usr/bin/env python3
"""LAB_ONLY: envelope-encrypt server files to the private SRV-01 staging area."""
import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, padding as symmetric_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def b64(x):
    return base64.b64encode(x).decode("ascii")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", required=True, action="store_true")
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--recipient-public-xml", required=True, type=Path)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    if root.name != "SERVER-private-pki-01":
        raise SystemExit("Runtime LAB_ONLY refuse")
    dest = root / "server-transfer.encrypted.json"
    if dest.exists():
        raise SystemExit("Refus d'ecraser le transfert existant")
    pub = ET.fromstring(args.recipient_public_xml.read_text())
    modulus = int.from_bytes(base64.b64decode(pub.findtext("Modulus")), "big")
    exponent = int.from_bytes(base64.b64decode(pub.findtext("Exponent")), "big")
    key = rsa.RSAPublicNumbers(exponent, modulus).public_key()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in ("server.key", "server.crt", "ca.crt", "lab.crl", "chap-secrets", "wg.conf"):
            archive.write(root / "server" / name, name)
    material, iv = os.urandom(64), os.urandom(16)
    padder = symmetric_padding.PKCS7(128).padder()
    padded = padder.update(data.getvalue()) + padder.finalize()
    enc = Cipher(algorithms.AES(material[:32]), modes.CBC(iv)).encryptor()
    ciphertext = enc.update(padded) + enc.finalize()
    tag = hmac.new(material[32:], iv + ciphertext, hashlib.sha256).digest()
    wrapped = key.encrypt(material, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                                 algorithm=hashes.SHA1(), label=None))
    dest.write_text(json.dumps({"key": b64(wrapped), "iv": b64(iv), "ciphertext": b64(ciphertext),
                                "tag": b64(tag)}, separators=(",", ":")), encoding="ascii")
    print("Enveloppe chiffree LAB_ONLY creee.")


if __name__ == "__main__":
    main()
