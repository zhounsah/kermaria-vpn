"""Create one encrypted LAB_ONLY server key and a signed public CSR for two listeners."""

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

if __name__ == "__main__":
    # An installed package is verified by an exact file manifest. Importing
    # the sibling launcher must not create tools/__pycache__ beside it.
    sys.dont_write_bytecode = True

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from run_encrypted_server import private_endpoint


def prepare(name, addresses, password):
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9.-]{1,52}\.lab\.invalid", name, re.ASCII) or \
            ".." in name or name.startswith("-") or \
            len(addresses) != 2 or len(set(addresses)) != 2 or \
            int(addresses[0]) >> 8 == int(addresses[1]) >> 8 or \
            any(not isinstance(address, ipaddress.IPv4Address) or address not in ipaddress.ip_network("198.18.0.0/15") for address in addresses):
        raise ValueError("Nom ou segments serveur LAB_ONLY invalides")
    if not isinstance(password, bytes) or not 40 <= len(password) <= 256 or b"\n" in password or b"\r" in password:
        raise ValueError("Mot de passe de clé serveur trop faible ou invalide")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(name),
                                                       *[x509.IPAddress(address) for address in addresses]]), False)
           .sign(key, hashes.SHA256()))
    encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(password))
    return encrypted, csr.public_bytes(serialization.Encoding.PEM)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=["LAB_ONLY"], required=True)
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--server-name", required=True)
    parser.add_argument("--listen-a", required=True)
    parser.add_argument("--listen-b", required=True)
    parser.add_argument("--encrypted-key-output", type=Path, required=True)
    parser.add_argument("--csr-output", type=Path, required=True)
    args = parser.parse_args()
    addresses = [private_endpoint(value) for value in (args.listen_a, args.listen_b)]
    key_path, csr_path = args.encrypted_key_output, args.csr_output
    if not key_path.is_absolute() or not csr_path.is_absolute() or key_path == csr_path or \
            key_path.is_symlink() or csr_path.is_symlink() or key_path.exists() or csr_path.exists() or \
            not key_path.parent.is_dir() or not csr_path.parent.is_dir() or \
            key_path.parent.is_symlink() or csr_path.parent.is_symlink():
        raise ValueError("Sorties locales nouvelles et distinctes requises")
    if args.password_stdin:
        if sys.stdin.isatty():
            raise ValueError("Entrée redirigée requise pour --password-stdin")
        password = sys.stdin.buffer.readline(257).rstrip(b"\r\n")
    else:
        import getpass
        password = getpass.getpass("Mot de passe fort de la nouvelle clé serveur LAB_ONLY : ").encode("utf-8")
    encrypted, csr = prepare(args.server_name, addresses, password)
    with key_path.open("xb") as output:
        output.write(encrypted)
    with csr_path.open("xb") as output:
        output.write(csr)
    print(json.dumps({"scope": "LAB_ONLY", "csr_sha256": hashlib.sha256(csr).hexdigest().upper(),
                      "encrypted_key_sha256": hashlib.sha256(encrypted).hexdigest().upper()}))


if __name__ == "__main__":
    main()
