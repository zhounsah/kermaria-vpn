"""Launch the Core LAB server with one encrypted RSA key, decrypted only in memory."""

import argparse
import getpass
import hashlib
import ipaddress
import os
import signal
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID


LAB_NETWORK = ipaddress.ip_network("198.18.0.0/15")


def pinned_file(path, expected, limit):
    if not isinstance(expected, str) or len(expected) != 64 or any(c not in "0123456789abcdefABCDEF" for c in expected):
        raise ValueError("Empreinte approuvée invalide")
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Fichier absent, lié ou trop volumineux")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest().upper() != expected.upper():
        raise ValueError("Empreinte du fichier différente")
    return data


def private_endpoint(value, loopback_test=False):
    host, separator, port = value.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal() or not (0 if loopback_test else 1024) <= int(port) <= 65535:
        raise ValueError("Écoute LAB_ONLY invalide")
    address = ipaddress.ip_address(host)
    if not (address.is_loopback if loopback_test else address in LAB_NETWORK):
        raise ValueError("Adresse hors réseau LAB_ONLY")
    return address


def decrypt_server_key(encrypted_pem, password, certificate_der, ca_der, addresses, loopback_test=False):
    if not encrypted_pem.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"):
        raise ValueError("Clé serveur PKCS#8 chiffrée requise")
    key = serialization.load_pem_private_key(encrypted_pem, password=password)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 3072:
        raise ValueError("Clé serveur RSA 3072 requise")
    cert = x509.load_der_x509_certificate(certificate_der)
    ca = x509.load_der_x509_certificate(ca_der)
    ca_public = ca.public_key()
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or \
            not isinstance(ca_public, (ec.EllipticCurvePublicKey, rsa.RSAPublicKey)) or cert.issuer != ca.subject:
        raise ValueError("CA ou émetteur serveur invalide")
    if isinstance(ca_public, ec.EllipticCurvePublicKey):
        ca_public.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    else:
        ca_public.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    now = datetime.now(timezone.utc)
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc or \
            ExtendedKeyUsageOID.SERVER_AUTH not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise ValueError("Certificat TLS serveur invalide ou expiré")
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if not loopback_test and any(address not in san.get_values_for_type(x509.IPAddress) for address in addresses):
        raise ValueError("Adresse d'écoute absente du SAN serveur")
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    certificate_public = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if public != certificate_public:
        raise ValueError("Clé serveur différente du certificat")
    return bytearray(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))


def start_server(command, plain, capture=False):
    environment = os.environ.copy()
    environment["KVPN_LAB_SERVER_KEY_STDIN"] = "LAB_ONLY"
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    server = None
    try:
        server = subprocess.Popen(command, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE if capture else None,
                                  stderr=subprocess.PIPE if capture else None,
                                  env=environment, creationflags=flags)
        if server.stdin.write(plain) != len(plain):
            raise OSError("Clé serveur transmise partiellement")
        server.stdin.close()
        return server
    except BaseException:
        if server is not None:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=5)
        raise
    finally:
        plain[:] = b"\x00" * len(plain)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=["LAB_ONLY"], required=True)
    parser.add_argument("--loopback-test", action="store_true")
    parser.add_argument("--password-stdin", action="store_true")
    parser.add_argument("--server-exe", type=Path, required=True)
    parser.add_argument("--listen-a", required=True)
    parser.add_argument("--listen-b", required=True)
    parser.add_argument("--server-cert", type=Path, required=True)
    parser.add_argument("--server-cert-sha256", required=True)
    parser.add_argument("--encrypted-key", type=Path, required=True)
    parser.add_argument("--encrypted-key-sha256", required=True)
    parser.add_argument("--client-ca", type=Path, required=True)
    parser.add_argument("--client-ca-sha256", required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--signature", type=Path, required=True)
    parser.add_argument("--signer-public", type=Path, required=True)
    args = parser.parse_args()
    address_a, address_b = private_endpoint(args.listen_a, args.loopback_test), private_endpoint(args.listen_b, args.loopback_test)
    if address_a == address_b or (not args.loopback_test and int(address_a) >> 8 == int(address_b) >> 8):
        raise ValueError("Deux segments LAB_ONLY distincts requis")
    if not args.server_exe.is_file() or args.server_exe.is_symlink() or args.server_exe.name.lower() != "kvp-server-lab.exe":
        raise ValueError("Binaire serveur LAB_ONLY invalide")
    if os.environ.get("KVPN_LAB_REQUIRE_CLIENT_CRL") != "LAB_ONLY" or \
            not os.environ.get("KVPN_LAB_CLIENT_CRL") or \
            not Path(os.environ["KVPN_LAB_CLIENT_CRL"]).is_file():
        raise ValueError("CRL client obligatoire pour le Core")
    cert = pinned_file(args.server_cert, args.server_cert_sha256, 12288)
    ca = pinned_file(args.client_ca, args.client_ca_sha256, 12288)
    encrypted = pinned_file(args.encrypted_key, args.encrypted_key_sha256, 16384)
    if args.password_stdin:
        if sys.stdin.isatty():
            raise ValueError("Entrée redirigée requise pour --password-stdin")
        password = sys.stdin.buffer.readline(257).rstrip(b"\r\n")
        if len(password) > 256:
            raise ValueError("Mot de passe trop long")
    else:
        password = getpass.getpass("Mot de passe de la clé serveur LAB_ONLY : ").encode("utf-8")
    if not password:
        raise ValueError("Mot de passe absent")
    plain = decrypt_server_key(encrypted, password, cert, ca, [address_a, address_b], args.loopback_test)
    password = b""
    command = [str(args.server_exe), args.listen_a, str(args.server_cert), "-", str(args.client_ca),
               str(args.policy), str(args.signature), str(args.signer_public), "--second-listen", args.listen_b]
    with start_server(command, plain) as server:
        try:
            return server.wait()
        except KeyboardInterrupt:
            try:
                server.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
                return server.wait(timeout=10)
            except BaseException:
                if server.poll() is None:
                    server.terminate()
                server.wait(timeout=5)
                raise


if __name__ == "__main__":
    raise SystemExit(main())
