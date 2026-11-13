#!/usr/bin/env python3
"""Émetteur hors ligne LAB_ONLY : entrées autorisées, secrets locaux chiffrés."""
import argparse
import base64
import getpass
import hashlib
import ipaddress
import json
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, SignatureAlgorithmOID

from core_pki import no_duplicates


def now_utc():
    return datetime.now(timezone.utc).replace(microsecond=0)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("empreinte SHA-256 invalide")
    return value.lower()


def read(path, limit=65536):
    with Path(path).open("rb") as f:
        data = f.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("fichier absent, vide ou trop volumineux")
    return data


def output(path, data):
    with Path(path).open("xb") as f:
        f.write(data)


def ident(value, dots=False):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}" if dots else r"[A-Za-z0-9_-]{1,64}", value, re.ASCII):
        raise ValueError("identifiant invalide")
    return value


def public_bytes(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_secret(path, password):
    path = Path(path)
    resolved = path.resolve(strict=True)
    if path.is_symlink() or any((parent / ".git").exists() for parent in [resolved.parent, *resolved.parents]):
        raise ValueError("clé secrète interdite dans un dépôt Git ou via un lien")
    data = read(resolved)
    if not data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") or not password:
        raise ValueError("clé PKCS#8 chiffrée et mot de passe requis")
    return serialization.load_pem_private_key(data, password=password)


def secret_password(stdin=False):
    if not stdin:
        return getpass.getpass("Mot de passe de la clé locale : ").encode()
    if sys.stdin.isatty():
        raise ValueError("entrée standard redirigée requise pour le secret")
    password = sys.stdin.buffer.readline(257)
    if not password.endswith(b"\n") or len(password) > 257:
        raise ValueError("secret standard absent ou trop long")
    password = password[:-1].removesuffix(b"\r")
    if not 40 <= len(password) <= 256 or b"\x00" in password:
        raise ValueError("secret standard invalide")
    return password


def ca_check(cert, key, expected, now):
    der = cert.public_bytes(serialization.Encoding.DER)
    if digest(der) != pin(expected) or cert.subject != cert.issuer:
        raise ValueError("CA différente de l'empreinte autorisée ou non racine")
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("clé CA EC P-256 requise")
    if public_bytes(key.public_key()) != public_bytes(cert.public_key()):
        raise ValueError("clé CA et certificat différents")
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError("CA hors validité")
    if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("certificat CA requis")
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    if not usage.key_cert_sign or not usage.crl_sign:
        raise ValueError("usages de CA ou CRL absents")
    cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))


def lab_crl_url(url):
    if not isinstance(url, str) or not re.fullmatch(r"http://[a-z0-9.]+(?::[0-9]{1,5})?/[A-Za-z0-9._~/-]+", url, re.ASCII):
        raise ValueError("URL CRL LAB_ONLY invalide")
    parts = urlsplit(url)
    if not parts.hostname or (parts.port is not None and not 1 <= parts.port <= 65535):
        raise ValueError("URL CRL LAB_ONLY invalide")
    try:
        permitted = ipaddress.ip_address(parts.hostname) in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        permitted = parts.hostname == "localhost"
    if not permitted:
        raise ValueError("URL CRL hors adresses LAB_ONLY")
    return url


def lab_crl_urls(urls):
    if isinstance(urls, str):
        urls = [urls]
    if not isinstance(urls, list) or not 1 <= len(urls) <= 2:
        raise ValueError("une ou deux URL CRL LAB_ONLY distinctes requises")
    result = [lab_crl_url(url) for url in urls]
    identities = [(parts.hostname, parts.port or 80, parts.path) for parts in map(urlsplit, result)]
    if len(set(identities)) != len(identities):
        raise ValueError("une ou deux URL CRL LAB_ONLY distinctes requises")
    return result


def verify_crl(crl, ca, now):
    if crl.issuer != ca.subject or not crl.last_update_utc <= now < crl.next_update_utc:
        raise ValueError("CRL invalide ou expirée")
    if crl.next_update_utc > ca.not_valid_after_utc:
        raise ValueError("CRL au-delà de la validité CA")
    ca.public_key().verify(crl.signature, crl.tbs_certlist_bytes, ec.ECDSA(crl.signature_hash_algorithm))
    crl.extensions.get_extension_for_class(x509.CRLNumber)


def make_crl(ca, key, old, serials, now):
    old_revoked = {}
    number = 1
    if old is not None:
        verify_crl(old, ca, now)
        old_revoked = {entry.serial_number: entry for entry in old}
        number = old.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number + 1
    for serial in serials:
        if not isinstance(serial, int) or serial <= 0 or serial.bit_length() > 159:
            raise ValueError("numéro de certificat invalide")
        if serial not in old_revoked:
            old_revoked[serial] = x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now).build()
    expiry = min(now + timedelta(hours=12), ca.not_valid_after_utc)
    if expiry <= now + timedelta(minutes=5):
        raise ValueError("CA trop proche de son expiration")
    builder = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now - timedelta(minutes=1))
               .next_update(expiry).add_extension(x509.CRLNumber(number), False))
    for serial in sorted(old_revoked):
        builder = builder.add_revoked_certificate(old_revoked[serial])
    return builder.sign(key, hashes.SHA256())


def issue(csr_bytes, expected_csr, org, profile, ca, key, expected_ca, crl, url, hours, now):
    ca_check(ca, key, expected_ca, now)
    verify_crl(crl, ca, now)
    if digest(csr_bytes) != pin(expected_csr):
        raise ValueError("CSR différent de celui autorisé")
    if not re.fullmatch(rb"-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*", csr_bytes):
        raise ValueError("un seul CSR PEM public est requis")
    csr = x509.load_pem_x509_csr(csr_bytes)
    if not csr.is_signature_valid or csr.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("signature CSR invalide ou algorithme inattendu")
    public = csr.public_key()
    if not isinstance(public, rsa.RSAPublicKey) or public.key_size != 3072:
        raise ValueError("clé CSR RSA 3072 requise")
    org, profile = ident(org, True), ident(profile, True)
    attributes = list(csr.subject)
    if len(attributes) != 2 or {a.oid for a in attributes} != {NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME}:
        raise ValueError("sujet CSR invalide")
    if csr.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value != org or csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != profile:
        raise ValueError("sujet CSR non autorisé")
    extensions = list(csr.extensions)
    if len(extensions) != 1 or extensions[0].oid != x509.ExtensionOID.EXTENDED_KEY_USAGE or list(extensions[0].value) != [ExtendedKeyUsageOID.CLIENT_AUTH]:
        raise ValueError("extensions CSR inattendues")
    urls = lab_crl_urls(url)
    if not 1 <= hours <= 24:
        raise ValueError("durée client comprise entre 1 et 24 heures requise")
    expiry = min(now + timedelta(hours=hours), ca.not_valid_after_utc)
    if expiry < now + timedelta(minutes=30):
        raise ValueError("CA trop proche de son expiration")
    serial = x509.random_serial_number()
    if crl.get_revoked_certificate_by_serial_number(serial) is not None:
        raise ValueError("collision de numéro de certificat")
    cert = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca.subject).public_key(public)
            .serial_number(serial).not_valid_before(max(now - timedelta(minutes=1), ca.not_valid_before_utc)).not_valid_after(expiry)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(u) for u in urls], relative_name=None, reasons=None, crl_issuer=None)]), False)
            .sign(key, hashes.SHA256()))
    return cert


def issue_server(csr_bytes, expected_csr, server_name, server_ips, ca, key, expected_ca, crl, url, hours, now):
    ca_check(ca, key, expected_ca, now)
    verify_crl(crl, ca, now)
    if digest(csr_bytes) != pin(expected_csr) or not re.fullmatch(
            rb"-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE REQUEST-----\s*", csr_bytes):
        raise ValueError("CSR serveur public différent ou non canonique")
    if not isinstance(server_name, str) or not re.fullmatch(r"[a-z0-9.-]{1,52}\.lab\.invalid", server_name, re.ASCII) or ".." in server_name or server_name.startswith("-"):
        raise ValueError("nom serveur LAB_ONLY invalide")
    if not isinstance(server_ips, list) or not 1 <= len(server_ips) <= 2 or len(set(server_ips)) != len(server_ips):
        raise ValueError("une ou deux IP serveur distinctes requises")
    addresses = [ipaddress.ip_address(value) for value in server_ips]
    if any(not isinstance(addr, ipaddress.IPv4Address) or addr not in ipaddress.ip_network("198.18.0.0/15") for addr in addresses):
        raise ValueError("IP serveur hors underlay LAB_ONLY")
    urls = lab_crl_urls(url)
    if not 1 <= hours <= 24:
        raise ValueError("durée serveur comprise entre 1 et 24 heures requise")
    csr = x509.load_pem_x509_csr(csr_bytes)
    if not csr.is_signature_valid or csr.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("signature CSR serveur invalide")
    public = csr.public_key()
    if not isinstance(public, rsa.RSAPublicKey) or public.key_size != 3072:
        raise ValueError("clé serveur RSA 3072 requise")
    attributes = list(csr.subject)
    if len(attributes) != 1 or attributes[0].oid != NameOID.COMMON_NAME or attributes[0].value != server_name:
        raise ValueError("sujet serveur différent du nom autorisé")
    extensions = list(csr.extensions)
    if {ext.oid for ext in extensions} != {x509.ExtensionOID.EXTENDED_KEY_USAGE, x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME} or len(extensions) != 2:
        raise ValueError("extensions CSR serveur inattendues")
    eku = csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if list(eku) != [ExtendedKeyUsageOID.SERVER_AUTH] or san.get_values_for_type(x509.DNSName) != [server_name] or san.get_values_for_type(x509.IPAddress) != addresses or len(san) != len(addresses) + 1:
        raise ValueError("EKU ou SAN serveur non autorisé")
    expiry = min(now + timedelta(hours=hours), ca.not_valid_after_utc)
    if expiry < now + timedelta(minutes=30):
        raise ValueError("CA trop proche de son expiration")
    serial = x509.random_serial_number()
    if crl.get_revoked_certificate_by_serial_number(serial) is not None:
        raise ValueError("collision de numéro de certificat")
    return (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca.subject).public_key(public)
            .serial_number(serial).not_valid_before(max(now - timedelta(minutes=1), ca.not_valid_before_utc)).not_valid_after(expiry)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(server_name),
                *[x509.IPAddress(addr) for addr in addresses]]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
                full_name=[x509.UniformResourceIdentifier(u) for u in urls], relative_name=None, reasons=None, crl_issuer=None)]), False)
            .sign(key, hashes.SHA256()))


def validate_updater_csr(csr_bytes, expected_csr, role, identity):
    """Vérifie uniquement le CSR public, sans CA ni émission."""
    if digest(csr_bytes) != pin(expected_csr):
        raise ValueError("CSR différent de celui autorisé")
    if csr_bytes.startswith(b"-----BEGIN"):
        match = re.fullmatch(rb"-----BEGIN (CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST)-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END \1-----(?:\r?\n)?", csr_bytes)
        if not match:
            raise ValueError("un seul CSR PEM requis")
        der = base64.b64decode(re.sub(rb"[\r\n]", b"", match.group(2)), validate=True)
    else:
        der = csr_bytes
    csr = x509.load_der_x509_csr(der)
    if csr.public_bytes(serialization.Encoding.DER) != der or not csr.is_signature_valid or csr.signature_algorithm_oid != SignatureAlgorithmOID.ECDSA_WITH_SHA256:
        raise ValueError("CSR DER ou signature invalide")
    public = csr.public_key()
    if not isinstance(public, ec.EllipticCurvePublicKey) or not isinstance(public.curve, ec.SECP256R1):
        raise ValueError("clé CSR P-256 requise")
    if role == 'client':
        if not isinstance(identity, str) or not identity.startswith('urn:kermaria:update:LAB_ONLY:org-lab:'):
            raise ValueError("identité updater non autorisée")
        suffix = identity.removeprefix('urn:kermaria:update:LAB_ONLY:org-lab:')
        if str(uuid.UUID(suffix)) != suffix:
            raise ValueError("UUID canonique requis")
        subject = 'Kermaria Update LAB_ONLY'
        san = x509.UniformResourceIdentifier(identity)
        usage = ExtendedKeyUsageOID.CLIENT_AUTH
    elif role == 'server':
        if not isinstance(identity, str) or not re.fullmatch(r'[A-Za-z0-9_. -]{1,64}', identity, re.ASCII) or identity != identity.strip():
            raise ValueError("CN serveur invalide")
        subject = identity
        san = x509.IPAddress(ipaddress.ip_address('198.18.30.1'))
        usage = ExtendedKeyUsageOID.SERVER_AUTH
    else:
        raise ValueError("rôle updater invalide")
    attributes = list(csr.subject)
    if len(attributes) != 1 or attributes[0].oid != NameOID.COMMON_NAME or attributes[0].value != subject:
        raise ValueError("sujet CSR non autorisé")
    extensions = list(csr.extensions)
    base = {x509.ExtensionOID.EXTENDED_KEY_USAGE, x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME}
    windows = {x509.ExtensionOID.KEY_USAGE, x509.ExtensionOID.SUBJECT_KEY_IDENTIFIER}
    oids = {extension.oid for extension in extensions}
    if not (oids == base or (role == "server" and oids == base | windows)):
        raise ValueError("extensions CSR inattendues")
    if any(extension.critical for extension in extensions if extension.oid in base):
        raise ValueError("SAN et EKU doivent être non critiques")
    if list(csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) != [usage] or list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) != [san]:
        raise ValueError("EKU ou SAN non autorisé")
    if oids == base | windows:
        ku = csr.extensions.get_extension_for_class(x509.KeyUsage)
        expected_ku = x509.KeyUsage(True, False, False, False, False, False, False, False, False)
        ski = csr.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        if not ku.critical or ku.value != expected_ku or ski.critical or ski.value != x509.SubjectKeyIdentifier.from_public_key(public):
            raise ValueError("KU ou SKI non autorisé")
    return csr, san, usage


def updater_identity(a):
    if a.role == "client" and a.organization == "org-lab" and a.client_id and a.server_cn is None:
        return f"urn:kermaria:update:LAB_ONLY:{a.organization}:{a.client_id}"
    if a.role == "server" and a.server_cn and a.organization is None and a.client_id is None:
        return a.server_cn
    raise ValueError("identité et rôle updater incompatibles")


def issue_updater(csr_bytes, expected_csr, role, identity, ca, key, expected_ca, crl, url, hours, now):
    ca_check(ca, key, expected_ca, now)
    verify_crl(crl, ca, now)
    csr, san, usage = validate_updater_csr(csr_bytes, expected_csr, role, identity)
    public = csr.public_key()
    urls = lab_crl_urls(url)
    if type(hours) is not int or not 1 <= hours <= 24:
        raise ValueError("durée comprise entre 1 et 24 heures requise")
    expiry = min(now + timedelta(hours=hours), ca.not_valid_after_utc)
    if expiry < now + timedelta(minutes=30):
        raise ValueError("CA trop proche de son expiration")
    serial = x509.random_serial_number()
    if crl.get_revoked_certificate_by_serial_number(serial) is not None:
        raise ValueError("collision de numéro")
    return (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(ca.subject).public_key(public)
            .serial_number(serial).not_valid_before(max(now - timedelta(minutes=1), ca.not_valid_before_utc)).not_valid_after(expiry)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.ExtendedKeyUsage([usage]), False)
            .add_extension(x509.SubjectAlternativeName([san]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), False)
            .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier(u) for u in urls], relative_name=None, reasons=None, crl_issuer=None)]), False)
            .sign(key, hashes.SHA256()))


def verify_policy(document, signature, public, expected):
    if len(public) != 32 or digest(public) != pin(expected):
        raise ValueError("signataire Ed25519 non épinglé")
    ed25519.Ed25519PublicKey.from_public_bytes(public).verify(signature, document)
    return json.loads(document, object_pairs_hook=no_duplicates)


def validate_policy(policy, now):
    keys = {"version", "lab_only", "organization_id", "revision", "issued_at", "expires_at", "revoked_subjects", "max_sessions", "queue_capacity", "bindings", "rules"}
    if not isinstance(policy, dict) or set(policy) != keys or policy["version"] != 2 or policy["lab_only"] is not True:
        raise ValueError("politique v2 LAB_ONLY sans routeur requise")
    org = ident(policy["organization_id"])
    for field in ("revision", "issued_at", "expires_at", "max_sessions", "queue_capacity"):
        if type(policy[field]) is not int:
            raise ValueError("entier de politique invalide")
    if not (1 <= policy["revision"] <= 2**64-1 and policy["issued_at"] <= now < policy["expires_at"] <= 2**64-1 and policy["expires_at"] - policy["issued_at"] <= 86400 and 1 <= policy["max_sessions"] <= 256 and 1 <= policy["queue_capacity"] <= 128):
        raise ValueError("révision, dates ou quotas invalides")
    revoked = policy["revoked_subjects"]
    if not isinstance(revoked, list) or len(revoked) > 256 or any(not isinstance(h, str) or not re.fullmatch(r"[0-9a-f]{64}", h) for h in revoked) or len(set(revoked)) != len(revoked):
        raise ValueError("révocations invalides")
    bindings = policy["bindings"]
    if not isinstance(bindings, list) or not 1 <= len(bindings) <= 256:
        raise ValueError("bindings invalides")
    ports, identities, macs = {}, set(), set()
    for b in bindings:
        if not isinstance(b, dict) or set(b) != {"certificate_der", "organization_id", "hub_id", "port_id", "vlan_id", "source_mac"} or b["organization_id"] != org:
            raise ValueError("binding invalide")
        hub = ident(b["hub_id"])
        port, vlan, mac, data = b["port_id"], b["vlan_id"], b["source_mac"], b["certificate_der"]
        if type(port) is not int or not 1 <= port <= 2**32-1 or type(vlan) is not int or not 1 <= vlan <= 4094 or not isinstance(mac, list) or len(mac) != 6 or any(type(v) is not int or not 0 <= v <= 255 for v in mac) or mac == [0]*6 or mac[0] & 1:
            raise ValueError("port, VLAN ou MAC invalide")
        if not isinstance(data, list) or not 1 <= len(data) <= 8192 or any(type(v) is not int or not 0 <= v <= 255 for v in data):
            raise ValueError("certificat de binding invalide")
        cert = bytes(data)
        parsed = x509.load_der_x509_certificate(cert)
        if parsed.public_bytes(serialization.Encoding.DER) != cert:
            raise ValueError("certificat DER non canonique")
        if digest(cert) not in revoked:
            current = datetime.fromtimestamp(now, timezone.utc)
            if not parsed.not_valid_before_utc <= current < parsed.not_valid_after_utc:
                raise ValueError("certificat de binding expiré ou pas encore valide")
            if parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or ExtendedKeyUsageOID.CLIENT_AUTH not in parsed.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
                raise ValueError("certificat de binding non destiné au client")
        if (hub, port) in ports or (hub, cert) in identities or (hub, vlan, tuple(mac)) in macs:
            raise ValueError("collision de binding")
        ports[hub, port] = vlan
        identities.add((hub, cert))
        macs.add((hub, vlan, tuple(mac)))
    rules = policy["rules"]
    if not isinstance(rules, list) or len(rules) > 4096:
        raise ValueError("règles invalides")
    seen = set()
    for r in rules:
        if not isinstance(r, dict) or set(r) != {"organization_id", "hub_id", "from_port", "to_port"} or r["organization_id"] != org:
            raise ValueError("règle invalide")
        hub, src, dst = r["hub_id"], r["from_port"], r["to_port"]
        if type(src) is not int or type(dst) is not int or src == dst or (hub, src) not in ports or (hub, dst) not in ports or ports[hub, src] != ports[hub, dst] or (hub, src, dst) in seen:
            raise ValueError("règle non autorisée")
        seen.add((hub, src, dst))


def sign_policy(document, approved_hash, key, signer_pin, previous, now):
    if not 0 < len(document) <= 1_048_576:
        raise ValueError("taille de politique invalide")
    if digest(document) != pin(approved_hash):
        raise ValueError("politique différente de celle autorisée")
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ValueError("clé Ed25519 requise")
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if digest(public) != pin(signer_pin):
        raise ValueError("signataire Ed25519 différent du pin")
    policy = json.loads(document, object_pairs_hook=no_duplicates)
    validate_policy(policy, now)
    if previous is not None:
        old = verify_policy(*previous, signer_pin)
        if old["organization_id"] != policy["organization_id"] or type(old["revision"]) is not int or old["revision"] >= policy["revision"] or not set(old["revoked_subjects"]).issubset(policy["revoked_subjects"]):
            raise ValueError("régression de révision, organisation ou révocations")
    elif policy["revision"] != 1:
        raise ValueError("première révision attendue : 1")
    return key.sign(document), public


def main():
    p = argparse.ArgumentParser(description="Émission et signature LAB_ONLY sous contrôle opérateur")
    p.add_argument("--scope", required=True, choices=["LAB_ONLY"])
    p.add_argument("--password-stdin", action="store_true", help="lire un secret chiffrant depuis stdin redirigé, jamais depuis les arguments")
    sub = p.add_subparsers(dest="command", required=True)
    for command in ("issue", "issue-server", "issue-updater", "crl"):
        c = sub.add_parser(command)
        for option in ("ca-cert", "ca-key", "ca-sha256", "output"):
            c.add_argument("--" + option, required=True)
        if command == "issue":
            for option in ("csr", "csr-sha256", "organization", "profile", "crl"):
                c.add_argument("--" + option, required=True)
            c.add_argument("--crl-url", action="append", required=True)
            c.add_argument("--hours", type=int, default=8)
        elif command == "issue-server":
            for option in ("csr", "csr-sha256", "server-name", "crl"):
                c.add_argument("--" + option, required=True)
            c.add_argument("--crl-url", action="append", required=True)
            c.add_argument("--server-ip", action="append", required=True)
            c.add_argument("--hours", type=int, default=8)
        elif command == "issue-updater":
            for option in ("csr", "csr-sha256", "role", "crl"):
                c.add_argument("--" + option, required=True)
            c.add_argument("--organization")
            c.add_argument("--client-id")
            c.add_argument("--server-cn")
            c.add_argument("--crl-url", action="append", required=True)
            c.add_argument("--hours", type=int, default=8)
        else:
            group = c.add_mutually_exclusive_group(required=True)
            group.add_argument("--previous-crl")
            group.add_argument("--initial", action="store_true")
            c.add_argument("--revoke-cert", action="append", default=[])
    check = sub.add_parser("validate-updater", help="valider un CSR public sans émettre")
    for option in ("csr", "csr-sha256", "role"):
        check.add_argument("--" + option, required=True)
    check.add_argument("--organization")
    check.add_argument("--client-id")
    check.add_argument("--server-cn")
    s = sub.add_parser("sign-policy")
    for option in ("document", "document-sha256", "key", "signer-sha256", "output-signature", "output-public"):
        s.add_argument("--" + option, required=True)
    group = s.add_mutually_exclusive_group(required=True)
    group.add_argument("--previous-dir")
    group.add_argument("--initial", action="store_true")
    v = sub.add_parser("verify-policy")
    for option in ("document", "signature", "public", "signer-sha256"):
        v.add_argument("--" + option, required=True)
    prep = sub.add_parser("prepare-policy")
    for option in ("certificate", "organization", "hub", "mac", "output"):
        prep.add_argument("--" + option, required=True)
    prep.add_argument("--port", type=int, required=True)
    prep.add_argument("--vlan", type=int, required=True)
    prep.add_argument("--hours", type=int, default=8)
    prep.add_argument("--second-certificate")
    prep.add_argument("--second-port", type=int)
    prep.add_argument("--second-mac")
    rev = sub.add_parser("prepare-revocation")
    for option in ("previous-dir", "signer-sha256", "certificate", "output"):
        rev.add_argument("--" + option, required=True)
    rev.add_argument("--hours", type=int, default=8)
    a = p.parse_args()
    try:
        now = now_utc()
        if a.command == "validate-updater":
            csr_bytes = read(a.csr)
            validate_updater_csr(csr_bytes, a.csr_sha256, a.role, updater_identity(a))
            print("CSR updater valide ; aucune émission. SHA-256 octets d'entrée :", digest(csr_bytes))
        elif a.command in ("issue", "issue-server", "issue-updater", "crl"):
            ca = x509.load_der_x509_certificate(read(a.ca_cert))
            key = load_secret(a.ca_key, secret_password(a.password_stdin))
            ca_check(ca, key, a.ca_sha256, now)
            if a.command in ("issue", "issue-server", "issue-updater"):
                if a.command == "issue":
                    cert = issue(read(a.csr), a.csr_sha256, a.organization, a.profile, ca, key, a.ca_sha256,
                                 x509.load_der_x509_crl(read(a.crl)), a.crl_url, a.hours, now)
                elif a.command == "issue-server":
                    cert = issue_server(read(a.csr), a.csr_sha256, a.server_name, a.server_ip, ca, key, a.ca_sha256,
                                        x509.load_der_x509_crl(read(a.crl)), a.crl_url, a.hours, now)
                else:
                    cert = issue_updater(read(a.csr), a.csr_sha256, a.role, updater_identity(a), ca, key, a.ca_sha256,
                                         x509.load_der_x509_crl(read(a.crl)), a.crl_url, a.hours, now)
                data = cert.public_bytes(serialization.Encoding.DER)
                output(a.output, data)
                print("Certificat DER public SHA-256 :", digest(data), "série :", format(cert.serial_number, "x"))
            else:
                old = x509.load_der_x509_crl(read(a.previous_crl)) if a.previous_crl else None
                serials = []
                for path in a.revoke_cert:
                    cert = x509.load_der_x509_certificate(read(path))
                    if cert.issuer != ca.subject:
                        raise ValueError("certificat à révoquer d'un autre émetteur")
                    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
                    serials.append(cert.serial_number)
                crl = make_crl(ca, key, old, serials, now)
                data = crl.public_bytes(serialization.Encoding.DER)
                output(a.output, data)
                print("CRL DER publique SHA-256 :", digest(data))
        elif a.command == "prepare-policy":
            org, hub = ident(a.organization), ident(a.hub)
            if not re.fullmatch(r"[0-9a-fA-F]{12}", a.mac) or not 1 <= a.hours <= 24:
                raise ValueError("MAC ou durée invalide")
            cert = read(a.certificate, 8192)
            start = int(now.timestamp())
            policy = {"version": 2, "lab_only": True, "organization_id": org, "revision": 1,
                      "issued_at": start, "expires_at": start + 3600*a.hours, "revoked_subjects": [],
                      "max_sessions": 1, "queue_capacity": 16, "bindings": [
                          {"certificate_der": list(cert), "organization_id": org, "hub_id": hub,
                           "port_id": a.port, "vlan_id": a.vlan, "source_mac": list(bytes.fromhex(a.mac))}], "rules": []}
            second = (a.second_certificate, a.second_port, a.second_mac)
            if any(v is not None for v in second):
                if any(v is None for v in second) or not re.fullmatch(r"[0-9a-fA-F]{12}", a.second_mac):
                    raise ValueError("second certificat, port et MAC requis ensemble")
                policy["bindings"].append({"certificate_der": list(read(a.second_certificate, 8192)),
                    "organization_id": org, "hub_id": hub, "port_id": a.second_port,
                    "vlan_id": a.vlan, "source_mac": list(bytes.fromhex(a.second_mac))})
                policy["max_sessions"] = 2
                policy["rules"] = [{"organization_id": org, "hub_id": hub, "from_port": source, "to_port": dest}
                                   for source, dest in ((a.port, a.second_port), (a.second_port, a.port))]
            validate_policy(policy, start)
            document = json.dumps(policy, separators=(",", ":"), ensure_ascii=True).encode()
            output(a.output, document)
            print("Politique proposée SHA-256 :", digest(document))
        elif a.command == "prepare-revocation":
            if not 1 <= a.hours <= 24:
                raise ValueError("durée invalide")
            base = Path(a.previous_dir)
            policy = verify_policy(read(base / "policy.json", 1_048_576), read(base / "policy.sig"), read(base / "policy-public.bin"), a.signer_sha256)
            cert_hash = digest(read(a.certificate, 8192))
            if not any(digest(bytes(b["certificate_der"])) == cert_hash for b in policy["bindings"]):
                raise ValueError("certificat absent de la politique précédente")
            if cert_hash in policy["revoked_subjects"]:
                raise ValueError("certificat déjà révoqué")
            policy["revision"] += 1
            policy["issued_at"] = int(now.timestamp())
            policy["expires_at"] = int(now.timestamp()) + 3600*a.hours
            policy["revoked_subjects"].append(cert_hash)
            validate_policy(policy, int(now.timestamp()))
            document = json.dumps(policy, separators=(",", ":"), ensure_ascii=True).encode()
            output(a.output, document)
            print("Révocation proposée SHA-256 :", digest(document))
        elif a.command == "sign-policy":
            document = read(a.document, 1_048_576)
            key = load_secret(a.key, secret_password(a.password_stdin))
            previous = None
            if a.previous_dir:
                base = Path(a.previous_dir)
                previous = (read(base / "policy.json", 1_048_576), read(base / "policy.sig"), read(base / "policy-public.bin"))
            signature, public = sign_policy(document, a.document_sha256, key, a.signer_sha256, previous, int(now.timestamp()))
            output(a.output_public, public)
            output(a.output_signature, signature)
            print("Signature publique créée ; clé Ed25519 SHA-256 :", digest(public))
        else:
            document = read(a.document, 1_048_576)
            policy = verify_policy(document, read(a.signature), read(a.public), a.signer_sha256)
            validate_policy(policy, int(now.timestamp()))
            print("Politique cohérente et signature vérifiée avec le pin fourni.")
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound) as exc:
        print("Refus :", str(exc) or "signature invalide", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
