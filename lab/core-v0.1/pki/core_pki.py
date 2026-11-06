#!/usr/bin/env python3
"""Fixtures publiques LAB_ONLY ; clés privées éphémères en mémoire seulement."""
import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def encoded(data):
    return base64.b64encode(data).decode("ascii")


def decoded(data):
    return base64.b64decode(data, validate=True)


def identifier(value):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value, flags=re.ASCII):
        raise ValueError("identifiant invalide")
    return value


def generate(org, hub):
    identifier(org)
    identifier(hub)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kermaria Core LAB_ONLY CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
          .sign(ca_key, hashes.SHA256()))
    ca_der = ca.public_bytes(serialization.Encoding.DER)
    certs = {}
    for name, usage in (("server", ExtendedKeyUsageOID.SERVER_AUTH),
                        ("client-a", ExtendedKeyUsageOID.CLIENT_AUTH),
                        ("client-b", ExtendedKeyUsageOID.CLIENT_AUTH)):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
                   .add_extension(x509.ExtendedKeyUsage([usage]), False))
        if name == "server":
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        certs[name] = builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    bindings = [{"certificate_der": list(certs[name]), "organization_id": org, "hub_id": hub,
                 "port_id": n, "vlan_id": 10, "source_mac": [2, 0, 0, 0, 0, n]}
                for n, name in ((1, "client-a"), (2, "client-b"))]
    policy = {"version": 2, "lab_only": True, "organization_id": org, "revision": 1,
              "issued_at": int(now.timestamp()) - 1, "expires_at": int(now.timestamp()) + 3600,
              "revoked_subjects": [], "max_sessions": 2, "queue_capacity": 16,
              "bindings": bindings, "rules": [
                  {"organization_id": org, "hub_id": hub, "from_port": 1, "to_port": 2},
                  {"organization_id": org, "hub_id": hub, "from_port": 2, "to_port": 1}]}
    document = json.dumps(policy, separators=(",", ":"), ensure_ascii=True).encode()
    signer = ed25519.Ed25519PrivateKey.generate()
    objects = {"ca.der": ca_der, **{name + ".der": der for name, der in certs.items()},
               "policy.json": document, "policy.sig": signer.sign(document),
               "policy-public.bin": signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)}
    return {"format": "KERMARIA_CORE_V0_1_PUBLIC_FIXTURE_1", "scope": "LAB_ONLY",
            "objects": {name: {"sha256": hashlib.sha256(data).hexdigest(), "base64": encoded(data)}
                        for name, data in objects.items()}}


def no_duplicates(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("clé JSON répétée")
        result[k] = v
    return result


def verify(manifest):
    if set(manifest) != {"format", "scope", "objects"} or manifest["format"] != "KERMARIA_CORE_V0_1_PUBLIC_FIXTURE_1" or manifest["scope"] != "LAB_ONLY":
        raise ValueError("format ou périmètre invalide")
    names = {"ca.der", "server.der", "client-a.der", "client-b.der", "policy.json", "policy.sig", "policy-public.bin"}
    if set(manifest["objects"]) != names:
        raise ValueError("liste d'objets invalide")
    objects = {}
    for name, item in manifest["objects"].items():
        if set(item) != {"sha256", "base64"}:
            raise ValueError("objet invalide")
        data = decoded(item["base64"])
        if hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise ValueError("empreinte incorrecte : " + name)
        objects[name] = data
    ed25519.Ed25519PublicKey.from_public_bytes(objects["policy-public.bin"]).verify(objects["policy.sig"], objects["policy.json"])
    policy = json.loads(objects["policy.json"], object_pairs_hook=no_duplicates)
    org = identifier(policy["organization_id"])
    now = int(datetime.now(timezone.utc).timestamp())
    if policy["version"] != 2 or policy["lab_only"] is not True or policy["revision"] != 1 or not policy["issued_at"] <= now < policy["expires_at"] or policy["expires_at"] - policy["issued_at"] > 3601:
        raise ValueError("politique hors périmètre ou expirée")
    if policy["revoked_subjects"] != [] or policy["max_sessions"] != 2 or policy["queue_capacity"] != 16 or len(policy["bindings"]) != 2:
        raise ValueError("politique fixture invalide")
    ca = x509.load_der_x509_certificate(objects["ca.der"])
    if ca.issuer != ca.subject or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("autorité invalide")
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, ec.ECDSA(ca.signature_hash_algorithm))
    current = datetime.now(timezone.utc)
    for name in ("ca", "server", "client-a", "client-b"):
        cert = x509.load_der_x509_certificate(objects[name + ".der"])
        if not cert.not_valid_before_utc <= current < cert.not_valid_after_utc:
            raise ValueError("certificat hors validité")
        if name == "ca":
            continue
        if cert.issuer != ca.subject or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError("émetteur ou contraintes invalides")
        ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
        expected = ExtendedKeyUsageOID.SERVER_AUTH if name == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
        if list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) != [expected]:
            raise ValueError("usage certificat invalide")
        if name == "server" and cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) != ["localhost"]:
            raise ValueError("nom serveur invalide")
    hub = identifier(policy["bindings"][0]["hub_id"])
    for n, name in ((1, "client-a"), (2, "client-b")):
        expected = {"certificate_der": list(objects[name + ".der"]), "organization_id": org, "hub_id": hub,
                    "port_id": n, "vlan_id": 10, "source_mac": [2, 0, 0, 0, 0, n]}
        if policy["bindings"][n-1] != expected:
            raise ValueError("association invalide")
    if policy["rules"] != [{"organization_id": org, "hub_id": hub, "from_port": a, "to_port": b} for a, b in ((1, 2), (2, 1))]:
        raise ValueError("règles invalides")
    if set(policy) != {"version", "lab_only", "organization_id", "revision", "issued_at", "expires_at", "revoked_subjects", "max_sessions", "queue_capacity", "bindings", "rules"}:
        raise ValueError("champs de politique inattendus")


def main():
    parser = argparse.ArgumentParser(description="Fixtures publiques Kermaria Core V0.1 LAB_ONLY")
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--scope", required=True, choices=["LAB_ONLY"])
    gen.add_argument("--organization", required=True)
    gen.add_argument("--hub", required=True)
    gen.add_argument("--output", required=True, type=Path)
    check = sub.add_parser("verify")
    check.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "generate":
            manifest = generate(args.organization, args.hub)
            verify(manifest)
            with args.output.open("x", encoding="utf-8", newline="\n") as out:
                json.dump(manifest, out, indent=2, sort_keys=True)
                out.write("\n")
            print("Fixture publique LAB_ONLY créée :", args.output)
        else:
            if args.manifest.stat().st_size > 1000000:
                raise ValueError("manifeste trop volumineux")
            with args.manifest.open(encoding="utf-8") as source:
                manifest = json.load(source, object_pairs_hook=no_duplicates)
            verify(manifest)
            print("Fixture LAB_ONLY cohérente ; authenticité de l'émetteur non établie.")
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, OSError, InvalidSignature) as exc:
        print("Refus :", str(exc) or "signature invalide", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
