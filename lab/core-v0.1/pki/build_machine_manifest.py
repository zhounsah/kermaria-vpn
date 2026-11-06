"""Assemble a public LAB_ONLY machine manifest v2; never handles private keys."""

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


SETTING_KEYS = frozenset({"LOCAL_IP", "REMOTE_IP", "REMOTE_PORT", "LUID", "INSTANCE_ID", "MAC",
                          "ORGANIZATION", "HUB", "PORT", "VLAN", "SERVER_NAME"})
PROFILE_KEYS = frozenset({"Id", "DisplayName", "AuthorizedSids", "Settings",
                          "ClientCertificateDerPath", "ClientCertificateSha256"})


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Champ JSON dupliqué : {key}")
        result[key] = value
    return result


def certificate(path, expected):
    if not isinstance(path, str) or not isinstance(expected, str) or len(expected) != 64:
        raise ValueError("Chemin ou empreinte de certificat invalide")
    raw = Path(path).read_bytes()
    if len(raw) > 12288 or hashlib.sha256(raw).hexdigest().upper() != expected.upper():
        raise ValueError("Empreinte de certificat différente")
    parsed = x509.load_der_x509_certificate(raw)
    if parsed.public_bytes(serialization.Encoding.DER) != raw:
        raise ValueError("Certificat DER non canonique")
    return raw, parsed


def build(source, ca_path, ca_sha256):
    if set(source) != {"Version", "Revision", "Organization", "Profiles"} or source["Version"] != 2 or \
            type(source["Revision"]) is not int or source["Revision"] <= 0 or \
            not isinstance(source["Organization"], str) or not source["Organization"] or \
            not isinstance(source["Profiles"], list) or not 1 <= len(source["Profiles"]) <= 8:
        raise ValueError("Demande de manifeste v2 invalide")
    ca_raw, ca = certificate(ca_path, ca_sha256)
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or \
            not isinstance(ca.public_key(), ec.EllipticCurvePublicKey):
        raise ValueError("CA LAB_ONLY EC invalide")
    profiles = []
    seen = set()
    for entry in source["Profiles"]:
        if not isinstance(entry, dict) or set(entry) != PROFILE_KEYS or \
                not isinstance(entry["Settings"], dict) or set(entry["Settings"]) != SETTING_KEYS or \
                not all(isinstance(value, str) for value in entry["Settings"].values()) or \
                not isinstance(entry["Id"], str) or entry["Id"] in seen:
            raise ValueError("Entrée de profil invalide")
        seen.add(entry["Id"])
        if entry["Settings"]["ORGANIZATION"] != source["Organization"]:
            raise ValueError("Organisation de profil différente")
        client_raw, client = certificate(entry["ClientCertificateDerPath"], entry["ClientCertificateSha256"])
        if client.issuer != ca.subject or \
                client.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value != entry["Id"] or \
                client.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value != source["Organization"] or \
                ExtendedKeyUsageOID.CLIENT_AUTH not in client.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError("Identité du certificat client différente")
        try:
            ca.public_key().verify(client.signature, client.tbs_certificate_bytes,
                                   ec.ECDSA(client.signature_hash_algorithm))
        except InvalidSignature as error:
            raise ValueError("Signature du certificat client invalide") from error
        settings = dict(entry["Settings"])
        settings["ROOT_SHA256"] = hashlib.sha256(ca_raw).hexdigest().upper()
        settings["CLIENT_SHA256"] = hashlib.sha256(client_raw).hexdigest().upper()
        profiles.append({"Id": entry["Id"], "DisplayName": entry["DisplayName"],
                         "AuthorizedSids": entry["AuthorizedSids"], "Settings": settings,
                         "CertificateDerBase64": base64.b64encode(client_raw).decode("ascii"),
                         "CaDerBase64": base64.b64encode(ca_raw).decode("ascii")})
    return {"Version": 2, "Revision": source["Revision"], "Organization": source["Organization"],
            "Profiles": profiles}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--ca-der", type=Path, required=True)
    parser.add_argument("--ca-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.source.stat().st_size > 65536:
        raise ValueError("Demande trop volumineuse")
    source = json.loads(args.source.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)
    result = build(source, str(args.ca_der), args.ca_sha256)
    data = (json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(data) > 65536:
        raise ValueError("Manifeste trop volumineux")
    with args.output.open("xb") as output:
        output.write(data)
    print(json.dumps({"scope": "LAB_ONLY", "manifest_sha256": hashlib.sha256(data).hexdigest().upper(),
                      "profiles": [entry["Id"] for entry in result["Profiles"]]}))


if __name__ == "__main__":
    main()
