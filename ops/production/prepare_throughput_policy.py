"""Prépare deux politiques signées hors ligne, sans publication ni journal modifié."""

import argparse
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Champ JSON dupliqué")
        result[key] = value
    return result


def prepare(document, signature, public_key, seed, organization, hub, ports, quota, now):
    if len(public_key) != 32 or len(seed) != 32:
        raise ValueError("Format de clé Ed25519 invalide")
    Ed25519PublicKey.from_public_bytes(public_key).verify(signature, document)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    if key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != public_key:
        raise ValueError("Autorité de signature différente")
    policy = json.loads(document, object_pairs_hook=unique_object)
    if (policy.get("version") != 2 or policy.get("lab_only") is not False
            or policy.get("organization_id") != organization
            or not isinstance(policy.get("revision"), int) or isinstance(policy["revision"], bool)
            or not 0 < policy["revision"] < 2**64 - 2
            or not policy["issued_at"] <= now < policy["expires_at"]):
        raise ValueError("Politique active différente, expirée ou révision invalide")
    if not ports or len(set(ports)) != len(ports) or not 1 <= quota <= 65_536:
        raise ValueError("Ports ou quota invalides")
    selected = [b for b in policy["bindings"] if b["hub_id"] == hub and b["port_id"] in ports]
    if len(selected) != len(ports) or any(b["organization_id"] != organization for b in selected):
        raise ValueError("Association signée absente ou ambiguë")
    if any("max_unicast_frames_per_second" in b for b in policy["bindings"]):
        raise ValueError("Politique de départ déjà dotée de quotas ; révision opérateur requise")
    candidate = json.loads(document)
    candidate["revision"] += 1
    candidate["queue_capacity"] = 128
    for binding in candidate["bindings"]:
        if binding["hub_id"] == hub and binding["port_id"] in ports:
            binding["max_unicast_frames_per_second"] = quota
    rollback = json.loads(document)
    rollback["revision"] += 2
    # Les identités, ACL, dates et valeurs initiales sont conservées, y compris
    # la file d'origine du rollback. Aucun journal anti-rejeu n'est ouvert ici.
    result = {}
    for name, value in (("candidate", candidate), ("rollback", rollback)):
        body = json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()
        result[name] = (body, key.sign(body))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "signature", "public-key", "private-key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-policy-sha256", required=True)
    parser.add_argument("--organization", required=True)
    parser.add_argument("--hub", required=True)
    parser.add_argument("--ports", type=int, nargs="+", required=True)
    parser.add_argument("--quota", type=int, required=True)
    args = parser.parse_args()
    document = args.policy.read_bytes()
    if hashlib.sha256(document).hexdigest() != args.expected_policy_sha256.lower():
        raise ValueError("Politique de départ différente")
    if args.output.exists():
        raise ValueError("Sortie neuve requise")
    public_key = args.public_key.read_bytes()
    result = prepare(document, args.signature.read_bytes(), public_key, args.private_key.read_bytes(),
                     args.organization, args.hub, args.ports, args.quota, int(time.time()))
    args.output.mkdir(parents=True)
    for name, (body, signature) in result.items():
        directory = args.output / name
        directory.mkdir()
        (directory / "policy.json").write_bytes(body)
        (directory / "policy.sig").write_bytes(signature)
        (directory / "policy-public.bin").write_bytes(public_key)
    print(json.dumps({"scope": "SIGNED_OFFLINE_CANDIDATES_NOT_PUBLISHED", "quota": args.quota,
                      "queue_capacity": 128, "source_sha256": hashlib.sha256(document).hexdigest(),
                      "revisions": {name: json.loads(body)["revision"] for name, (body, _) in result.items()}}))


if __name__ == "__main__":
    main()
