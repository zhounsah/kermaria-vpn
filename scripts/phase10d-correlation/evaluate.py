#!/usr/bin/env python3
"""Évalue un relevé normalisé hors VM, sans déclarer une preuve réelle."""
import argparse
import datetime as dt
import json
import re
import sys

STAGES = (
    ("windows_tx", "source"),
    ("tx_pull", "source"),
    ("quic_write", "source"),
    ("relay", "relay"),
    ("peer_quic_read", "destination"),
    ("rx_push", "destination"),
    ("ndis_indication", "destination"),
    ("windows_rx", "destination"),
)
HASH = re.compile(r"^[0-9a-fA-F]{64}$")
IDENT = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def identity(value):
    return isinstance(value, str) and IDENT.fullmatch(value) is not None


def evaluate(document):
    errors = []
    missing = []
    if not isinstance(document, dict) or document.get("schema") != "kvp.phase10d.correlation.v1":
        raise ValueError("schéma absent ou inconnu")
    records = document.get("events")
    if not isinstance(records, list) or len(records) > 10000:
        raise ValueError("events doit être une liste de 10000 éléments au maximum")
    if not identity(document.get("run_id")):
        errors.append("run_id invalide")
    expected = dict(STAGES)
    by_stage = {}
    tuples = {}
    timestamps = {}
    for record in records:
        if not isinstance(record, dict):
            errors.append("événement invalide")
            continue
        stage = record.get("stage")
        if not isinstance(stage, str) or stage not in expected:
            errors.append("étape inconnue")
            continue
        if stage in by_stage:
            errors.append(f"étape dupliquée: {stage}")
            continue
        by_stage[stage] = record
        if record.get("role") != expected[stage]:
            errors.append(f"rôle incorrect: {stage}")
        for field in ("host", "session", "epoch", "organization", "hub", "evidence_ref"):
            if not identity(record.get(field)):
                errors.append(f"{stage}: {field} invalide")
        if record.get("kind") not in ("real", "synthetic"):
            errors.append(f"{stage}: kind invalide")
        if not isinstance(record.get("sha256"), str) or not HASH.fullmatch(record["sha256"]):
            errors.append(f"{stage}: sha256 invalide")
        if type(record.get("bytes")) is not int or not 60 <= record["bytes"] <= 1514:
            errors.append(f"{stage}: longueur invalide")
        if type(record.get("port")) is not int or not 1 <= record["port"] <= 4294967295:
            errors.append(f"{stage}: port invalide")
        if type(record.get("vlan")) is not int or not 1 <= record["vlan"] <= 4094:
            errors.append(f"{stage}: vlan invalide")
        timestamp = record.get("timestamp")
        try:
            if not isinstance(timestamp, str):
                raise ValueError()
            parsed = dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.utcoffset() is None:
                raise ValueError()
            timestamps[stage] = parsed
        except ValueError:
            errors.append(f"{stage}: horodatage invalide")
        role = expected[stage]
        local = tuple(record.get(k) for k in ("host", "session", "epoch", "port", "vlan"))
        if role in tuples and tuples[role] != local:
            errors.append(f"{stage}: identité locale incohérente")
        tuples[role] = local

    missing = [stage for stage, _ in STAGES if stage not in by_stage]
    for field in ("sha256", "bytes", "organization", "hub"):
        values = {str(record.get(field)).upper() if field == "sha256" else str(record.get(field)) for record in by_stage.values()}
        if len(values) > 1:
            errors.append(f"valeurs {field} incohérentes")
    # Ne comparer les horloges que dans un même rôle/hôte, jamais entre machines.
    previous = {}
    for stage, role in STAGES:
        if stage in timestamps:
            current = timestamps[stage]
            if role in previous and current < previous[role]:
                errors.append(f"{stage}: ordre local incohérent")
            previous[role] = current
    synthetic = any(record.get("kind") == "synthetic" for record in by_stage.values())
    return {
        "result": "NON PROUVÉ",
        "structure": "complète à examiner" if not missing and not errors else "incomplète ou incohérente",
        "synthetic_present": synthetic,
        "missing_stages": missing,
        "errors": errors,
        "notice": "Les champs et références déclarés ne prouvent ni authenticité, ni livraison, ni sécurité ; examen indépendant requis.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", help="relevé JSON normalisé")
    args = parser.parse_args()
    try:
        with open(args.input, encoding="utf-8") as file:
            result = evaluate(json.load(file))
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(json.dumps({"result": "NON PROUVÉ", "error": str(error)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 2


if __name__ == "__main__":
    sys.exit(main())
