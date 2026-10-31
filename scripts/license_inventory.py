"""Génère un inventaire indicatif des licences Cargo, sans conclusion juridique."""

import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "docs" / "DEPENDANCES_LICENCES.md"


def main() -> None:
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    metadata = json.loads(result.stdout)
    workspace = set(metadata["workspace_members"])
    direct = {
        dependency["pkg"]
        for node in metadata["resolve"]["nodes"]
        if node["id"] in workspace
        for dependency in node["deps"]
        if dependency["pkg"] not in workspace
    }
    packages = sorted(
        (p for p in metadata["packages"] if p["id"] not in workspace),
        key=lambda p: (p["name"].lower(), p["version"]),
    )
    lines = [
        "# Inventaire indicatif des dépendances Rust et licences",
        "",
        "Généré depuis `Cargo.lock` et les métadonnées Cargo par "
        "`python scripts/license_inventory.py`. Ce relevé contient les expressions "
        "déclarées par les paquets ; il ne vérifie ni leur exactitude, ni les notices, "
        "les licences des artefacts binaires ou les obligations de redistribution. "
        "Une revue humaine et juridique reste obligatoire avant distribution.",
        "",
        f"Paquets externes résolus : **{len(packages)}** ; dépendances directes : "
        f"**{len(direct)}**. Les dépendances de test et de build sont incluses.",
        "",
        "| Paquet | Version | Lien | Licence déclarée |",
        "|---|---:|---|---|",
    ]
    for package in packages:
        name = package["name"].replace("|", "\\|")
        license_id = (package.get("license") or "NON DÉCLARÉE").replace("|", "\\|")
        category = "directe" if package["id"] in direct else "transitive"
        lines.append(f"| {name} | {package['version']} | {category} | {license_id} |")
    lines.extend(
        [
            "",
            "À compléter avant commercialisation : inventaire des dépendances "
            "non Rust, fichiers de licence et notices, composants Windows/WDK, "
            "SBOM versionné, analyse de compatibilité avec la licence choisie "
            "pour Kermaria VPN et veille des vulnérabilités.",
            "",
        ]
    )
    OUTPUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(packages)} dépendances externes inventoriées dans {OUTPUT}")


if __name__ == "__main__":
    main()
