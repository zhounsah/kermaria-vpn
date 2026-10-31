"""Génère un inventaire indicatif Cargo et npm, sans conclusion juridique."""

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
        "# Inventaire indicatif des dépendances et licences",
        "",
        "Généré depuis `Cargo.lock`, les métadonnées Cargo et `server/web/package-lock.json` par "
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
    npm_lock = ROOT / "server" / "web" / "package-lock.json"
    if npm_lock.exists():
        npm_packages = json.loads(npm_lock.read_text(encoding="utf-8"))["packages"]
        npm_root = npm_packages[""]
        npm_direct = set(npm_root.get("dependencies", {})) | set(
            npm_root.get("devDependencies", {})
        )
        external = sorted(
            ((path, value) for path, value in npm_packages.items() if path),
            key=lambda item: item[0].lower(),
        )
        lines.extend(
            [
                "",
                "## Dépendances npm de la console Web",
                "",
                f"Entrées externes du lockfile : **{len(external)}** ; "
                f"dépendances directes : **{len(npm_direct)}**. "
                "Les dépendances de développement sont incluses.",
                "",
                "| Paquet (chemin npm) | Version | Lien | Licence déclarée |",
                "|---|---:|---|---|",
            ]
        )
        for path, package in external:
            name = path.removeprefix("node_modules/").replace("|", "\\|")
            license_id = (package.get("license") or "NON DÉCLARÉE").replace(
                "|", "\\|"
            )
            category = "directe" if name in npm_direct else "transitive"
            lines.append(f"| {name} | {package['version']} | {category} | {license_id} |")
    lines.extend(
        [
            "",
            "À compléter avant commercialisation : fichiers de licence et notices, "
            "dépendances du runtime .NET et composants Windows/WDK, "
            "SBOM versionné, analyse de compatibilité avec la licence choisie "
            "pour Kermaria VPN et veille des vulnérabilités.",
            "",
        ]
    )
    OUTPUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(packages)} dépendances Cargo inventoriées dans {OUTPUT}")


if __name__ == "__main__":
    main()
