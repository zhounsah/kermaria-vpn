"""Verify an already signed LAB-OPENVPN MSI extraction, without installing it."""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import uuid
import xml.etree.ElementTree as ET


MARKER = "KERMARIA_LAB_OPENVPN_CANDIDATE"
SCOPE = "LAB_OPENVPN_ONLY_NOT_PUBLISHED"
ROOT = {"client": "INSTALLFOLDER", "server": "SERVERFOLDER"}
UPGRADE = {
    "client": "{D708401E-830A-47A6-B8F0-C0B74B3935B4}",
    "server": "{88A3FB49-BA45-49C7-BDC6-5C981CC22D6B}",
}
EXPLICIT = {
    "client": {
        "host/Kermaria.ServiceHost.exe": "HostExe",
        "service/Kermaria.Agent.exe": "ServiceExe",
        "updater/Kermaria.Update.Service.exe": "UpdateExe",
    },
    "server": {
        "api/Kermaria.ControlApi.exe": "ServerConsoleExe",
        "setup/Kermaria.Server.Setup.exe": "ServerSetupExe",
    },
}
REQUIRED = {
    "client": {"service/kvp-openvpn-client-worker.exe", "service/Kermaria.NativeVpn.dll",
               "service/Kermaria.NetworkAccess.dll", "service/Kermaria.ServiceProtocol.dll",
               "Kermaria.L3Active.Client.exe", "Kermaria.ServiceProtocol.dll"},
    "server": {"engine/kvp-server-production.exe", "native-gateway/Kermaria.NativeGateway.Host.exe",
               "native-gateway/Kermaria.NetworkAccess.dll", "api/Kermaria.NetworkAccess.dll",
               "manifest.json", "manifest.p7s"},
}
VENDOR_FILES = {"openvpn.exe", "openvpnserv.exe", "openvpnserv2.exe", "openvpn-gui.exe",
                "libpkcs11-helper-1.dll", "libcrypto-3-x64.dll", "libssl-3-x64.dll"}


def unredirected(path):
    for part in (path, *path.parents):
        if part.is_symlink() or part.is_junction():
            raise ValueError(f"Redirected path refused: {part.name}")
    return path


def sha(path):
    with unredirected(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest().upper()


def unique_json(fields):
    result = dict(fields)
    if len({key.casefold() for key, _ in fields}) != len(fields):
        raise ValueError("Duplicate JSON field")
    return result


def read_json(path):
    return json.loads(unredirected(path).read_text(encoding="utf-8-sig"), object_pairs_hook=unique_json)


def canonical(path):
    if not isinstance(path, str) or not path or "\\" in path:
        raise ValueError("Invalid MSI payload path")
    if any(part in ("", ".", "..") or part.endswith((".", " ")) or
           re.search(r'[<>:"|?*\x00-\x1f]', part) for part in path.split("/")):
        raise ValueError("Noncanonical MSI payload path")
    return path


def expected_files(entries):
    files = {}
    seen = set()
    for entry in entries:
        path, digest = canonical(entry["path"]), entry["sha256"]
        if path.casefold() in seen or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            raise ValueError("Duplicate payload path or invalid SHA-256")
        files[path] = digest.upper()
        seen.add(path.casefold())
    return files


def file_id(role, path):
    if path in EXPLICIT[role]:
        return EXPLICIT[role][path]
    if role == "server":
        return "F" + uuid.uuid5(uuid.NAMESPACE_URL, "kermaria-server-msi/" + path).hex
    return "I" + hashlib.sha256(("file/" + path).casefold().encode("utf-8")).hexdigest()[:30]


def installed_files(package, role):
    roots = package.findall(f".//{{*}}Directory[@Id='{ROOT[role]}']")
    if len(roots) != 1 or roots[0].get("Name") != role.capitalize():
        raise ValueError("Incorrect MSI product installation directory")
    mapping = {}
    seen = set()

    def walk(parent, directory):
        for node in parent:
            if node.tag.endswith("}Directory"):
                name = canonical(node.get("Name"))
                if "/" in name:
                    raise ValueError("Invalid MSI directory name")
                walk(node, directory / name)
            elif node.tag.endswith("}File"):
                name = canonical(node.get("Name"))
                identifier = node.get("Id")
                relative = (directory / name).as_posix()
                if "/" in name or identifier != file_id(role, relative) or identifier in mapping or relative.casefold() in seen:
                    raise ValueError("Missing or incorrect MSI ID/path association")
                if node.get("Source", "").replace("\\", "/") != "SourceDir/File/" + identifier:
                    raise ValueError("Unexpected extracted file source")
                mapping[identifier] = relative
                seen.add(relative.casefold())
            else:
                walk(node, directory)

    walk(roots[0], PurePosixPath())
    if len(package.findall(".//{*}File")) != len(mapping):
        raise ValueError("MSI file found outside the application root")
    return mapping


def verify_files(root, mapping, expected):
    payload = unredirected(root / "payload")
    extracted = unredirected(root / "msi-inspection" / "File")
    if set(mapping.values()) != set(expected) or {entry.name for entry in extracted.iterdir()} != set(mapping):
        raise ValueError("MSI extraction file inventory differs from the payload")
    for identifier, path in mapping.items():
        if sha(payload / path) != expected[path] or sha(extracted / identifier) != expected[path]:
            raise ValueError(f"MSI payload association mismatch: {path}")


def verify(role, root, version, commit):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected version or commit is invalid")
    root = unredirected(root.absolute())
    name = f"Kermaria-VPN-{role.capitalize()}-{version}-x64-LAB-OPENVPN.msi"
    if role == "client":
        meta = read_json(root / "manifest.json")
        if (meta["schema"] != 1 or meta["source_commit"] != commit or meta["product_version"] != version or
                meta["msi"] != name or meta["scope"] != SCOPE or meta["lab_only"] is not True or
                meta["openvpn_community_candidate"] is not True or meta["CandidateShippingState"] != "NO_GO" or
                meta["testsPerformed"] is not True):
            raise ValueError("Unexpected client OpenVPN build provenance")
        digest, expected = meta["msi_sha256"], expected_files(meta["files"])
    else:
        meta = read_json(root / "provenance.json")
        manifest_path = root / "payload" / "manifest.json"
        manifest = read_json(manifest_path)
        if (meta["file"] != name or meta["deliveryScope"] != SCOPE or meta["publicationPerformed"] is not False or
                meta["engineApiWebSetupAndHostCommit"] != commit or
                manifest["schema"] != "kermaria-server-production-candidate-v1" or
                manifest["scope"] != "PRODUCTION_TARGET_CANDIDATE" or manifest["productVersion"] != version or
                manifest["sourceCommit"] != commit or manifest["deployment"] != "NO_GO" or
                "openvpn" not in manifest["nativeGateway"]["protocols"] or
                manifest["nativeGateway"]["openVpnCommunityCandidate"]["worker"] != "engine/kvp-server-production.exe"):
            raise ValueError("Unexpected server OpenVPN build provenance")
        digest = meta["sha256"]
        expected = expected_files([*manifest["files"], {"path": "manifest.json", "sha256": meta["manifestSha256"]},
                                   {"path": "manifest.p7s", "sha256": meta["manifestSignatureSha256"]}])
    if digest.upper() != sha(root / name):
        raise ValueError("MSI hash differs from build provenance")
    if not (REQUIRED[role] | EXPLICIT[role].keys()) <= expected.keys():
        raise ValueError("An OpenVPN product dependency is missing from the package")
    for path in expected:
        file = PurePosixPath(path)
        if (file.name.casefold() in VENDOR_FILES or file.name.casefold().startswith("openvpn-provider") or
                file.suffix.casefold() in {".ovpn", ".inf", ".sys", ".cat", ".key", ".pfx", ".p12"}):
            raise ValueError("External OpenVPN dependency, private input or driver found in the payload")
    document = ET.parse(unredirected(root / "msi-inspection.wxs"))
    package = document.find("{*}Package")
    if (package is None or package.get("Name") != f"Kermaria VPN {role.capitalize()} OpenVPN LAB ONLY" or
            package.get("Version") != version or package.get("UpgradeCode", "").upper() != UPGRADE[role]):
        raise ValueError("Incorrect MSI product name, version or upgrade family")
    properties = [(item.get("Id"), item.get("Value")) for item in package.findall("{*}Property")]
    if (len(dict(properties)) != len(properties) or
            not {(MARKER, "1"), ("InstallationMode", "EMPTY"), ("VpnAdmissionDefault", "DENY")} <= set(properties)):
        raise ValueError("Missing or ambiguous OpenVPN recipe marker or installation default")
    mapping = installed_files(package, role)
    verify_files(root, mapping, expected)
    maintenance = f"{role.capitalize()}MsiMaintenance"
    if len(package.findall(f"{{*}}Binary[@Id='{maintenance}']")) != 1:
        raise ValueError("Unexpected MSI maintenance binary")
    maintenance_hash = sha(root / "msi-maintenance" / f"Kermaria.{role.capitalize()}.MsiMaintenance.exe")
    if sha(root / "msi-inspection" / "Binary" / maintenance) != maintenance_hash:
        raise ValueError("Extracted maintenance binary differs")
    return {"schema": "kermaria-openvpn-msi-extraction-v1", "role": role, "sourceCommit": commit, "version": version,
            "msiSha256": digest.upper(), "fileCount": len(mapping), "verdict": "MATCH", "maintenanceSha256": maintenance_hash,
            "nativeTestsPerformed": False,
            "mapping": [{"id": key, "path": path, "sha256": expected[path]} for key, path in sorted(mapping.items())]}


if __name__ == "__main__":
    role, directory, version, commit = sys.argv[1:]
    root = Path(directory)
    report = verify(role, root, version, commit)
    with (root / "extraction-verification.json").open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    print(f"PASS {role} LAB-OPENVPN: {report['fileCount']} MSI ID/path/SHA-256 associations")
