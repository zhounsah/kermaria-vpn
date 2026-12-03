"""Verify LAB server MSI extraction by exact harvested file ID and payload path."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import uuid
import xml.etree.ElementTree as ET

EXPLICIT = {"ServerConsoleExe": ("api/Kermaria.ControlApi.exe", "SERVERAPIFOLDER"),
            "ServerSetupExe": ("setup/Kermaria.Server.Setup.exe", "SERVERSETUPFOLDER")}
DIRECTORY_REFS = {"SERVERFOLDER": "", "SERVERAPIFOLDER": "api", "SERVERSETUPFOLDER": "setup"}


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest().upper()


def no_redirect(path: Path) -> None:
    for node in (path.absolute(), *path.absolute().parents):
        if node.is_symlink() or node.is_junction():
            raise ValueError("Redirected path refused")


def relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ValueError("Invalid payload path")
    p = PurePosixPath(value)
    if p.is_absolute() or any(part in ("", ".", "..") or part.endswith((".", " ")) or
                              any(ord(char) < 32 or char in '<>"|?*' for char in part)
                              for part in value.split("/")) or p.as_posix() != value:
        raise ValueError("Noncanonical payload path")
    return value


def verify(base: Path, expected_commit: str, manifest_hash: str, signature_hash: str,
           expected_version: str = "1.0.55", package_name: str = "Package.SSL-LAB.wxs") -> dict:
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", expected_version) or package_name not in ("Package.SSL-LAB.wxs", "Package.wxs"):
        raise ValueError("Invalid expected verification contract")
    if not re.fullmatch(r"[0-9a-f]{40}", expected_commit) or not all(re.fullmatch(r"[A-Fa-f0-9]{64}", x) for x in (manifest_hash, signature_hash)):
        raise ValueError("Invalid expected commit or hash")
    no_redirect(base)
    base = base.resolve(strict=True)
    payload = base / "payload"
    extraction = base / "msi-inspection" / "File"
    for path in (payload, extraction, base / "Payload.wxs", base / package_name, base / "msi-inspection.wxs"):
        no_redirect(path)
    manifest_path = payload / "manifest.json"
    signature_path = payload / "manifest.p7s"
    for path in (manifest_path, signature_path): no_redirect(path)
    if sha(manifest_path) != manifest_hash.upper() or sha(signature_path) != signature_hash.upper():
        raise ValueError("Payload manifest hash mismatch")
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key.casefold() in {item.casefold() for item in result}: raise ValueError("Duplicate JSON key")
            result[key] = value
        return result
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_object)
    if (manifest.get("schema") != "kermaria-server-production-candidate-v1" or
            manifest.get("scope") != "PRODUCTION_TARGET_CANDIDATE" or manifest.get("version") != "1.0.0" or
            manifest.get("productVersion") != expected_version or manifest.get("sourceCommit") != expected_commit or
            manifest.get("deployment") != "NO_GO" or not isinstance(manifest.get("files"), list)):
        raise ValueError("Unexpected runtime manifest")
    expected: dict[str, str] = {}
    paths_case = set()
    def add_expected(path, digest):
        path = relative_path(path)
        if path.casefold() in paths_case or not isinstance(digest, str) or not re.fullmatch(r"[A-Fa-f0-9]{64}", digest):
            raise ValueError("Duplicate path or invalid manifest digest")
        paths_case.add(path.casefold()); expected[path] = digest.upper()
    for entry in manifest["files"]:
        if not isinstance(entry, dict): raise ValueError("Invalid manifest entry")
        add_expected(entry.get("path"), entry.get("sha256"))
    add_expected("manifest.json", manifest_hash)
    add_expected("manifest.p7s", signature_hash)
    mapping: dict[str, str] = {}
    seen_ids, seen_paths = set(), set()
    def add(identifier, relative):
        relative = relative_path(relative)
        if not identifier or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", identifier): raise ValueError("Invalid MSI ID")
        if identifier.casefold() in seen_ids or relative.casefold() in seen_paths: raise ValueError("Duplicate MSI ID or path")
        seen_ids.add(identifier.casefold()); seen_paths.add(relative.casefold()); mapping[identifier] = relative
    def harvest(node, directory=None):
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "DirectoryRef":
            if node.attrib.get("Id") not in DIRECTORY_REFS: raise ValueError("Unknown harvested directory root")
            directory = DIRECTORY_REFS[node.attrib["Id"]]
        elif tag == "Directory":
            name = node.attrib.get("Name", "")
            if directory is None or relative_path(name) != name or "/" in name: raise ValueError("Invalid harvested directory")
            directory = "/".join(filter(None, (directory, name)))
        elif tag == "Component" and "Directory" in node.attrib:
            raise ValueError("Unexpected harvested component directory override")
        elif tag == "File":
            if directory is None: raise ValueError("Unscoped harvested file")
            source = Path(node.attrib["Source"])
            if not source.is_absolute(): raise ValueError("Harvest source must be absolute")
            no_redirect(source)
            relative = source.relative_to(payload).as_posix()
            parent = PurePosixPath(relative).parent.as_posix()
            if ("" if parent == "." else parent) != directory or node.attrib.get("Name", source.name) != source.name:
                raise ValueError("Harvested MSI directory differs from payload path")
            if node.attrib.get("Id", "").casefold() in seen_ids or relative.casefold() in seen_paths:
                raise ValueError("Duplicate MSI ID or path")
            if node.attrib.get("Id") != "F" + uuid.uuid5(uuid.NAMESPACE_URL, "kermaria-server-msi/" + relative).hex:
                raise ValueError("Harvested MSI ID does not match payload path")
            add(node.attrib["Id"], relative)
        for child in node: harvest(child, directory)
    harvest(ET.parse(base / "Payload.wxs").getroot())
    explicit = {}
    def package_files(node, component_directory=None):
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "Component": component_directory = node.attrib.get("Directory")
        if tag == "File":
            source = node.attrib.get("Source", "")
            prefix = "$(var.PayloadDir)\\"
            if not source.startswith(prefix): raise ValueError("Unknown explicit MSI source")
            relative = source[len(prefix):].replace("\\", "/")
            identifier = node.attrib.get("Id", "")
            if EXPLICIT.get(identifier) != (relative, component_directory) or node.attrib.get("Name", PurePosixPath(relative).name) != PurePosixPath(relative).name:
                raise ValueError("Unexpected explicit MSI file or directory")
            add(identifier, relative); explicit[identifier] = (relative, component_directory)
        for child in node: package_files(child, component_directory)
    package_files(ET.parse(base / package_name).getroot())
    if explicit != EXPLICIT or set(mapping.values()) != set(expected): raise ValueError("MSI mapping differs from manifest")
    inspected_root = ET.parse(base / "msi-inspection.wxs").getroot()
    install = [node for node in inspected_root.iter() if node.tag.rsplit("}", 1)[-1] == "Directory" and node.get("Id") == "SERVERFOLDER"]
    if len(install) != 1: raise ValueError("MSI install root missing or ambiguous")
    inspected: dict[str, str] = {}; inspected_ids, inspected_paths = set(), set()
    def inspect_tree(node, directory=""):
        for child in node:
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "Directory":
                name = relative_path(child.attrib.get("Name", ""))
                if "/" in name: raise ValueError("Invalid MSI installed directory name")
                inspect_tree(child, "/".join(filter(None, (directory, name))))
            elif tag == "File":
                identifier = child.attrib.get("Id", "")
                name = relative_path(child.attrib.get("Name", ""))
                if "/" in name or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", identifier): raise ValueError("Invalid MSI installed file")
                if child.attrib.get("Source", "").replace("\\", "/") != "SourceDir/File/" + identifier:
                    raise ValueError("MSI extracted source does not match file ID")
                relative = "/".join(filter(None, (directory, name)))
                if identifier.casefold() in inspected_ids or relative.casefold() in inspected_paths: raise ValueError("Duplicate installed MSI ID or path")
                inspected_ids.add(identifier.casefold()); inspected_paths.add(relative.casefold()); inspected[identifier] = relative
            else:
                inspect_tree(child, directory)
    inspect_tree(install[0])
    if sum(node.tag.rsplit("}", 1)[-1] == "File" for node in inspected_root.iter()) != len(inspected) or inspected != mapping:
        raise ValueError("MSI installed ID/path mapping differs")
    extracted = list(extraction.iterdir())
    for path in extracted:
        no_redirect(path)
        if not path.is_file(): raise ValueError("Unexpected extraction entry")
    actual = {path.name for path in extracted}
    if len(actual) != len(extracted) or set(mapping) != actual: raise ValueError("Extracted MSI IDs differ")
    for identifier, relative in mapping.items():
        source = payload.joinpath(*PurePosixPath(relative).parts)
        no_redirect(source)
        if sha(source) != expected[relative] or sha(extraction / identifier) != expected[relative]:
            raise ValueError("MSI payload association mismatch: " + relative)
    rows = [{"id": identifier, "path": relative, "sha256": expected[relative]} for identifier, relative in sorted(mapping.items())]
    return {"schema":"kermaria-ssl-server-msi-map-v1", "sourceCommit":expected_commit, "mapping":rows,
            "payloadCount":len(manifest["files"]), "manifestFiles":2, "extractedCount":len(actual),
            "installedPathMapping":"MATCH", "verdict":"MATCH"}


if __name__ == "__main__":
    if len(sys.argv) != 6: raise SystemExit("Expected WORK COMMIT MANIFEST_SHA256 SIGNATURE_SHA256 OUTPUT")
    result = verify(Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4])
    with Path(sys.argv[5]).open("x", encoding="utf-8", newline="\n") as output:
        json.dump(result, output, ensure_ascii=False, indent=2); output.write("\n")
    print(f"PASS server MSI: {result['extractedCount']} unique ID/path/hash associations")
