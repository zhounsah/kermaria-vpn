"""Fixture for the LAB-OPENVPN extraction checker. No MSI authoring or execution."""

import importlib.util
import json
from pathlib import Path, PurePosixPath
import sys
import uuid
import xml.etree.ElementTree as ET


checker_file = Path(__file__).resolve().parents[1] / "Test-OpenVpnMsiExtraction.py"
spec = importlib.util.spec_from_file_location("openvpn_extraction", checker_file)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
NS = "http://wixtoolset.org/schemas/v4/wxs"
ET.register_namespace("", NS)
COMMIT = "e" * 40
VERSION = "1.0.0"


def element(parent, name, **attrs):
    return ET.SubElement(parent, f"{{{NS}}}{name}", attrs)


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return checker.sha(path)


def json_file(path, value):
    return write(path, json.dumps(value).encode("utf-8"))


def fixture(base, role):
    file_name = f"Kermaria-VPN-{role.capitalize()}-{VERSION}-x64-LAB-OPENVPN.msi"
    msi_hash = write(base / file_name, b"fixture only, never a Windows Installer database")
    paths = (checker.REQUIRED[role] | checker.EXPLICIT[role].keys()) - {"manifest.json", "manifest.p7s"}
    files = [{"path": name, "sha256": write(base / "payload" / name, name.encode())} for name in sorted(paths)]
    if role == "client":
        json_file(base / "manifest.json", dict(schema=1, source_commit=COMMIT, product_version=VERSION, msi=file_name,
                  scope=checker.SCOPE, lab_only=True, openvpn_community_candidate=True, CandidateShippingState="NO_GO",
                  testsPerformed=True, files=files, msi_sha256=msi_hash))
    else:
        manifest_hash = json_file(base / "payload/manifest.json", dict(schema="kermaria-server-production-candidate-v1",
                                  scope="PRODUCTION_TARGET_CANDIDATE", productVersion=VERSION, sourceCommit=COMMIT,
                                  deployment="NO_GO", files=files, nativeGateway={"protocols": ["openvpn"],
                                  "openVpnCommunityCandidate": {"worker": "engine/kvp-server-production.exe"}}))
        cms_hash = write(base / "payload/manifest.p7s", b"fixture manifest signature bytes")
        json_file(base / "provenance.json", dict(file=file_name, sha256=msi_hash, deliveryScope=checker.SCOPE,
                  engineApiWebSetupAndHostCommit=COMMIT,
                  publicationPerformed=False, manifestSha256=manifest_hash, manifestSignatureSha256=cms_hash))
        paths |= {"manifest.json", "manifest.p7s"}
    wix = ET.Element(f"{{{NS}}}Wix")
    package = element(wix, "Package", Name=f"Kermaria VPN {role.capitalize()} OpenVPN LAB ONLY",
                      Version=VERSION, UpgradeCode=checker.UPGRADE[role])
    marker = element(package, "Property", Id=checker.MARKER, Value="1")
    element(package, "Property", Id="InstallationMode", Value="EMPTY")
    element(package, "Property", Id="VpnAdmissionDefault", Value="DENY")
    maintenance = f"{role.capitalize()}MsiMaintenance"
    element(package, "Binary", Id=maintenance)
    write(base / "msi-maintenance" / f"Kermaria.{role.capitalize()}.MsiMaintenance.exe", b"maintenance")
    write(base / "msi-inspection/Binary" / maintenance, b"maintenance")
    directories = {(): element(package, "Directory", Id=checker.ROOT[role], Name=role.capitalize())}
    for path in sorted(paths):
        relative = PurePosixPath(path)
        parts = ()
        for parent in relative.parts[:-1]:
            next_parts = (*parts, parent)
            if next_parts not in directories:
                directories[next_parts] = element(directories[parts], "Directory", Name=parent)
            parts = next_parts
        identifier = checker.file_id(role, path)
        component = element(directories[parts], "Component")
        element(component, "File", Id=identifier, Name=relative.name, Source=f"SourceDir/File/{identifier}")
        write(base / "msi-inspection/File" / identifier, (base / "payload" / path).read_bytes())
    return ET.ElementTree(wix), marker, len(paths)


def refuse(role, base, expected_reason):
    try:
        checker.verify(role, base, VERSION, COMMIT)
    except ValueError as error:
        if expected_reason not in str(error):
            raise
    else:
        raise AssertionError(f"Incorrect recipe evidence accepted for {role}")


if __name__ == "__main__":
    root = Path(sys.argv[1]) / uuid.uuid4().hex
    for role in checker.ROOT:
        base = root / role
        tree, marker, count = fixture(base, role)
        xml = base / "msi-inspection.wxs"
        tree.write(xml, encoding="utf-8")
        assert checker.verify(role, base, VERSION, COMMIT)["fileCount"] == count
        marker.set("Value", "0")
        tree.write(xml, encoding="utf-8")
        refuse(role, base, "recipe marker")
        marker.set("Value", "1")
        tree.write(xml, encoding="utf-8")
        maintenance = base / "msi-inspection/Binary" / f"{role.capitalize()}MsiMaintenance"
        write(maintenance, b"other binary")
        refuse(role, base, "maintenance binary differs")
        write(maintenance, b"maintenance")
        file = sorted((base / "msi-inspection/File").iterdir())[0]
        write(file, b"altered CAB file")
        refuse(role, base, "payload association mismatch")
        print(f"PASS {role}: mapping and refusals for marker, maintenance and extracted content")
