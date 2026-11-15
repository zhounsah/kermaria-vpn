"""Generate deterministic WiX components for the Kermaria VPN publish directory."""
import hashlib
import os
import stat
import pathlib
import sys
import uuid
import xml.etree.ElementTree as ET

source = pathlib.Path(os.path.abspath(sys.argv[1]))
destination = pathlib.Path(os.path.abspath(sys.argv[2]))

# Check names and metadata only: never open potentially sensitive file content.
SENSITIVE_EXTENSIONS = {".pfx", ".p12", ".key", ".pem", ".p8", ".jks", ".keystore", ".kdbx"}
SENSITIVE_NAMES = {"credentials", "credentials.json", "credentials.xml", "credentials.yaml", "credentials.yml", "credentials.ini", "credentials.txt", "credential.json", "secrets.json", "secrets.xml", ".env", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
EXCLUDED = {"service/kermaria.agent.exe", "updater/kermaria.update.service.exe", "host/kermaria.servicehost.exe"}


def reject_reparse(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400):
        raise SystemExit(f"Symlink or reparse point refused: {path}")
    return info


def preflight():
    try:
        # Check the source and each parent before resolving or walking it.
        for path in reversed((source, *source.parents)):
            reject_reparse(path)
        if not source.is_dir():
            raise SystemExit("Active WPF publish directory is missing")
        seen = {}
        files = []

        def visit(directory):
            with os.scandir(directory) as entries:
                for entry in sorted(entries, key=lambda e: e.name):
                    path = pathlib.Path(entry.path)
                    info = reject_reparse(path)
                    relative = pathlib.PurePosixPath(path.relative_to(source).as_posix())
                    key = "/".join(part.rstrip(" .").casefold() for part in relative.parts)
                    if key in seen:
                        raise SystemExit(f"Windows path collision: {seen[key]} and {relative}")
                    seen[key] = relative
                    name = entry.name.casefold()
                    if stat.S_ISDIR(info.st_mode):
                        visit(path)
                    elif stat.S_ISREG(info.st_mode):
                        if (path.suffix.casefold() in SENSITIVE_EXTENSIONS or name in SENSITIVE_NAMES
                                or name.startswith(".env.") or name.startswith("credentials.")):
                            raise SystemExit(f"Sensitive file name refused: {relative}")
                        files.append(path)
                    else:
                        raise SystemExit(f"Non-regular entry refused: {relative}")

        visit(source)
        if not (source / "Kermaria.L3Active.Client.exe").is_file():
            raise SystemExit("Active WPF publish directory is missing")
        return sorted(files)
    except OSError as exc:
        raise SystemExit(f"Payload preflight failed: {exc}") from exc


files = preflight()

namespace = "http://wixtoolset.org/schemas/v4/wxs"
ET.register_namespace("", namespace)
def tag(name):
    return f"{{{namespace}}}{name}"
def ident(value):
    return "I" + hashlib.sha256(value.casefold().encode("utf-8")).hexdigest()[:30]

wix = ET.Element(tag("Wix"))
fragment = ET.SubElement(wix, tag("Fragment"))
group = ET.SubElement(fragment, tag("ComponentGroup"), Id="Payload")
root = ET.SubElement(fragment, tag("DirectoryRef"), Id="INSTALLFOLDER")
directories = {pathlib.PurePosixPath("."): root}
updater_dir = ET.SubElement(fragment, tag("DirectoryRef"), Id="UPDATERDIR")
directories[pathlib.PurePosixPath("updater")] = updater_dir
service_dir = ET.SubElement(fragment, tag("DirectoryRef"), Id="SERVICEDIR")
directories[pathlib.PurePosixPath("service")] = service_dir
host_dir = ET.SubElement(fragment, tag("DirectoryRef"), Id="HOSTDIR")
directories[pathlib.PurePosixPath("host")] = host_dir
for file in files:
    if file.relative_to(source).as_posix().casefold() in EXCLUDED:
        continue
    relative = pathlib.PurePosixPath(file.relative_to(source).as_posix())
    parent = pathlib.PurePosixPath(".")
    for part in relative.parts[:-1]:
        child = parent / part
        child_key = pathlib.PurePosixPath(str(child).casefold())
        parent_key = pathlib.PurePosixPath(str(parent).casefold())
        if child_key not in directories:
            directories[child_key] = ET.SubElement(directories[parent_key], tag("Directory"), Id=ident("dir/" + str(child)), Name=part)
        parent = child
    component = ET.SubElement(group, tag("Component"), Id=ident("component/" + str(relative)), Directory="INSTALLFOLDER" if parent == pathlib.PurePosixPath(".") else directories[pathlib.PurePosixPath(str(parent).casefold())].get("Id"), Guid=str(uuid.uuid5(uuid.UUID("d708401e-830a-47a6-b8f0-c0b74b3935b4"), "payload/" + str(relative).casefold())).upper())
    ET.SubElement(component, tag("File"), Id=ident("file/" + str(relative)), Source=str(file), KeyPath="yes")
ET.ElementTree(wix).write(destination, encoding="utf-8", xml_declaration=True)
