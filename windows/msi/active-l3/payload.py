"""Generate deterministic WiX components for the Kermaria VPN publish directory."""
import hashlib
import pathlib
import sys
import xml.etree.ElementTree as ET

source = pathlib.Path(sys.argv[1]).resolve()
destination = pathlib.Path(sys.argv[2]).resolve()
if not source.is_dir() or not (source / "Kermaria.L3Active.Client.exe").is_file():
    raise SystemExit("Active WPF publish directory is missing")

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
seen = set()
for file in sorted(source.rglob("*")):
    if not file.is_file() or file.relative_to(source).as_posix().casefold() in ("service/kermaria.agent.exe", "updater/kermaria.update.service.exe", "host/kermaria.servicehost.exe"):
        continue
    relative = pathlib.PurePosixPath(file.relative_to(source).as_posix())
    key = str(relative).casefold()
    if key in seen:
        raise SystemExit(f"Windows path collision: {relative}")
    seen.add(key)
    parent = pathlib.PurePosixPath(".")
    for part in relative.parts[:-1]:
        child = parent / part
        if child not in directories:
            directories[child] = ET.SubElement(directories[parent], tag("Directory"), Id=ident("dir/" + str(child)), Name=part)
        parent = child
    component = ET.SubElement(group, tag("Component"), Id=ident("component/" + str(relative)), Directory="INSTALLFOLDER" if parent == pathlib.PurePosixPath(".") else directories[parent].get("Id"), Guid="*")
    ET.SubElement(component, tag("File"), Id=ident("file/" + str(relative)), Source=str(file), KeyPath="yes")
ET.ElementTree(wix).write(destination, encoding="utf-8", xml_declaration=True)
