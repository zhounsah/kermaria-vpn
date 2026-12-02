"""Compare extracted LAB MSI File IDs to the signed build manifest; read-only."""
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

if len(sys.argv) != 2:
    raise SystemExit("Expected an explicit retained LAB build output directory")
base = Path(sys.argv[1]).resolve(strict=True)
payload = base / "payload"
extraction = base / "msi-inspection" / "File"
manifest = json.loads((base / "manifest.json").read_text(encoding="utf-8-sig"))
if manifest.get("scope") != "LAB_ONLY_NOT_PUBLISHED" or manifest.get("product_version") != "1.0.17":
    raise SystemExit("Unexpected build scope or version")
expected = {entry["path"].replace("\\", "/"): entry["sha256"].upper() for entry in manifest["files"]}
if len(expected) != len(manifest["files"]):
    raise SystemExit("Duplicate manifest paths")
mapping = {}
def add(ident, relative):
    if ident in mapping or relative in mapping.values():
        raise ValueError("Duplicate MSI file ID or payload path")
    mapping[ident] = relative
for node in ET.parse(base / "Payload.wxs").iter():
    if node.tag.rsplit("}", 1)[-1] == "File":
        add(node.attrib["Id"], Path(node.attrib["Source"]).relative_to(payload).as_posix())
for node in ET.parse(base / "Package.SSL-LAB.wxs").iter():
    if node.tag.rsplit("}", 1)[-1] == "File" and "Source" in node.attrib:
        source = node.attrib["Source"]
        prefix = "$(var.PayloadDir)\\"
        if source.startswith(prefix):
            add(node.attrib["Id"], source[len(prefix):].replace("\\", "/"))
actual = {path.name for path in extraction.iterdir() if path.is_file()}
if len(mapping) != len(expected) or set(mapping.values()) != set(expected) or set(mapping) != actual:
    raise SystemExit("Extracted MSI IDs or payload paths differ")
for ident, relative in mapping.items():
    if hashlib.sha256((extraction / ident).read_bytes()).hexdigest().upper() != expected[relative]:
        raise SystemExit("Extracted payload hash differs: " + relative)
print(json.dumps({"scope": "LAB_ONLY_STATIC", "manifestFiles": len(expected), "mappedIds": len(mapping),
                  "extractedFiles": len(actual), "missingIds": 0, "unknownIds": 0, "mismatches": 0}))
