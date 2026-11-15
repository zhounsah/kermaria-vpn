"""Static check: KVD2 is opt-in for every adapter build."""
from pathlib import Path
import xml.etree.ElementTree as ET

project = Path(__file__).resolve().parents[1] / "KermariaVpnLab.vcxproj"
ns = {"m": "http://schemas.microsoft.com/developer/msbuild/2003"}
root = ET.parse(project).getroot()
defaults = root.findall(".//m:KvpDataV2", ns)
assert len(defaults) == 1
assert defaults[0].text == "false"
assert defaults[0].get("Condition") == "\'$(KvpDataV2)\' == \'\'"
for name in ("kvp_data_v2_lab.c", "ndis_rx_batch_lab.c"):
    item, = [node for node in root.findall(".//m:ClCompile", ns) if node.get("Include") == name]
    assert item.get("Condition") == "\'$(KvpDataV2)\' == \'true\'"
print("PASS: KVD2 build opt-in and conditional source selection")
