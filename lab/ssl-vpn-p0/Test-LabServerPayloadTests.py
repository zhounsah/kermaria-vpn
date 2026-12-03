"""Synthetic mapping fixtures only: no MSI build or installation."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lab_server_payload", HERE / "Test-LabServerPayload.py")
mapping = importlib.util.module_from_spec(spec); spec.loader.exec_module(mapping)
COMMIT = "a" * 40
def file_id(relative): return "F" + uuid.uuid5(uuid.NAMESPACE_URL, "kermaria-server-msi/" + relative).hex


class PayloadMappingTests(unittest.TestCase):
    def setUp(self):
        scratch = HERE.parents[1] / ".tmp"
        self.tmp = tempfile.TemporaryDirectory(prefix="ssl-server-map-", dir=scratch)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.payload = self.root / "payload"; self.payload.mkdir()
        self.extracted = self.root / "msi-inspection" / "File"; self.extracted.mkdir(parents=True)
        files = {"api/Kermaria.ControlApi.exe": b"api-content", "setup/Kermaria.Server.Setup.exe": b"setup-content",
                 "engine/server.exe": b"engine-content", "engine/authority.exe": b"authority-data"}
        for name, value in files.items():
            path = self.payload.joinpath(*name.split("/")); path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(value)
        document = {"schema":"kermaria-server-production-candidate-v1", "scope":"PRODUCTION_TARGET_CANDIDATE", "version":"1.0.0",
                    "productVersion":"1.0.55", "sourceCommit":COMMIT, "deployment":"NO_GO",
                    "files":[{"path":name,"sha256":hashlib.sha256(value).hexdigest()} for name,value in files.items()]}
        (self.payload / "manifest.json").write_text(json.dumps(document), encoding="utf-8")
        (self.payload / "manifest.p7s").write_bytes(b"signature-fixture-no-cryptographic-claim")
        self.manifest_hash = mapping.sha(self.payload / "manifest.json")
        self.signature_hash = mapping.sha(self.payload / "manifest.p7s")
        self.engine=file_id("engine/server.exe"); self.authority=file_id("engine/authority.exe")
        self.manifest=file_id("manifest.json"); self.signature=file_id("manifest.p7s")
        self.ids = {"ServerConsoleExe":"api/Kermaria.ControlApi.exe", "ServerSetupExe":"setup/Kermaria.Server.Setup.exe",
                    self.engine:"engine/server.exe", self.authority:"engine/authority.exe", self.manifest:"manifest.json", self.signature:"manifest.p7s"}
        package = ET.Element("Wix"); node = ET.SubElement(package, "Package")
        for ident in ("ServerConsoleExe", "ServerSetupExe"):
            component=ET.SubElement(node, "Component", Id="C"+ident, Directory=mapping.EXPLICIT[ident][1])
            ET.SubElement(component, "File", Id=ident, Source="$(var.PayloadDir)\\" + self.ids[ident].replace("/", "\\"))
        ET.ElementTree(package).write(self.root / "Package.SSL-LAB.wxs", encoding="utf-8")
        root = ET.Element("Wix"); fragment = ET.SubElement(root, "Fragment")
        root_dir=ET.SubElement(fragment, "DirectoryRef", Id="SERVERFOLDER")
        engine_dir=ET.SubElement(root_dir, "Directory", Id="Dengine", Name="engine")
        for ident in (self.engine, self.authority, self.manifest, self.signature):
            component=ET.SubElement(engine_dir if ident in (self.engine, self.authority) else root_dir, "Component", Id="C"+ident)
            ET.SubElement(component, "File", Id=ident, Source=str(self.payload.joinpath(*self.ids[ident].split("/"))))
        ET.ElementTree(root).write(self.root / "Payload.wxs", encoding="utf-8")
        for ident, path in self.ids.items(): (self.extracted / ident).write_bytes(self.payload.joinpath(*path.split("/")).read_bytes())
        self.write_inspection(self.ids)

    def write_inspection(self, entries):
        wix=ET.Element("Wix"); install=ET.SubElement(wix,"Directory",Id="SERVERFOLDER",Name="Server"); dirs={"":install}
        for identifier, relative in entries.items():
            parts=relative.split("/"); prefix=""; parent=install
            for name in parts[:-1]:
                prefix="/".join(filter(None,(prefix,name)))
                if prefix not in dirs: dirs[prefix]=ET.SubElement(parent,"Directory",Id="D"+str(len(dirs)),Name=name)
                parent=dirs[prefix]
            component=ET.SubElement(parent,"Component",Id="C"+identifier)
            ET.SubElement(component,"File",Id=identifier,Name=parts[-1],Source="SourceDir\\File\\"+identifier)
        ET.ElementTree(wix).write(self.root / "msi-inspection.wxs", encoding="utf-8")

    def verify(self): return mapping.verify(self.root, COMMIT, self.manifest_hash, self.signature_hash)

    def test_exact_mapping_and_explicit_files(self):
        result = self.verify(); self.assertEqual((result["verdict"], result["extractedCount"]), ("MATCH", 6))
        self.assertEqual({row["id"]:row["path"] for row in result["mapping"]}, self.ids)

    def test_permutation_preserves_multiset_but_is_refused(self):
        a = self.extracted / self.engine; b = self.extracted / self.authority
        before = sorted([mapping.sha(a), mapping.sha(b)])
        first, second = a.read_bytes(), b.read_bytes(); a.write_bytes(second); b.write_bytes(first)
        self.assertEqual(before, sorted([mapping.sha(a), mapping.sha(b)]))
        with self.assertRaisesRegex(ValueError, "association mismatch"): self.verify()

    def test_duplicate_id_path_missing_and_unknown(self):
        tree = ET.parse(self.root / "Payload.wxs"); parent = tree.getroot().find(".//Directory"); nodes = parent.findall(".//File")
        component=ET.SubElement(parent, "Component", Id="Cduplicate")
        ET.SubElement(component, "File", Id=nodes[0].get("Id"), Source=nodes[1].get("Source")); tree.write(self.root / "Payload.wxs")
        with self.assertRaisesRegex(ValueError, "Duplicate MSI ID or path"): self.verify()

    def test_duplicate_path_with_different_id(self):
        tree = ET.parse(self.root / "Payload.wxs"); parent = tree.getroot().find(".//Directory"); first = parent.find(".//File")
        component=ET.SubElement(parent, "Component", Id="Cother")
        ET.SubElement(component, "File", Id="Fother", Source=first.get("Source")); tree.write(self.root / "Payload.wxs")
        with self.assertRaisesRegex(ValueError, "Duplicate MSI ID or path"): self.verify()

    def test_missing_and_unknown_extracted_ids(self):
        (self.extracted / self.engine).rename(self.extracted / "Funknown")
        with self.assertRaisesRegex(ValueError, "IDs differ"): self.verify()

    def test_duplicate_manifest_path_and_wrong_digest(self):
        doc = json.loads((self.payload / "manifest.json").read_text())
        doc["files"].append(dict(doc["files"][0]))
        (self.payload / "manifest.json").write_text(json.dumps(doc)); self.manifest_hash = mapping.sha(self.payload / "manifest.json")
        with self.assertRaisesRegex(ValueError, "Duplicate path"): self.verify()

    def test_unexpected_package_id_and_missing_explicit_file(self):
        tree=ET.parse(self.root / "Package.SSL-LAB.wxs"); node=tree.getroot().find("Package"); node.remove(node.findall("Component")[0]); tree.write(self.root / "Package.SSL-LAB.wxs")
        with self.assertRaisesRegex(ValueError, "mapping differs"): self.verify()

    def test_wrong_hash_and_unknown_package_file_are_refused(self):
        (self.extracted / "ServerSetupExe").write_bytes(b"not-the-setup")
        with self.assertRaisesRegex(ValueError, "association mismatch"): self.verify()
        (self.extracted / "ServerSetupExe").write_bytes((self.payload / "setup/Kermaria.Server.Setup.exe").read_bytes())
        tree=ET.parse(self.root / "Package.SSL-LAB.wxs"); node=tree.getroot().find("Package"); node.findall(".//File")[0].set("Id", "UnknownId"); tree.write(self.root / "Package.SSL-LAB.wxs")
        with self.assertRaisesRegex(ValueError, "Unexpected explicit MSI file"): self.verify()

    def test_wrong_directory_mapping_is_refused(self):
        tree=ET.parse(self.root / "Payload.wxs"); tree.getroot().find(".//Directory").set("Name", "wrong"); tree.write(self.root / "Payload.wxs")
        with self.assertRaisesRegex(ValueError, "directory differs"): self.verify()

    def test_explicit_file_wrong_directory_is_refused(self):
        tree=ET.parse(self.root / "Package.SSL-LAB.wxs"); tree.getroot().find(".//Component").set("Directory", "SERVERSETUPFOLDER"); tree.write(self.root / "Package.SSL-LAB.wxs")
        with self.assertRaisesRegex(ValueError, "Unexpected explicit MSI file or directory"): self.verify()

    def test_installed_path_permutation_and_mismatched_generated_id_are_refused(self):
        changed=dict(self.ids); changed[self.engine],changed[self.authority]=changed[self.authority],changed[self.engine]
        self.write_inspection(changed)
        with self.assertRaisesRegex(ValueError, "installed ID/path mapping differs"): self.verify()
        self.write_inspection(self.ids)
        tree=ET.parse(self.root / "Payload.wxs"); nodes=tree.getroot().findall(".//File")
        nodes[0].set("Id", self.authority); nodes[1].set("Id", self.engine); tree.write(self.root / "Payload.wxs")
        with self.assertRaisesRegex(ValueError, "ID does not match payload path"): self.verify()

    def test_installed_path_permutation_is_refused_even_for_identical_files(self):
        value=b"identical-content"
        for relative, identifier in (("engine/server.exe", self.engine), ("engine/authority.exe", self.authority)):
            self.payload.joinpath(*relative.split("/")).write_bytes(value)
            (self.extracted / identifier).write_bytes(value)
        document=json.loads((self.payload / "manifest.json").read_text())
        for item in document["files"]:
            if item["path"] in ("engine/server.exe", "engine/authority.exe"):
                item["sha256"]=hashlib.sha256(value).hexdigest()
        (self.payload / "manifest.json").write_text(json.dumps(document))
        self.manifest_hash=mapping.sha(self.payload / "manifest.json")
        (self.extracted / self.manifest).write_bytes((self.payload / "manifest.json").read_bytes())
        self.assertEqual(self.verify()["verdict"], "MATCH")
        changed=dict(self.ids); changed[self.engine],changed[self.authority]=changed[self.authority],changed[self.engine]
        self.write_inspection(changed)
        with self.assertRaisesRegex(ValueError, "installed ID/path mapping differs"): self.verify()
        tree=ET.parse(self.root / "Payload.wxs"); nodes=tree.getroot().findall(".//File")
        nodes[0].set("Id", self.authority); nodes[1].set("Id", self.engine); tree.write(self.root / "Payload.wxs")
        with self.assertRaisesRegex(ValueError, "ID does not match payload path"): self.verify()

    def test_unknown_and_duplicate_installed_ids_are_refused(self):
        tree=ET.parse(self.root / "msi-inspection.wxs"); root=tree.getroot().find("Directory")
        component=ET.SubElement(root,"Component",Id="Cextra"); ET.SubElement(component,"File",Id="Funknown",Name="unknown.bin",Source="SourceDir\\File\\Funknown")
        tree.write(self.root / "msi-inspection.wxs")
        with self.assertRaisesRegex(ValueError, "installed ID/path mapping differs"): self.verify()
        self.write_inspection(self.ids)
        tree=ET.parse(self.root / "msi-inspection.wxs"); root=tree.getroot().find("Directory")
        component=ET.SubElement(root,"Component",Id="Cextra"); ET.SubElement(component,"File",Id=self.engine,Name="duplicate.bin",Source="SourceDir\\File\\"+self.engine)
        tree.write(self.root / "msi-inspection.wxs")
        with self.assertRaisesRegex(ValueError, "Duplicate installed MSI ID or path"): self.verify()

    def test_installed_extraction_source_alias_is_refused(self):
        tree=ET.parse(self.root / "msi-inspection.wxs"); file=tree.getroot().find(".//File")
        file.set("Source", "SourceDir\\File\\DifferentId"); tree.write(self.root / "msi-inspection.wxs")
        with self.assertRaisesRegex(ValueError, "extracted source does not match file ID"): self.verify()

    def test_real_harvester_and_server_wix_on_synthetic_payload(self):
        root = HERE.parents[1]
        document=json.loads((self.payload / "manifest.json").read_text())
        for relative, content in (("api/library.dll", b"api-lib"), ("setup/library.dll", b"setup-lib")):
            self.payload.joinpath(*relative.split("/")).write_bytes(content)
            document["files"].append({"path":relative,"sha256":hashlib.sha256(content).hexdigest()})
        (self.payload / "manifest.json").write_text(json.dumps(document))
        self.manifest_hash=mapping.sha(self.payload / "manifest.json")
        subprocess.run([sys.executable, "-B", str(root / "server/production-edition/msi/payload.py"),
                        str(self.payload), str(self.root / "Payload.wxs")], check=True)
        helper_spec=importlib.util.spec_from_file_location("lab_server_msi", HERE / "Test-LabServerMsi.py")
        helper=importlib.util.module_from_spec(helper_spec); helper_spec.loader.exec_module(helper)
        official=(root / "server/production-edition/msi/Package.wxs").read_text(encoding="utf-8-sig")
        (self.root / "Package.SSL-LAB.wxs").write_text(helper.transform(official), encoding="utf-8")
        for path in self.extracted.iterdir(): path.unlink()
        actual_ids={}
        for node in ET.parse(self.root / "Payload.wxs").iter():
            if node.tag.rsplit("}", 1)[-1] == "File":
                (self.extracted / node.attrib["Id"]).write_bytes(Path(node.attrib["Source"]).read_bytes())
                actual_ids[node.attrib["Id"]]=Path(node.attrib["Source"]).relative_to(self.payload).as_posix()
        for identifier, (relative, _) in mapping.EXPLICIT.items():
            (self.extracted / identifier).write_bytes(self.payload.joinpath(*relative.split("/")).read_bytes())
            actual_ids[identifier]=relative
        self.write_inspection(actual_ids)
        result=self.verify()
        self.assertEqual((result["verdict"],result["extractedCount"]), ("MATCH", 8))


if __name__ == "__main__": unittest.main()
