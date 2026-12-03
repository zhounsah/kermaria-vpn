"""Local-only payload verifier fixtures. No MSI build, signing or VM."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

CHECKER = Path(__file__).with_name('Test-P0LabMsiPayload.py')

def file_id(path):
    return 'I' + hashlib.sha256(('file/' + path).casefold().encode()).hexdigest()[:30]

A, B = file_id('a.dll'), file_id('b.dll')

class PayloadMapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kvp-payload-map-')
        self.base = Path(self.temp.name)
        self.payload = self.base / 'payload'
        self.extract = self.base / 'msi-inspection' / 'File'
        self.payload.mkdir(); self.extract.mkdir(parents=True)
        self.expected = {'a.dll': b'same-content', 'b.dll': b'same-content'}
        self.reset('1.0.17')

    def tearDown(self): self.temp.cleanup()

    def reset(self, version):
        digest = hashlib.sha256(b'same-content').hexdigest().upper()
        for path, data in self.expected.items(): (self.payload / path).write_bytes(data)
        (self.extract / A).write_bytes(b'same-content')
        (self.extract / B).write_bytes(b'same-content')
        manifest = {'scope':'LAB_ONLY_NOT_PUBLISHED','product_version':version,
                    'files':[{'path':p, 'sha256':digest} for p in self.expected]}
        (self.base / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        wix = ET.Element('Wix')
        for ident, path in [(A,'a.dll'),(B,'b.dll')]:
            ET.SubElement(wix,'File',Id=ident,Source=str(self.payload / path))
        ET.ElementTree(wix).write(self.base / 'Payload.wxs', encoding='utf-8')
        ET.ElementTree(ET.Element('Wix')).write(self.base / 'Package.SSL-LAB.wxs', encoding='utf-8')
        self.inspection([(A,'a.dll'),(B,'b.dll')])

    def inspection(self, entries):
        wix=ET.Element('Wix'); root=ET.SubElement(wix,'Directory',Id='INSTALLFOLDER',Name='Client')
        for ident, name in entries:
            component=ET.SubElement(root,'Component',Id='Component'+ident)
            ET.SubElement(component,'File',Id=ident,Name=name,Source='SourceDir\\File\\'+ident)
        ET.ElementTree(wix).write(self.base / 'msi-inspection.wxs', encoding='utf-8')

    def run_checker(self,*args):
        return subprocess.run([sys.executable,'-B',str(CHECKER),str(self.base),*args],capture_output=True,text=True)

    def test_allowed_17_and_explicit_19(self):
        self.assertEqual(self.run_checker().returncode,0)
        self.reset('1.0.19')
        self.assertNotEqual(self.run_checker().returncode,0)
        self.assertEqual(self.run_checker('--version','1.0.19').returncode,0)
        self.assertNotEqual(self.run_checker('--version','1.0.17').returncode,0)
        self.assertNotEqual(self.run_checker('--version','1.0.18').returncode,0)

    def test_permutation_with_identical_hashes_refused(self):
        self.inspection([(A,'b.dll'),(B,'a.dll')])
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_coordinated_id_path_permutation_refused(self):
        wix=ET.Element('Wix')
        for ident, path in [(A,'b.dll'),(B,'a.dll')]:
            ET.SubElement(wix,'File',Id=ident,Source=str(self.payload/path))
        ET.ElementTree(wix).write(self.base/'Payload.wxs',encoding='utf-8')
        self.inspection([(A,'b.dll'),(B,'a.dll')])
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_unknown_duplicate_and_wrong_hash_refused(self):
        (self.extract/'Unknown').write_bytes(b'same-content')
        self.assertNotEqual(self.run_checker().returncode,0)
        (self.extract/'Unknown').unlink(); (self.extract/A).write_bytes(b'wrong')
        self.assertNotEqual(self.run_checker().returncode,0)
        (self.extract/A).write_bytes(b'same-content')
        self.inspection([(A,'a.dll'),(A,'b.dll')])
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_duplicate_manifest_paths_and_unexpected_directory_refused(self):
        manifest=json.loads((self.base/'manifest.json').read_text(encoding='utf-8'))
        manifest['files'].append(dict(manifest['files'][0]))
        (self.base/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
        self.assertNotEqual(self.run_checker().returncode,0)
        self.reset('1.0.17'); (self.extract/'unexpected').mkdir()
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_missing_source_tamper_and_case_collisions_refused(self):
        (self.extract/B).unlink()
        self.assertNotEqual(self.run_checker().returncode,0)
        self.reset('1.0.17')
        (self.payload/'a.dll').write_bytes(b'changed source')
        self.assertNotEqual(self.run_checker().returncode,0)
        self.reset('1.0.17')
        manifest=json.loads((self.base/'manifest.json').read_text(encoding='utf-8'))
        manifest['files'].append({'path':'A.DLL','sha256':manifest['files'][0]['sha256']})
        (self.base/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_duplicate_json_property_and_parent_traversal_refused(self):
        path=self.base/'manifest.json'
        text=path.read_text(encoding='utf-8')
        path.write_text(text[:-1] + ', "product_version":"1.0.17"}',encoding='utf-8')
        self.assertNotEqual(self.run_checker().returncode,0)
        self.reset('1.0.17')
        manifest=json.loads(path.read_text(encoding='utf-8'))
        manifest['files'][0]['path']='../a.dll'
        path.write_text(json.dumps(manifest),encoding='utf-8')
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_swapped_extracted_contents_refused(self):
        path=self.base/'manifest.json'; manifest=json.loads(path.read_text(encoding='utf-8'))
        for entry, ident, data in zip(manifest['files'], (A, B), (b'first', b'second')):
            (self.payload/entry['path']).write_bytes(data)
            (self.extract/ident).write_bytes(data)
            entry['sha256']=hashlib.sha256(data).hexdigest()
        path.write_text(json.dumps(manifest),encoding='utf-8')
        self.assertEqual(self.run_checker().returncode,0)
        (self.extract/A).write_bytes(b'second'); (self.extract/B).write_bytes(b'first')
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_explicit_package_id_is_bound_to_its_path(self):
        path=self.base/'manifest.json'; manifest=json.loads(path.read_text(encoding='utf-8'))
        content=b'host binary'; (self.payload/'host').mkdir()
        (self.payload/'host'/'Kermaria.ServiceHost.exe').write_bytes(content)
        (self.extract/'HostExe').write_bytes(content)
        manifest['files'].append({'path':'host/Kermaria.ServiceHost.exe','sha256':hashlib.sha256(content).hexdigest()})
        path.write_text(json.dumps(manifest),encoding='utf-8')
        package=ET.Element('Wix'); item=ET.SubElement(package,'File',Id='HostExe',Source='$(var.PayloadDir)\\host\\Kermaria.ServiceHost.exe')
        ET.ElementTree(package).write(self.base/'Package.SSL-LAB.wxs',encoding='utf-8')
        inspected=ET.parse(self.base/'msi-inspection.wxs'); root=next(n for n in inspected.iter() if n.get('Id')=='INSTALLFOLDER')
        folder=ET.SubElement(root,'Directory',Id='HOSTDIR',Name='host')
        ET.SubElement(folder,'File',Id='HostExe',Name='Kermaria.ServiceHost.exe')
        inspected.write(self.base/'msi-inspection.wxs',encoding='utf-8')
        self.assertEqual(self.run_checker().returncode,0)
        item.set('Id','ServiceExe'); ET.ElementTree(package).write(self.base/'Package.SSL-LAB.wxs',encoding='utf-8')
        self.assertNotEqual(self.run_checker().returncode,0)

    def test_wrong_scope_and_missing_inspection_refused(self):
        path=self.base/'manifest.json'; manifest=json.loads(path.read_text(encoding='utf-8'))
        manifest['scope']='commercial'
        path.write_text(json.dumps(manifest),encoding='utf-8')
        self.assertNotEqual(self.run_checker().returncode,0)
        self.reset('1.0.17'); (self.base/'msi-inspection.wxs').unlink()
        self.assertNotEqual(self.run_checker().returncode,0)

if __name__ == '__main__': unittest.main()
