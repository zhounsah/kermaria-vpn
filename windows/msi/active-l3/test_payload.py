import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

SCRIPT = pathlib.Path(__file__).with_name('payload.py')
PROJECT = pathlib.Path(__file__).resolve().parents[3]
TEST_ROOT = PROJECT / '.codex' / 'packaging-tests'


class PayloadPreflightTests(unittest.TestCase):
    def setUp(self):
        TEST_ROOT.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='g8-', dir=TEST_ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.source = self.root / 'publish'
        self.source.mkdir()
        self.put('Kermaria.L3Active.Client.exe')
        self.output = self.root / 'payload.wxs'
        self.output.write_bytes(b'EXISTING OUTPUT')

    def put(self, name):
        path = self.source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'fixture only')
        return path

    def run_payload(self):
        return subprocess.run([sys.executable, str(SCRIPT), str(self.source), str(self.output)], capture_output=True, text=True)

    def assert_refused(self):
        result = self.run_payload()
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.output.read_bytes(), b'EXISTING OUTPUT')

    def test_known_sensitive_files(self):
        for name in ('client.pfx', 'client.P12', 'private.key', 'private.pem', 'credentials.json', '.env', 'id_rsa'):
            with self.subTest(name=name):
                file = self.put('nested/' + name)
                try:
                    self.assert_refused()
                finally:
                    file.unlink()

    def test_symlinks_file_and_directory(self):
        for is_dir in (False, True):
            with self.subTest(directory=is_dir):
                target = self.root / ('target_dir' if is_dir else 'target_file')
                if is_dir:
                    target.mkdir()
                else:
                    target.write_bytes(b'fixture only')
                link = self.source / 'linked'
                try:
                    link.symlink_to(target, target_is_directory=is_dir)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f'symlink creation unavailable: {exc}')
                try:
                    self.assert_refused()
                finally:
                    link.unlink()

    @unittest.skipUnless(os.name == 'nt', 'Windows junction test')
    def test_junction_refused(self):
        target = self.root / 'junction_target'
        target.mkdir()
        link = self.source / 'junction'
        result = subprocess.run(['cmd', '/c', 'mklink', '/J', str(link), str(target)], capture_output=True, text=True)
        if result.returncode:
            self.skipTest('junction creation unavailable: ' + result.stderr)
        try:
            self.assert_refused()
        finally:
            os.rmdir(link)

    def test_case_collision_including_excluded_service_exe(self):
        first = self.put('service/Kermaria.Agent.exe')
        second = self.source / 'service' / 'kermaria.agent.EXE'
        second.write_bytes(b'fixture only')
        if os.path.samefile(first, second):
            self.skipTest('filesystem does not support case-distinct entries')
        self.assert_refused()

    def test_unicode_casefold_collision(self):
        first = self.put('nested/straße.dll')
        second = self.put('nested/STRASSE.dll')
        if os.path.samefile(first, second):
            self.skipTest('filesystem treats the names as the same entry')
        self.assert_refused()

    def test_standard_payload_and_determinism(self):
        for name in ('public.der', 'public.crl', 'other.dll', 'nested/resource.json', 'service/Kermaria.Agent.exe'):
            self.put(name)
        first = self.run_payload()
        self.assertEqual(first.returncode, 0, first.stderr)
        data = self.output.read_bytes()
        files = [e.attrib['Source'] for e in ET.fromstring(data).iter() if e.tag.endswith('}File')]
        self.assertTrue(any(p.endswith('public.der') for p in files))
        self.assertTrue(any(p.endswith('public.crl') for p in files))
        self.assertTrue(any(p.endswith('other.dll') for p in files))
        self.assertFalse(any(p.endswith('Kermaria.Agent.exe') for p in files))
        second = self.run_payload()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(data, self.output.read_bytes())


if __name__ == '__main__':
    unittest.main(verbosity=2)
