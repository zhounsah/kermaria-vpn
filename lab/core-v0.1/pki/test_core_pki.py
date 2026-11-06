import base64
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature

import core_pki


SCRIPT = Path(__file__).with_name("core_pki.py")


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.manifest = core_pki.generate("org-lab", "hub_1")

    def test_public_fixture_and_signature(self):
        core_pki.verify(self.manifest)
        document = core_pki.decoded(self.manifest["objects"]["policy.json"]["base64"])
        policy = json.loads(document)
        self.assertTrue(policy["lab_only"])
        self.assertEqual([1, 2], [b["port_id"] for b in policy["bindings"]])
        self.assertNotIn("PRIVATE KEY", json.dumps(self.manifest))
        self.assertEqual(7, len(self.manifest["objects"]))

    def test_invalid_identifiers_refused(self):
        for value in ("", "a/b", "x" * 65, "é", "org.lab"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                core_pki.generate(value, "hub")

    def test_corruption_and_resigned_hash_refused(self):
        for name in ("client-a.der", "policy.json", "policy.sig", "policy-public.bin"):
            manifest = copy.deepcopy(self.manifest)
            item = manifest["objects"][name]
            data = bytearray(base64.b64decode(item["base64"]))
            data[-1] ^= 1
            item["base64"] = base64.b64encode(data).decode()
            item["sha256"] = hashlib.sha256(data).hexdigest()
            with self.subTest(name=name), self.assertRaises((ValueError, InvalidSignature)):
                core_pki.verify(manifest)

    def test_expired_fixture_refused(self):
        future = datetime.now(timezone.utc) + timedelta(hours=2)
        with patch.object(core_pki, "datetime") as clock:
            clock.now.return_value = future
            with self.assertRaises(ValueError):
                core_pki.verify(self.manifest)

    def test_scope_missing_and_duplicate_key_refused(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["scope"] = "production"
        with self.assertRaises(ValueError):
            core_pki.verify(manifest)
        with self.assertRaises(ValueError):
            json.loads('{"scope":"LAB_ONLY","scope":"production"}', object_pairs_hook=core_pki.no_duplicates)
        del manifest["objects"]["ca.der"]
        with self.assertRaises(ValueError):
            core_pki.verify(manifest)

    def test_cli_create_verify_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "manifest.json"
            cmd = [sys.executable, str(SCRIPT), "generate", "--scope", "LAB_ONLY", "--organization", "org-lab", "--hub", "hub", "--output", str(output)]
            self.assertEqual(0, subprocess.run(cmd, capture_output=True).returncode)
            first = output.read_bytes()
            self.assertEqual(0, subprocess.run([sys.executable, str(SCRIPT), "verify", str(output)], capture_output=True).returncode)
            self.assertNotEqual(0, subprocess.run(cmd, capture_output=True).returncode)
            self.assertEqual(first, output.read_bytes())
            self.assertNotEqual(0, subprocess.run([sys.executable, str(SCRIPT), "generate", "--scope", "PROD", "--organization", "org", "--hub", "hub", "--output", str(Path(directory)/"bad")], capture_output=True).returncode)
            self.assertEqual([output], list(Path(directory).iterdir()))


if __name__ == "__main__":
    unittest.main()
