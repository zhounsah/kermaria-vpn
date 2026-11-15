import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("payload_audit", ROOT / "shared/packaging/audit_commercial_payload.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class PayloadAuditTests(unittest.TestCase):
    def setUp(self):
        base = ROOT / ".codex/commercial-audit-tests"
        base.mkdir(parents=True, exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def rules(self):
        return {x["rule"] for x in audit.inspect(self.root)["findings"]}

    def test_empty_cannot_be_a_release(self):
        self.assertIn("empty_payload_is_not_a_release", self.rules())

    def test_generic_empty_configuration_passes(self):
        (self.root / "configuration.json").write_text('{"organizations":[],"modules":[],"port":null}', encoding="utf-8")
        self.assertEqual(self.rules(), set())

    def test_managed_strings_at_odd_alignment_are_inspected(self):
        (self.root / "module.dll").write_bytes(b"MZx" + "KVP-SPEED8-CLI".encode("utf-16-le"))
        self.assertIn("personal_lab", self.rules())

    def test_text_qualification_port_and_personal_address_fail(self):
        (self.root / "profile.json").write_text('{"port":9443,"address":"192.168.100.225"}', encoding="utf-8")
        self.assertTrue({"qualification_port_in_payload_text", "personal_network"} <= self.rules())

    def test_sensitive_file_is_not_read(self):
        (self.root / "unexpected.key").write_bytes(b"not a key")
        with patch.object(Path, "read_bytes", side_effect=AssertionError("key bytes must not be read")):
            self.assertIn("sensitive_file_not_read", self.rules())

    def test_container_cannot_pass_an_unpacked_only_audit(self):
        (self.root / "candidate.msi").write_bytes(b"opaque fixture")
        self.assertIn("opaque_or_debug_payload_requires_separate_inspection", self.rules())

    def test_redirected_root_is_checked_before_resolution(self):
        with patch.object(Path, "is_symlink", return_value=True), patch.object(Path, "resolve", side_effect=AssertionError("must refuse before resolve")):
            with self.assertRaisesRegex(ValueError, "Redirected"):
                audit.inspect(self.root)


if __name__ == "__main__":
    unittest.main()
