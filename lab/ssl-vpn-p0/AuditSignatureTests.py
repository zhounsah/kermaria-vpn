"""Local-only tests; requires the already signed owner-authorized fixture."""
import importlib.util
import base64
import json
import hashlib
import os
from pathlib import Path
import shutil
import struct
import tempfile
import unittest
import subprocess
from unittest.mock import patch
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("audit", ROOT / "shared/packaging/audit_commercial_payload.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
FIXTURE = ROOT / ".tmp/ssl03-signature-fixture/signed.dll"
FOREIGN = Path(r"C:\Users\zhounsah\Documents\Dev\Kermaria VPN\.codex\native-engine-20261117\l2-driver\package\signtool.exe")


class AuditSignatureTests(unittest.TestCase):
    def setUp(self):
        if not FIXTURE.is_file() or not FOREIGN.is_file():
            self.fail("Required signed fixtures unavailable")
        base = ROOT / ".tmp/ssl03-signature-tests"
        base.mkdir(parents=True, exist_ok=True)
        self.tmp = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "fixture.dll"
        shutil.copyfile(FIXTURE, self.path)

    def verified(self, path):
        with audit._locked_windows_file(path) as stream:
            data = stream.read()
            return data, audit._verified_certificate_ranges(path, data)

    def test_authenticode_chain_and_commercial_gate(self):
        data, ranges = self.verified(self.path)
        self.assertTrue(ranges)
        self.assertIn("personal_domain", {f["rule"] for f in audit.inspect(self.path.parent)["findings"]})
        # Certificate and exact verified issuer/serial are independently bounded.
        views = [(data.decode("latin1"), None), audit._utf16_view(data, 0), audit._utf16_view(data, 1)]
        self.assertFalse(audit._lab_matches(data, ranges, audit.REGEX["personal_domain"], views))
        self.assertFalse(audit._lab_matches(data, ranges, audit.REGEX["personal_host"], views))
        result = audit.inspect(self.path.parent, True)
        self.assertEqual(result["knownValueGate"], "PASS")
        self.assertIn("labVerifiedSignerIdentifier", result["files"][0])

    def test_invalid_signature_and_foreign_signer_refused(self):
        data = bytearray(self.path.read_bytes()); data[0x400] ^= 1; self.path.write_bytes(data)
        with self.assertRaises(Exception): self.verified(self.path)
        with self.assertRaises(Exception): self.verified(FOREIGN)
        self.assertIn("lab_signature_verification_unavailable", {f["rule"] for f in audit.inspect(self.path.parent, True)["findings"]})

    def test_unverified_overlay_is_scanned(self):
        original = self.path.read_bytes()
        _, (start, end), _ = audit._cms_structure(original)
        with self.path.open("ab") as out: out.write(original[start:end])
        rules = {f["rule"] for f in audit.inspect(self.path.parent, True)["findings"]}
        self.assertIn("personal_host", rules)

    def test_unverified_blob_in_certificate_table_is_scanned(self):
        data = bytearray(self.path.read_bytes())
        _, (start, end), _ = audit._cms_structure(bytes(data))
        blob = bytes(data[start:end]); blob += bytes((-len(blob)) % 8)
        pe = struct.unpack_from("<I", data, 60)[0]; opt = pe + 24
        directory = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20b else 96)
        offset, size = struct.unpack_from("<II", data, directory + 32)
        self.assertEqual(offset + size, len(data))
        struct.pack_into("<I", data, directory + 36, size + len(blob))
        struct.pack_into("<I", data, offset, size + len(blob))
        self.path.write_bytes(data + blob)
        rules = {f["rule"] for f in audit.inspect(self.path.parent, True)["findings"]}
        self.assertIn("lab_signature_verification_unavailable", rules)
        self.assertIn("personal_host", rules)

    def test_altered_issuer_and_serial_refused(self):
        original = self.path.read_bytes()
        _, (start, end), _ = audit._cms_structure(original)
        for position in (start + 8, end - 1):
            data = bytearray(original); data[position] ^= 1; self.path.write_bytes(data)
            with self.assertRaises(Exception): self.verified(self.path)
            self.assertIn("lab_signature_verification_unavailable", {f["rule"] for f in audit.inspect(self.path.parent, True)["findings"]})

    def test_multiple_signers_rejected(self):
        def encoded(tag, value):
            n = len(value)
            if n < 128: length = bytes([n])
            else:
                raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
                length = bytes([0x80 | len(raw)]) + raw
            return bytes([tag]) + length + value
        data = bytearray(self.path.read_bytes())
        pe = struct.unpack_from("<I", data, 60)[0]; opt = pe + 24
        directory = opt + (112 if struct.unpack_from("<H", data, opt)[0] == 0x20b else 96)
        offset, size = struct.unpack_from("<II", data, directory + 32)
        _, outer, outer_end = audit._tlv(data, offset + 8, offset + size)
        _, _, oid_end = audit._tlv(data, outer, outer_end)
        _, wrapper, wrapper_end = audit._tlv(data, oid_end, outer_end)
        _, signed, signed_end = audit._tlv(data, wrapper, wrapper_end)
        p = signed
        for _ in range(4): _, _, p = audit._tlv(data, p, signed_end)
        _, content, content_end = audit._tlv(data, p, signed_end)
        duplicate_set = encoded(0x31, bytes(data[content:content_end]) * 2)
        cms = encoded(0x30, bytes(data[outer:oid_end]) + encoded(0xa0,
              encoded(0x30, bytes(data[signed:p]) + duplicate_set)))
        length = (8 + len(cms) + 7) & ~7
        cert = struct.pack("<IHH", length, 0x200, 2) + cms + bytes(length - 8 - len(cms))
        struct.pack_into("<I", data, directory + 36, len(cert))
        self.path.write_bytes(data[:offset] + cert)
        with self.assertRaisesRegex(ValueError, "multiple or ambiguous signers"):
            audit._cms_structure(self.path.read_bytes())
        with self.assertRaises(Exception): self.verified(self.path)

    def test_der_outside_verified_chain_is_not_exempt(self):
        data = self.path.read_bytes()
        other = FOREIGN.read_bytes()
        choices = audit._certificate_choices(other)
        a, b = choices[0]
        signer_start, signer_end = audit._certificate_choices(data)[0]
        mock_result = SimpleNamespace(stdout=json.dumps({"sha256": hashlib.sha256(data).hexdigest(),
            "certificates": [base64.b64encode(other[a:b]).decode("ascii")],
            "signer": base64.b64encode(data[signer_start:signer_end]).decode("ascii")}).encode())
        # Isolate the byte-to-chain mapping only; this mock is not signature proof.
        with patch.object(audit.subprocess, "run", return_value=mock_result):
            with self.assertRaises(ValueError): audit._verified_certificate_ranges(self.path, data)

    def test_chain_verifier_failure_and_digest_mismatch_fail_closed(self):
        data = self.path.read_bytes()
        for fake in (SimpleNamespace(stdout=b'{"sha256":"wrong","certificates":[]}'),
                     subprocess.CalledProcessError(1, "verifier")):
            with patch.object(audit.subprocess, "run", side_effect=fake if isinstance(fake, Exception) else None,
                              return_value=None if isinstance(fake, Exception) else fake):
                result = audit.inspect(self.path.parent, True)
            self.assertIn("lab_signature_verification_unavailable", {f["rule"] for f in result["findings"]})
            self.assertIn("personal_domain", {f["rule"] for f in result["findings"]})

    def test_pe_certificate_table_cannot_overlap_header_or_sections(self):
        original = self.path.read_bytes(); pe = struct.unpack_from("<I", original, 60)[0]
        opt = pe + 24; magic = struct.unpack_from("<H", original, opt)[0]
        directory = opt + (112 if magic == 0x20b else 96)
        section = opt + struct.unpack_from("<H", original, pe + 20)[0]
        raw_size, raw = struct.unpack_from("<II", original, section + 16)
        self.assertGreater(raw_size, 8)
        for offset in (0x80, raw):
            data = bytearray(original); struct.pack_into("<I", data, directory + 32, offset)
            with self.assertRaises(ValueError): audit._certificate_choices(data)
        data = bytearray(original)
        second = section + 40
        struct.pack_into("<I", data, second + 20, raw)
        with self.assertRaises(ValueError): audit._certificate_choices(data)

    def test_utf16_both_alignments_and_boundaries(self):
        marker = "home.bzh"
        pattern = audit.REGEX["personal_domain"]
        for lead in (0, 1):
            data = b"x" * lead + marker.encode("utf-16-le") + b"z"
            views = [(data.decode("latin1"), None), audit._utf16_view(data, 0), audit._utf16_view(data, 1)]
            start, end = lead, lead + len(marker) * 2
            self.assertFalse(audit._lab_matches(data, [(start, end)], pattern, views))
            self.assertTrue(audit._lab_matches(data, [(start + 1, end)], pattern, views))
            self.assertTrue(audit._lab_matches(data, [(start, end - 1)], pattern, views))
        data = b"home.bzh"
        views = [(data.decode("latin1"), None), audit._utf16_view(data, 0), audit._utf16_view(data, 1)]
        self.assertTrue(audit._lab_matches(data, [(1, 8)], pattern, views))


if __name__ == "__main__": unittest.main()
