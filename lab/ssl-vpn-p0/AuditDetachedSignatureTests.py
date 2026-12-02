"""Windows LAB regression tests; never exports a private key or changes trust."""
import importlib.util
import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("payload_audit", ROOT / "shared/packaging/audit_commercial_payload.py")
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

GENERATOR = r'''
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$dir=$env:KERMARIA_DETACHED_FIXTURES
$cert=Get-Item -LiteralPath 'Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034'
if(-not $cert.HasPrivateKey){throw 'Authorized test signer unavailable'}
$content=[Text.Encoding]::UTF8.GetBytes('{"schema":"fixture","payload":"hello"}')
[IO.File]::WriteAllBytes((Join-Path $dir 'manifest.json'),$content)
$key=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
$signer=[Security.Cryptography.Pkcs.CmsSigner]::new($cert);$signer.PrivateKey=$key
$signer.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1');$signer.SignaturePadding=[Security.Cryptography.RSASignaturePadding]::Pkcs1
$rsa=[Security.Cryptography.RSA]::Create(2048)
try {
 $req=[Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=home.bzh',$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
 $foreign=$req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1),[DateTimeOffset]::UtcNow.AddDays(1))
 try {
  $other=[Security.Cryptography.Pkcs.CmsSigner]::new($foreign);$other.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
  function NewCms([bool]$detached){[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($content),$detached)}
  $valid=NewCms $true;$valid.ComputeSignature($signer,$true);[IO.File]::WriteAllBytes((Join-Path $dir 'valid.p7s'),$valid.Encode())
  $wrong=NewCms $true;$wrong.ComputeSignature($other,$true);[IO.File]::WriteAllBytes((Join-Path $dir 'foreign.p7s'),$wrong.Encode())
  $many=NewCms $true;$many.ComputeSignature($signer,$true);$many.ComputeSignature($other,$true);[IO.File]::WriteAllBytes((Join-Path $dir 'multiple.p7s'),$many.Encode())
  $attached=NewCms $false;$attached.ComputeSignature($signer,$true);[IO.File]::WriteAllBytes((Join-Path $dir 'attached.p7s'),$attached.Encode())
  $extras=[Security.Cryptography.Pkcs.CmsSigner]::new($cert);$extras.PrivateKey=$key;$extras.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1');[void]$extras.Certificates.Add($foreign)
  $withExtra=NewCms $true;$withExtra.ComputeSignature($extras,$true);[IO.File]::WriteAllBytes((Join-Path $dir 'extra.p7s'),$withExtra.Encode())
  $valid.SignerInfos[0].AddUnsignedAttribute([Security.Cryptography.AsnEncodedData]::new([Security.Cryptography.Oid]::new('1.2.3.4'),[byte[]](0x0C,0x04,0x74,0x65,0x73,0x74)))
  [IO.File]::WriteAllBytes((Join-Path $dir 'unsigned.p7s'),$valid.Encode())
  $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
  try{$chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online;$chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot;if($chain.Build($foreign)){throw 'Foreign fixture unexpectedly trusted'}}finally{$chain.Dispose()}
 }finally{$foreign.Dispose()}
}finally{$rsa.Dispose();$key.Dispose()}
'''


class DetachedAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.name != "nt":
            raise unittest.SkipTest("Windows CMS and Authenticode required")
        base = ROOT / ".tmp/ssl01"
        base.mkdir(parents=True, exist_ok=True)
        cls.fixture = Path(tempfile.mkdtemp(prefix="detached-cms-", dir=base))
        env = os.environ.copy()
        env.update({"TEMP": str(cls.fixture), "TMP": str(cls.fixture), "KERMARIA_DETACHED_FIXTURES": str(cls.fixture), "PYTHONDONTWRITEBYTECODE": "1"})
        encoded = base64.b64encode(GENERATOR.encode("utf-16-le")).decode("ascii")
        subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                       text=True, capture_output=True, check=True, timeout=60, env=env)
        cls.manifest = (cls.fixture / "manifest.json").read_bytes()
        cls.valid = (cls.fixture / "valid.p7s").read_bytes()

    def pair(self, signature=None, manifest=None):
        directory = Path(tempfile.mkdtemp(prefix="pair-", dir=self.fixture))
        (directory / "manifest.json").write_bytes(self.manifest if manifest is None else manifest)
        (directory / "manifest.p7s").write_bytes(self.valid if signature is None else signature)
        return directory

    def test_real_pair_and_commercial_gate(self):
        directory = self.pair()
        result = audit.inspect(directory, True)
        self.assertEqual(result["knownValueGate"], "PASS", result["findings"])
        signature = next(x for x in result["files"] if x["path"] == "manifest.p7s")
        self.assertEqual(len(signature["labVerifiedCertificateDer"]), 1)
        self.assertIn("labVerifiedSignerIdentifier", signature)
        manifest = next(x for x in result["files"] if x["path"] == "manifest.json")
        self.assertNotIn("labVerifiedCertificateDer", manifest)
        commercial = audit.inspect(directory)
        self.assertEqual(commercial["knownValueGate"], "FAIL")
        self.assertNotIn("auditMode", commercial)

    def test_manifest_signature_or_extra_data_are_rejected(self):
        cases = [(self.valid, self.manifest+b" "), (self.valid+b"x", self.manifest)]
        altered = bytearray(self.valid); altered[-1] ^= 1; cases.append((bytes(altered), self.manifest))
        _, sid, _ = audit._detached_cms_structure(self.valid)
        altered_sid = bytearray(self.valid); altered_sid[sid[1]-1] ^= 1; cases.append((bytes(altered_sid), self.manifest))
        malformed = bytearray(self.valid); malformed[1] = 0x80; cases.append((bytes(malformed), self.manifest))
        for name in ("foreign", "multiple", "attached", "extra", "unsigned"):
            cases.append(((self.fixture / (name + ".p7s")).read_bytes(), self.manifest))
        for signature, manifest in cases:
            with self.subTest(signature_length=len(signature), manifest_length=len(manifest)):
                result = audit.inspect(self.pair(signature, manifest), True)
                self.assertEqual(result["knownValueGate"], "FAIL")
                self.assertIn("lab_detached_signature_verification_unavailable", {x["rule"] for x in result["findings"]})
                self.assertFalse(any("labVerifiedCertificateDer" in item for item in result["files"]))

    def test_chain_failure_and_missing_pair_fail_closed(self):
        directory = self.pair()
        with patch.object(audit.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "verifier")):
            result = audit.inspect(directory, True)
        self.assertEqual(result["knownValueGate"], "FAIL")
        missing = Path(tempfile.mkdtemp(prefix="missing-", dir=self.fixture))
        (missing / "manifest.p7s").write_bytes(self.valid)
        self.assertEqual(audit.inspect(missing, True)["knownValueGate"], "FAIL")
        false_response = subprocess.CompletedProcess([], 0, stdout=json.dumps({"manifestSha256": "0" * 64,
            "signatureSha256": "0" * 64, "certificates": []}), stderr="")
        with patch.object(audit.subprocess, "run", return_value=false_response):
            self.assertEqual(audit.inspect(directory, True)["knownValueGate"], "FAIL")

    def test_boundaries_and_full_payload_path_findings(self):
        data = b"xxhome.bzhyy"; pattern = re.compile("home\\.bzh"); views = [(data.decode("latin1"), None)]
        self.assertFalse(audit._lab_matches(data, [(2, 10)], pattern, views))
        for ranges in ([(3, 10)], [(2, 9)], [(0, 2), (10, 12)]):
            self.assertTrue(audit._lab_matches(data, ranges, pattern, views))
        directory = self.pair()
        (directory / "org-lab").mkdir()
        (directory / "org-lab" / "payload.txt").write_text("neutral", encoding="utf-8")
        (directory / "other.txt").write_text("home.bzh", encoding="utf-8")
        result = audit.inspect(directory, True)
        self.assertEqual(result["knownValueGate"], "FAIL")
        self.assertTrue(any(x["rule"] == "personal_lab" and x["path"].startswith("org-lab") for x in result["findings"]))
        self.assertTrue(any(x["rule"] == "personal_domain" and x["path"] == "other.txt" for x in result["findings"]))

    def test_hardlinked_or_redirected_pair_refused(self):
        directory = self.pair()
        os.link(directory / "manifest.p7s", directory / "additional.bin")
        result = audit.inspect(directory, True)
        self.assertEqual(result["knownValueGate"], "FAIL")
        self.assertIn("lab_detached_signature_verification_unavailable", {x["rule"] for x in result["findings"]})
        with patch.object(Path, "is_junction", return_value=True):
            with self.assertRaises(ValueError): audit.inspect(self.pair(), True)

    def test_pair_name_ambiguity_refused(self):
        directory = self.pair()
        (directory / "manifest.json").rename(directory / "temporary-name.json")
        (directory / "temporary-name.json").rename(directory / "Manifest.json")
        result = audit.inspect(directory, True)
        self.assertEqual(result["knownValueGate"], "FAIL")
        self.assertIn("lab_detached_signature_verification_unavailable", {x["rule"] for x in result["findings"]})

    def test_locked_pair_denies_replacement(self):
        directory = self.pair()
        with audit._locked_detached_file(directory / "manifest.json"), audit._locked_detached_file(directory / "manifest.p7s"):
            for name in ("manifest.json", "manifest.p7s"):
                with self.assertRaises(OSError):
                    with (directory / name).open("wb"):
                        self.fail("locked file was writable")

    def test_post_scan_handle_mismatch_does_not_publish_exemptions(self):
        directory = self.pair()
        verify = audit._verify_detached_handle
        calls = 0
        def changed(path, stream):
            nonlocal calls
            calls += 1
            if calls == 5:
                raise ValueError("simulated substitution after verification")
            return verify(path, stream)
        with patch.object(audit, "_verify_detached_handle", side_effect=changed):
            result = audit.inspect(directory, True)
        self.assertEqual(result["knownValueGate"], "FAIL")
        self.assertIn("lab_detached_signature_verification_unavailable", {x["rule"] for x in result["findings"]})
        self.assertFalse(any("labVerifiedCertificateDer" in item for item in result["files"]))

    def test_ipsec_real_pair_if_present(self):
        directory = ROOT.parent / "Kermaria VPN IPsec/.codex/builds/ipsec-lab-20261202-04/payload"
        if not (directory / "manifest.json").is_file() or not (directory / "manifest.p7s").is_file():
            self.skipTest("IPsec pair not available")
        with audit._locked_detached_file(directory / "manifest.json") as manifest, \
             audit._locked_detached_file(directory / "manifest.p7s") as signature:
            m, s = manifest.read(67108865), signature.read(1048577)
            ranges = audit._verified_detached_ranges(m, s)
            self.assertTrue(ranges)
            views = [(m.decode("latin1"), None), audit._utf16_view(m, 0), audit._utf16_view(m, 1)]
            self.assertFalse(any(audit._lab_matches(m, [], rule, views) for rule in audit.REGEX.values()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
