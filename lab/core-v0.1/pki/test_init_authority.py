import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

import enrollment as e
import init_authority as init


class AuthorityInitializationTests(unittest.TestCase):
    def test_encrypted_persistent_lab_authority_and_pins(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "issuer"
            root.mkdir()
            (root / "passphrase.dpapi").write_text("sealed-test-marker")
            password = b"test-only-secret-0123456789-abcdefghijklmnopqrstuvwxyz"
            manifest = init.initialize(root, "kvp-core-test-01", password)
            ca_der = (root / "ca.der").read_bytes()
            public = (root / "policy-public.bin").read_bytes()
            self.assertEqual(e.digest(ca_der), manifest["ca_sha256"])
            self.assertEqual(e.digest(public), manifest["policy_signer_sha256"])
            ca = x509.load_der_x509_certificate(ca_der)
            ca_private = (root / "ca-key-encrypted.pem").read_bytes()
            policy_private = (root / "policy-key-encrypted.pem").read_bytes()
            self.assertTrue(ca_private.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
            self.assertTrue(policy_private.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
            with self.assertRaises(TypeError):
                serialization.load_pem_private_key(ca_private, password=None)
            ca_key = serialization.load_pem_private_key(ca_private, password=password)
            self.assertIsInstance(ca_key, ec.EllipticCurvePrivateKey)
            e.ca_check(ca, ca_key, manifest["ca_sha256"], e.now_utc())
            signer = serialization.load_pem_private_key(policy_private, password=password)
            self.assertIsInstance(signer, ed25519.Ed25519PrivateKey)
            self.assertEqual(public, signer.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw))
            payload = b"lab-only-authority-test"
            signer.public_key().verify(signer.sign(payload), payload)
            ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
            with self.assertRaises(ValueError):
                init.initialize(root, "kvp-core-test-01", password)

    def test_refuses_git_and_weak_password(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "issuer"
            root.mkdir()
            with self.assertRaises(ValueError):
                init.initialize(root, "kvp-core-test-01", b"short")
            (Path(temporary) / ".git").mkdir()
            with self.assertRaises(ValueError):
                init.initialize(root, "kvp-core-test-01", b"x" * 48)
            self.assertEqual([], list(root.iterdir()))


if __name__ == "__main__":
    unittest.main()
