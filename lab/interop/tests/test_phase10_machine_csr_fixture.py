#!/usr/bin/env python3
"""Machine CSR issuance is public-only in the isolated LAB_ONLY fixture."""
import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, padding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import phase10_guest_fixture as fixture


def make_csr(path, profile, organization="lab-org"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, profile),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization)])
    request = (x509.CertificateSigningRequestBuilder().subject_name(subject)
               .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
               .sign(key, hashes.SHA256()))
    path.write_bytes(request.public_bytes(serialization.Encoding.PEM))
    return key


class MachineCsrFixtureTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "autorité machine réservée au laboratoire Windows")
    def test_issued_certificates_bind_to_csr_without_private_exports(self):
        private_parent = Path(os.environ["LOCALAPPDATA"]) / "KermariaVPN" / "Phase10PolicySigning"
        private_parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="kvp-machine-ca-", dir=private_parent) as authority, tempfile.TemporaryDirectory(prefix="kvp-csr-lab-") as directory:
            fixture.create_machine_authority(authority)
            base = Path(directory)
            paths = [base / "A.csr.pem", base / "B.csr.pem"]
            keys = [make_csr(paths[0], "qual-lab"), make_csr(paths[1], "c2-lab")]
            destination = base / "fixture"
            destination.mkdir()
            fixture.main(destination, csr_a=paths[0], csr_b=paths[1],
                         machine_ca_source=authority, _loopback_test=True)
            policy = json.loads((destination / "policy.json").read_text())
            ed25519.Ed25519PublicKey.from_public_bytes((destination / "public.bin").read_bytes()).verify(
                (destination / "policy.sig").read_bytes(), (destination / "policy.json").read_bytes())
            root = x509.load_der_x509_certificate((destination / "ca.der").read_bytes())
            for index, letter in enumerate("AB"):
                public = (destination / ("client" + letter + ".der")).read_bytes()
                cert = x509.load_der_x509_certificate(public)
                root.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                         padding.PKCS1v15(), cert.signature_hash_algorithm)
                self.assertEqual(cert.public_key().public_numbers(), keys[index].public_key().public_numbers())
                self.assertEqual(policy["bindings"][index]["certificate_der"], list(public))
                self.assertFalse((destination / ("client" + letter + ".key.der")).exists())
            self.assertEqual((destination / "ca.der").read_bytes(), (Path(authority) / "ca.der").read_bytes())

    def test_rejects_foreign_organization_and_modified_signature(self):
        with tempfile.TemporaryDirectory(prefix="kvp-csr-reject-") as directory:
            path = Path(directory) / "request.csr.pem"
            make_csr(path, "qual-lab", organization="another-org")
            with self.assertRaises(ValueError):
                fixture.load_machine_csr(path)
            make_csr(path, "qual-lab")
            der = bytearray(x509.load_pem_x509_csr(path.read_bytes()).public_bytes(serialization.Encoding.DER))
            der[-1] ^= 1
            path.write_bytes(b"-----BEGIN CERTIFICATE REQUEST-----\n" +
                             base64.encodebytes(der) +
                             b"-----END CERTIFICATE REQUEST-----\n")
            with self.assertRaises(ValueError):
                fixture.load_machine_csr(path)


if __name__ == "__main__":
    unittest.main()
