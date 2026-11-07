import ipaddress
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import enrollment as e
import init_authority


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        self.now = e.now_utc()
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ephemeral CA")])
        self.ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(self.now-timedelta(minutes=1))
                   .not_valid_after(self.now+timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                   .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
                   .sign(self.key, hashes.SHA256()))
        self.crl = e.make_crl(self.ca, self.key, None, [], self.now)
        self.identity = "urn:kermaria:update:LAB_ONLY:org-lab:11111111-1111-4111-8111-111111111111"
        self.ca_pin = e.digest(self.ca.public_bytes(serialization.Encoding.DER))

    def csr(self, role="client", key=None, subject=None, san=None, eku=None, algorithm=None):
        key = key or ec.generate_private_key(ec.SECP256R1())
        subject = subject or ("Kermaria Update LAB_ONLY" if role == "client" else "update-server")
        san = san or [x509.UniformResourceIdentifier(self.identity) if role == "client" else
                      x509.IPAddress(ipaddress.ip_address("198.18.30.1"))]
        eku = eku or [ExtendedKeyUsageOID.CLIENT_AUTH if role == "client" else ExtendedKeyUsageOID.SERVER_AUTH]
        return (x509.CertificateSigningRequestBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
                .add_extension(x509.SubjectAlternativeName(san), False)
                .add_extension(x509.ExtendedKeyUsage(eku), False)
                .sign(key, algorithm or hashes.SHA256()).public_bytes(serialization.Encoding.DER))

    def issue(self, csr, role="client", **changes):
        args = dict(csr_bytes=csr, expected_csr=e.digest(csr), role=role,
                    identity=self.identity if role == "client" else "update-server",
                    ca=self.ca, key=self.key, expected_ca=self.ca_pin, crl=self.crl,
                    url=["http://198.18.30.1/ca.crl"], hours=8, now=self.now)
        args.update(changes)
        return e.issue_updater(**args)

    def test_roles_bind_public_key_eku_san_and_crl(self):
        for role in ("client", "server"):
            with self.subTest(role=role):
                csr = self.csr(role)
                cert = self.issue(csr, role)
                self.ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
                self.assertEqual(e.public_bytes(cert.public_key()), e.public_bytes(x509.load_der_x509_csr(csr).public_key()))
                self.assertEqual(list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value),
                                 list(x509.load_der_x509_csr(csr).extensions.get_extension_for_class(x509.SubjectAlternativeName).value))
                self.assertEqual(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value),
                                 list(x509.load_der_x509_csr(csr).extensions.get_extension_for_class(x509.ExtendedKeyUsage).value))
                self.assertLessEqual(cert.not_valid_after_utc, self.now+timedelta(hours=8))

    def test_refusals(self):
        good = self.csr()
        altered = bytearray(good); altered[-1] ^= 1
        bad_csrs = [bytes(altered), good+b"extra", self.csr(subject="other"),
                    self.csr(san=[x509.UniformResourceIdentifier(self.identity+":other")]),
                    self.csr(san=[x509.UniformResourceIdentifier(self.identity), x509.DNSName("example.test")]),
                    self.csr(eku=[ExtendedKeyUsageOID.SERVER_AUTH]),
                    self.csr(key=ec.generate_private_key(ec.SECP384R1())),
                    self.csr(key=rsa.generate_private_key(public_exponent=65537, key_size=2048)),
                    self.csr(algorithm=hashes.SHA384())]
        for csr in bad_csrs:
            with self.subTest(csr=e.digest(csr)), self.assertRaises((ValueError, TypeError)):
                self.issue(csr)
        for change in ({"expected_csr": "0"*64}, {"expected_ca": "0"*64},
                       {"identity": self.identity.upper()}, {"identity": self.identity.replace("org-lab", "other")},
                       {"hours": 25}, {"now": self.now+timedelta(hours=13)},
                       {"url": ["http://192.168.1.1/ca.crl"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.issue(good, **change)
        with self.assertRaises(ValueError):
            e.ca_check(self.ca, self.key, self.ca_pin, self.now+timedelta(days=2))
        for san in ([x509.IPAddress(ipaddress.ip_address("198.18.30.2"))],
                    [x509.IPAddress(ipaddress.ip_address("198.18.30.1")), x509.DNSName("extra")]):
            with self.assertRaises(ValueError):
                self.issue(self.csr("server", san=san), "server")
        with self.assertRaises(ValueError):
            self.issue(self.csr("server", eku=[ExtendedKeyUsageOID.CLIENT_AUTH]), "server")

    def test_update_initializer_only_ca_and_crl(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = init_authority.initialize(root, "update-test-01", b"x"*48, "UpdateMtls")
            self.assertEqual(set(p.name for p in root.iterdir()), {"ca.der", "ca-key-encrypted.pem", "crl.der", "authority-public.json"})
            ca = x509.load_der_x509_certificate((root/"ca.der").read_bytes())
            crl = x509.load_der_x509_crl((root/"crl.der").read_bytes())
            e.verify_crl(crl, ca, e.now_utc())
            self.assertEqual(e.digest((root/"crl.der").read_bytes()), manifest["crl_sha256"])
            with self.assertRaises(ValueError):
                init_authority.initialize(root, "update-test-01", b"x"*48, "UpdateMtls")

    def test_cli_with_temporary_csr_and_encrypted_ca(self):
        password = b"ephemeral-test-password-abcdefghijklmnopqrstuvwxyz-012345"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"ca.der").write_bytes(self.ca.public_bytes(serialization.Encoding.DER))
            (root/"ca-key.pem").write_bytes(self.key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
            (root/"crl.der").write_bytes(self.crl.public_bytes(serialization.Encoding.DER))
            for role in ("client", "server"):
                csr = self.csr(role)
                (root/"request.der").write_bytes(csr)
                identity = (["--organization", "org-lab", "--client-id", self.identity.split(":")[-1]]
                            if role == "client" else ["--server-cn", "update-server"])
                command = [sys.executable, str(Path(e.__file__)), "--scope", "LAB_ONLY", "--password-stdin",
                           "issue-updater", "--ca-cert", str(root/"ca.der"), "--ca-key", str(root/"ca-key.pem"),
                           "--ca-sha256", self.ca_pin, "--csr", str(root/"request.der"),
                           "--csr-sha256", e.digest(csr), "--role", role, *identity,
                           "--crl", str(root/"crl.der"), "--crl-url", "http://198.18.30.1/ca.crl",
                           "--output", str(root/(role+".der"))]
                result = subprocess.run(command, input=password+b"\n", capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(x509.load_der_x509_certificate((root/(role+".der")).read_bytes()).subject,
                                 x509.load_der_x509_csr(csr).subject)
                repeated = subprocess.run(command, input=password+b"\n", capture_output=True)
                self.assertNotEqual(repeated.returncode, 0)
