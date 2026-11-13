import hashlib
import ipaddress
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import enrollment
import prepare_server_csr as prepare
import run_encrypted_server as runner


class PrepareServerCsrTests(unittest.TestCase):
    def test_csr_issued_certificate_and_encrypted_key_match(self):
        addresses = [ipaddress.ip_address("198.18.10.1"), ipaddress.ip_address("198.18.20.1")]
        name = "kvp-p10-server.lab.invalid"
        password = b"long-lab-only-test-password-with-40-bytes-01"
        key_pem, csr_pem = prepare.prepare(name, addresses, password)
        self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", key_pem)
        csr = x509.load_pem_x509_csr(csr_pem)
        self.assertTrue(csr.is_signature_valid)
        self.assertEqual(csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, name)
        self.assertEqual(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress), addresses)
        self.assertEqual(list(csr.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value), [ExtendedKeyUsageOID.SERVER_AUTH])
        self.assertEqual(csr.public_key().key_size, 3072)
        now = datetime.now(timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB_ONLY CA")])
        ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(ca_key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1))
              .not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
              .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
              .sign(ca_key, hashes.SHA256()))
        ca_der = ca.public_bytes(serialization.Encoding.DER)
        crl = enrollment.make_crl(ca, ca_key, None, [], now)
        urls = ["http://198.18.10.1:18080/lab.crl", "http://198.18.20.1:18080/lab.crl"]
        certificate = enrollment.issue_server(csr_pem, hashlib.sha256(csr_pem).hexdigest().upper(), name,
                                              [str(address) for address in addresses], ca, ca_key,
                                              hashlib.sha256(ca_der).hexdigest().upper(), crl, urls, 8, now)
        plain = runner.decrypt_server_key(key_pem, password, certificate.public_bytes(serialization.Encoding.DER),
                                          ca_der, addresses)
        self.assertEqual(serialization.load_der_private_key(plain, password=None).public_key().public_numbers(),
                         csr.public_key().public_numbers())
        plain[:] = b"\x00" * len(plain)
        for invalid_name, invalid_addresses, invalid_password in (
                ("prod.example", addresses, password), (name, addresses[:1] * 2, password),
                (name, addresses, b"short")):
            with self.assertRaises(ValueError):
                prepare.prepare(invalid_name, invalid_addresses, invalid_password)

    def test_cli_outputs_only_encrypted_key_and_public_csr(self):
        with tempfile.TemporaryDirectory() as directory:
            key_path, csr_path = Path(directory) / "server-encrypted.pem", Path(directory) / "server.csr.pem"
            command = [sys.executable, str(Path(prepare.__file__)), "--scope", "LAB_ONLY", "--password-stdin",
                       "--server-name", "kvp-p10-server.lab.invalid", "--listen-a", "198.18.10.1:4433",
                       "--listen-b", "198.18.20.1:4433", "--encrypted-key-output", str(key_path),
                       "--csr-output", str(csr_path)]
            result = subprocess.run(command, input=b"strong-lab-only-test-password-over-40-bytes\n",
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            output = json.loads(result.stdout)
            self.assertEqual(output["csr_sha256"], hashlib.sha256(csr_path.read_bytes()).hexdigest().upper())
            self.assertEqual(output["encrypted_key_sha256"], hashlib.sha256(key_path.read_bytes()).hexdigest().upper())
            self.assertNotIn(b"PRIVATE KEY", csr_path.read_bytes())
            self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", key_path.read_bytes())
            repeated = subprocess.run(command, input=b"strong-lab-only-test-password-over-40-bytes\n",
                                      capture_output=True, timeout=15)
            self.assertNotEqual(repeated.returncode, 0)

    def test_packaged_launcher_does_not_write_bytecode_beside_scripts(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory)
            for module in (prepare, runner):
                shutil.copy2(Path(module.__file__), tools / Path(module.__file__).name)
            result = subprocess.run([sys.executable, str(tools / "prepare_server_csr.py"), "--help"],
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertEqual(sorted(path.name for path in tools.iterdir()),
                             ["prepare_server_csr.py", "run_encrypted_server.py"])


if __name__ == "__main__":
    unittest.main()
