import ipaddress
import contextlib
import io
import os
import queue
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pathlib import Path
from unittest.mock import patch

import run_encrypted_server as runner


class EncryptedServerTests(unittest.TestCase):
    def test_one_encrypted_key_serves_two_private_listeners(self):
        now = datetime.now(timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB_ONLY CA")])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
              .sign(ca_key, hashes.SHA256()))
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        a, b = runner.private_endpoint("198.18.10.1:4433"), runner.private_endpoint("198.18.20.1:4433")
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server.lab.invalid")]))
                .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(a), x509.IPAddress(b)]), False)
                .sign(ca_key, hashes.SHA256()))
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(b"test-password-strong"))
        der = runner.decrypt_server_key(pem, b"test-password-strong",
                                        cert.public_bytes(serialization.Encoding.DER),
                                        ca.public_bytes(serialization.Encoding.DER), [a, b])
        self.assertEqual(serialization.load_der_private_key(der, password=None).public_key().public_numbers(),
                         key.public_key().public_numbers())
        der[:] = b"\x00" * len(der)
        with self.assertRaises(ValueError):
            runner.decrypt_server_key(pem, b"incorrect", cert.public_bytes(serialization.Encoding.DER),
                                      ca.public_bytes(serialization.Encoding.DER), [a, b])
        with self.assertRaises(ValueError):
            runner.decrypt_server_key(pem, b"test-password-strong", cert.public_bytes(serialization.Encoding.DER),
                                      ca.public_bytes(serialization.Encoding.DER), [a, ipaddress.ip_address("198.18.30.1")])
        with self.assertRaises(ValueError):
            runner.private_endpoint("192.168.1.1:4433")

    @unittest.skipUnless(os.environ.get("KVPN_TEST_SERVER_BIN"), "binaire serveur opt-in absent")
    def test_real_server_accepts_piped_key_and_binds_two_listeners(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "interop" / "tests"))
        import phase10_guest_fixture as fixture
        import phase10_split_mtls_windows_test as split

        with tempfile.TemporaryDirectory(prefix="kvp-core-key-stdin-") as temporary:
            root = Path(temporary)
            private = root / "private"
            empty = root / "empty"
            private.mkdir()
            empty.mkdir()
            split.protect(private)
            generated = {}
            with contextlib.redirect_stdout(io.StringIO()), patch.object(
                fixture, "emit", side_effect=lambda _, name, value: generated.update({name: value})
            ):
                fixture.main(empty, mac_a="7E:40:3C:AF:22:8E", mac_b="02:10:20:30:40:50",
                             crl_port=18080, _loopback_test=True)
            for name in ("ca.der", "server.der", "ca.crl", "policy.json", "policy.sig", "public.bin",
                         "policy-journal", "journal-key.bin"):
                (private / name).write_bytes(generated[name])
            environment = {key: value for key, value in os.environ.items() if not key.startswith("KVPN_LAB_")}
            environment.update(KVPN_LAB_POLICY_ORGANIZATION="lab-org",
                               KVPN_LAB_POLICY_STATE=str(private / "policy-journal"),
                               KVPN_LAB_POLICY_JOURNAL_KEY=str(private / "journal-key.bin"),
                               KVPN_LAB_REQUIRE_CLIENT_CRL="LAB_ONLY", KVPN_LAB_CLIENT_CRL=str(private / "ca.crl"))
            command = [os.environ["KVPN_TEST_SERVER_BIN"], "127.0.0.1:0", str(private / "server.der"), "-",
                       str(private / "ca.der"), str(private / "policy.json"), str(private / "policy.sig"),
                       str(private / "public.bin"), "--second-listen", "127.0.0.2:0"]
            key = serialization.load_der_private_key(generated["server.key.der"], password=None)
            encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.BestAvailableEncryption(b"test-password-strong"))
            plain = runner.decrypt_server_key(encrypted, b"test-password-strong", generated["server.der"],
                                              generated["ca.der"], [ipaddress.ip_address("127.0.0.1"),
                                                                     ipaddress.ip_address("127.0.0.2")], True)
            with patch.dict(os.environ, environment, clear=True):
                server = runner.start_server(command, plain, capture=True)
            self.assertTrue(all(value == 0 for value in plain), "Clé claire retenue après envoi")
            lines = queue.Queue()
            reader = threading.Thread(target=lambda: [lines.put(line.decode().strip()) for line in server.stdout],
                                      daemon=True)
            reader.start()
            try:
                first = lines.get(timeout=12)
                second = lines.get(timeout=12)
                self.assertTrue(first.startswith("LAB_ONLY READY 127.0.0.1:"), first)
                self.assertTrue(second.startswith("LAB_ONLY LISTEN 127.0.0.2:"), second)
            finally:
                if server.poll() is None:
                    server.terminate()
                server.wait(timeout=10)
                reader.join(timeout=2)
                server.stdout.close()
                server.stderr.close()


if __name__ == "__main__":
    unittest.main()
