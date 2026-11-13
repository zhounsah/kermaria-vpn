import json
import ipaddress
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import enrollment as e


class EnrollmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now = e.now_utc()
        cls.key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Kermaria test CA")])
        cls.ca = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(cls.key.public_key())
                  .serial_number(x509.random_serial_number()).not_valid_before(cls.now-timedelta(hours=1))
                  .not_valid_after(cls.now+timedelta(days=2)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                  .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
                  .sign(cls.key, hashes.SHA256()))
        cls.ca_hash = e.digest(cls.ca.public_bytes(serialization.Encoding.DER))
        cls.client = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "org-lab"), x509.NameAttribute(NameOID.COMMON_NAME, "client-1")])
        cls.csr = (x509.CertificateSigningRequestBuilder().subject_name(subject)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                   .sign(cls.client, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        cls.crl = e.make_crl(cls.ca, cls.key, None, [], cls.now)

    def make_client(self, **changes):
        args = dict(csr_bytes=self.csr, expected_csr=e.digest(self.csr), org="org-lab", profile="client-1", ca=self.ca,
                    key=self.key, expected_ca=self.ca_hash, crl=self.crl, url="http://198.18.10.1/ca.crl", hours=8, now=self.now)
        args.update(changes)
        return e.issue(**args)

    def test_issue_binds_csr_and_online_crl(self):
        cert = self.make_client()
        csr = x509.load_pem_x509_csr(self.csr)
        self.assertEqual(cert.subject.public_bytes(), csr.subject.public_bytes())
        self.assertEqual(e.public_bytes(cert.public_key()), e.public_bytes(self.client.public_key()))
        self.assertEqual([ExtendedKeyUsageOID.CLIENT_AUTH], list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value))
        self.assertEqual("http://198.18.10.1/ca.crl", cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value[0].full_name[0].value)
        self.ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))

    def test_issue_supports_both_private_crl_segments(self):
        urls = ["http://198.18.10.1:18080/lab.crl", "http://198.18.20.1:18080/lab.crl"]
        cert = self.make_client(url=urls)
        points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        self.assertEqual(urls, [name.value for name in points[0].full_name])
        for invalid in ([], [urls[0], urls[0]], [*urls, "http://198.18.30.1/lab.crl"],
                        [urls[0], "http://192.168.1.1/lab.crl"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.make_client(url=invalid)

    def test_two_server_csr_certificates_bind_private_underlays(self):
        name = "kvp-p10-server.lab.invalid"
        ips = ["198.18.10.1", "198.18.20.1"]
        def csr_for(key):
            return (x509.CertificateSigningRequestBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(name),
                        *[x509.IPAddress(ipaddress.ip_address(value)) for value in ips]]), False)
                    .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        issued = []
        for segment, url in (("a", "http://198.18.10.1:18080/lab.crl"),
                             ("b", "http://198.18.20.1:18080/lab.crl")):
            with self.subTest(segment=segment):
                key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
                csr = csr_for(key)
                cert = e.issue_server(csr, e.digest(csr), name, ips, self.ca, self.key, self.ca_hash,
                                      self.crl, url, 8, self.now)
                self.ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                            ec.ECDSA(cert.signature_hash_algorithm))
                self.assertEqual(e.public_bytes(key.public_key()), e.public_bytes(cert.public_key()))
                self.assertEqual([ExtendedKeyUsageOID.SERVER_AUTH],
                                 list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value))
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                self.assertEqual([name], san.get_values_for_type(x509.DNSName))
                self.assertEqual([ipaddress.ip_address(value) for value in ips], san.get_values_for_type(x509.IPAddress))
                point = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value[0]
                self.assertEqual([url], [entry.value for entry in point.full_name])
                issued.append(e.digest(cert.public_bytes(serialization.Encoding.DER)))
        self.assertNotEqual(*issued)
        csr = csr_for(rsa.generate_private_key(public_exponent=65537, key_size=3072))
        urls = ["http://198.18.10.1:18080/lab.crl", "http://198.18.20.1:18080/lab.crl"]
        cert = e.issue_server(csr, e.digest(csr), name, ips, self.ca, self.key, self.ca_hash,
                              self.crl, urls, 8, self.now)
        decoded = x509.load_der_x509_certificate(cert.public_bytes(serialization.Encoding.DER))
        self.ca.public_key().verify(decoded.signature, decoded.tbs_certificate_bytes,
                                    ec.ECDSA(decoded.signature_hash_algorithm))
        self.assertEqual(e.public_bytes(decoded.public_key()), e.public_bytes(x509.load_pem_x509_csr(csr).public_key()))
        self.assertEqual([ipaddress.ip_address(value) for value in ips],
                         decoded.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress))
        points = decoded.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        self.assertEqual(urls, [entry.value for entry in points[0].full_name])
        for changed in ({"expected_csr": "0"*64}, {"server_name": "prod.example"},
                        {"server_ips": ["198.18.10.1", "192.168.1.1"]},
                        *({"url": value} for value in (
                            [], [urls[0], urls[0]], [*urls, urls[0]],
                            ["http://198.18.10.1/lab.crl", "http://198.18.10.1:80/lab.crl"],
                            [urls[0], "http://192.168.1.1:18080/lab.crl"],
                            [urls[0], "http://198.18.20.1:0/lab.crl"],
                            [urls[0], "http://198.18.20.1:65536/lab.crl"],
                            [urls[0], "http://198.18.20.1:18080/lab.crl?x=1"],
                            [urls[0], "http://user@198.18.20.1:18080/lab.crl"],
                            [urls[0], "http://198.18.20.1:18080/lab.crl\n"],
                        ))):
            args = dict(csr_bytes=csr, expected_csr=e.digest(csr), server_name=name, server_ips=ips,
                        ca=self.ca, key=self.key, expected_ca=self.ca_hash, crl=self.crl,
                        url="http://198.18.10.1:18080/lab.crl", hours=8, now=self.now)
            args.update(changed)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                e.issue_server(**args)

    def test_issuance_refuses_unapproved_inputs(self):
        for change in ({"expected_csr": "0"*64}, {"profile": "other"}, {"org": "other"}, {"expected_ca": "0"*64},
                       {"url": "http://example.com/crl"}, {"hours": 25}, {"now": self.now+timedelta(days=1)}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.make_client(**change)
        damaged = bytearray(self.csr)
        index = damaged.index(b"\n") + 10
        damaged[index] = ord("A") if damaged[index] != ord("A") else ord("B")
        with self.assertRaises((ValueError, InvalidSignature)):
            self.make_client(csr_bytes=bytes(damaged), expected_csr=e.digest(damaged))
        extra = self.csr + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        with self.assertRaises(ValueError):
            self.make_client(csr_bytes=extra, expected_csr=e.digest(extra))

    def test_crl_revision_keeps_previous_revocations(self):
        first = self.make_client()
        second = self.make_client()
        crl1 = e.make_crl(self.ca, self.key, self.crl, [first.serial_number], self.now)
        crl2 = e.make_crl(self.ca, self.key, crl1, [second.serial_number], self.now)
        e.verify_crl(crl2, self.ca, self.now)
        self.assertEqual({first.serial_number, second.serial_number}, {r.serial_number for r in crl2})
        self.assertEqual(3, crl2.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number)
        with self.assertRaises(ValueError):
            e.verify_crl(crl2, self.ca, self.now + timedelta(hours=13))

    def policy(self):
        cert = self.make_client().public_bytes(serialization.Encoding.DER)
        return {"version": 2, "lab_only": True, "organization_id": "org-lab", "revision": 1,
                "issued_at": int(self.now.timestamp())-1, "expires_at": int(self.now.timestamp())+3600,
                "revoked_subjects": [], "max_sessions": 1, "queue_capacity": 16,
                "bindings": [{"certificate_der": list(cert), "organization_id": "org-lab", "hub_id": "hub",
                              "port_id": 1, "vlan_id": 10, "source_mac": [2, 0, 0, 0, 0, 1]}], "rules": []}

    def test_sign_pin_revisions_and_revocation(self):
        key = ed25519.Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        pin = e.digest(public)
        policy = self.policy()
        encode = lambda p: json.dumps(p, separators=(",", ":")).encode()
        doc1 = encode(policy)
        sig1, pub1 = e.sign_policy(doc1, e.digest(doc1), key, pin, None, int(self.now.timestamp()))
        self.assertEqual(policy, e.verify_policy(doc1, sig1, pub1, pin))
        with self.assertRaises(ValueError):
            e.verify_policy(doc1, sig1, pub1, "0"*64)
        with self.assertRaises(InvalidSignature):
            e.verify_policy(doc1+b" ", sig1, pub1, pin)
        policy["revision"] = 2
        policy["revoked_subjects"] = [e.digest(bytes(policy["bindings"][0]["certificate_der"]))]
        doc2 = encode(policy)
        sig2, pub2 = e.sign_policy(doc2, e.digest(doc2), key, pin, (doc1, sig1, pub1), int(self.now.timestamp()))
        policy["revision"] = 3
        policy["revoked_subjects"] = []
        doc3 = encode(policy)
        with self.assertRaises(ValueError):
            e.sign_policy(doc3, e.digest(doc3), key, pin, (doc2, sig2, pub2), int(self.now.timestamp()))
        with self.assertRaises(ValueError):
            e.sign_policy(doc1, e.digest(doc1), key, pin, (doc2, sig2, pub2), int(self.now.timestamp()))

    def test_secret_must_exist_and_be_encrypted(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "key.pem"
            with self.assertRaises(OSError):
                e.load_secret(path, b"passphrase")
            path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            with self.assertRaises(ValueError):
                e.load_secret(path, b"passphrase")
            path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"passphrase")))
            self.assertEqual(e.public_bytes(self.key.public_key()), e.public_bytes(e.load_secret(path, b"passphrase").public_key()))
            with self.assertRaises(ValueError):
                e.load_secret(path, b"wrong")
            with self.assertRaises(ValueError):
                e.load_secret(Path(__file__), b"passphrase")

    def test_two_client_policy_and_partial_or_colliding_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            cert1, cert2 = root / "one.der", root / "two.der"
            cert1.write_bytes(self.make_client().public_bytes(serialization.Encoding.DER))
            cert2.write_bytes(self.make_client().public_bytes(serialization.Encoding.DER))
            def run(extra, output):
                argv = ["enrollment.py", "--scope", "LAB_ONLY", "prepare-policy", "--certificate", str(cert1),
                        "--organization", "org-lab", "--hub", "hub", "--mac", "020000000001",
                        "--port", "1", "--vlan", "10", "--output", str(output), *extra]
                with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return e.main()
            opts = ["--second-certificate", str(cert2), "--second-port", "2", "--second-mac", "020000000002"]
            self.assertEqual(0, run(opts, root / "ok.json"))
            policy = json.loads((root / "ok.json").read_bytes())
            self.assertEqual(2, policy["max_sessions"])
            self.assertEqual({(1, 2), (2, 1)}, {(r["from_port"], r["to_port"]) for r in policy["rules"]})
            self.assertEqual([cert1.read_bytes(), cert2.read_bytes()], [bytes(b["certificate_der"]) for b in policy["bindings"]])
            self.assertEqual(1, run(opts[:2], root / "partial.json"))
            self.assertEqual(1, run(["--second-certificate", str(cert2), "--second-port", "1", "--second-mac", "020000000002"], root / "collision.json"))
            self.assertFalse((root / "collision.json").exists())

    @unittest.skipUnless(shutil.which("dotnet"), "SDK .NET absent")
    def test_dotnet_csr_and_exact_subject(self):
        # Même construction CertificateRequest que MachineEnrollmentLab.CreateCsr.
        source = r'''using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System;
using System.IO;
if (args[0] == "csr") {
    using RSA rsa = RSA.Create(3072);
    var request = new CertificateRequest(new X500DistinguishedName("CN=client-1, O=org-lab"), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
    File.WriteAllText(args[1], request.CreateSigningRequestPem());
} else {
    using var cert = X509CertificateLoader.LoadCertificateFromFile(args[1]);
    var expected = new X500DistinguishedName("CN=client-1, O=org-lab");
    if (!cert.SubjectName.RawData.AsSpan().SequenceEqual(expected.RawData)) Environment.Exit(1);
}'''
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "probe.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>', encoding="utf-8")
            (root / "Program.cs").write_text(source, encoding="utf-8")
            csr_path, cert_path = root / "public.csr.pem", root / "public.der"
            run = lambda *args: subprocess.run(["dotnet", "run", "--project", str(root / "probe.csproj"), "--", *map(str, args)], capture_output=True, timeout=45)
            result = run("csr", csr_path)
            self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
            csr_bytes = csr_path.read_bytes()
            cert = self.make_client(csr_bytes=csr_bytes, expected_csr=e.digest(csr_bytes))
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.DER))
            result = run("verify", cert_path)
            self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))

    def test_cli_publication_and_revocation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ca_path, ca_key = root / "ca.der", root / "ca-key.pem"
            ca_path.write_bytes(self.ca.public_bytes(serialization.Encoding.DER))
            ca_key.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.BestAvailableEncryption(b"passphrase")))
            signer = ed25519.Ed25519PrivateKey.generate()
            signer_key = root / "signer-key.pem"
            signer_key.write_bytes(signer.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.BestAvailableEncryption(b"passphrase")))
            public = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            signer_pin = e.digest(public)
            csr_path, cert_path = root / "client.csr", root / "client.der"
            csr_path.write_bytes(self.csr)
            ca_options = ["--ca-cert", str(ca_path), "--ca-key", str(ca_key), "--ca-sha256", self.ca_hash]
            def call(*args):
                stdout, stderr = io.StringIO(), io.StringIO()
                with patch.object(sys, "argv", ["enrollment.py", "--scope", "LAB_ONLY", *map(str, args)]), \
                     patch.object(e.getpass, "getpass", return_value="passphrase"), \
                     contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    result = e.main()
                self.assertEqual(0, result, stderr.getvalue())
                self.assertNotIn("passphrase", stdout.getvalue() + stderr.getvalue())
            crl = root / "crl.der"
            call("crl", *ca_options, "--initial", "--output", crl)
            server_name = "kvp-p10-server.lab.invalid"
            server_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            server_csr = (x509.CertificateSigningRequestBuilder()
                          .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_name)]))
                          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                          .add_extension(x509.SubjectAlternativeName([x509.DNSName(server_name),
                              x509.IPAddress(ipaddress.ip_address("198.18.10.1")),
                              x509.IPAddress(ipaddress.ip_address("198.18.20.1"))]), False)
                          .sign(server_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
            server_csr_path, server_cert_path = root / "server.csr", root / "server.der"
            server_csr_path.write_bytes(server_csr)
            call("issue-server", *ca_options, "--csr", server_csr_path, "--csr-sha256", e.digest(server_csr),
                 "--server-name", server_name, "--server-ip", "198.18.10.1", "--server-ip", "198.18.20.1",
                 "--crl", crl, "--crl-url", "http://198.18.10.1:18080/lab.crl",
                 "--crl-url", "http://198.18.20.1:18080/lab.crl", "--output", server_cert_path)
            server_cert = x509.load_der_x509_certificate(server_cert_path.read_bytes())
            self.assertEqual(server_name, server_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)
            self.ca.public_key().verify(server_cert.signature, server_cert.tbs_certificate_bytes,
                                        ec.ECDSA(server_cert.signature_hash_algorithm))
            points = server_cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
            self.assertEqual(["http://198.18.10.1:18080/lab.crl", "http://198.18.20.1:18080/lab.crl"],
                             [entry.value for entry in points[0].full_name])
            call("issue", *ca_options, "--csr", csr_path, "--csr-sha256", e.digest(self.csr), "--organization", "org-lab",
                 "--profile", "client-1", "--crl", crl, "--crl-url", "http://198.18.10.1/ca.crl", "--output", cert_path)
            first = root / "first"
            first.mkdir()
            policy = first / "policy.json"
            call("prepare-policy", "--certificate", cert_path, "--organization", "org-lab", "--hub", "hub", "--mac", "020000000001",
                 "--port", "1", "--vlan", "10", "--output", policy)
            sig, pub = first / "policy.sig", first / "policy-public.bin"
            call("sign-policy", "--document", policy, "--document-sha256", e.digest(policy.read_bytes()), "--key", signer_key,
                 "--signer-sha256", signer_pin, "--initial", "--output-signature", sig, "--output-public", pub)
            call("verify-policy", "--document", policy, "--signature", sig, "--public", pub, "--signer-sha256", signer_pin)
            second = root / "second"
            second.mkdir()
            new_policy = second / "policy.json"
            call("prepare-revocation", "--previous-dir", first, "--signer-sha256", signer_pin, "--certificate", cert_path, "--output", new_policy)
            call("sign-policy", "--document", new_policy, "--document-sha256", e.digest(new_policy.read_bytes()), "--key", signer_key,
                 "--signer-sha256", signer_pin, "--previous-dir", first, "--output-signature", second/"policy.sig", "--output-public", second/"policy-public.bin")
            call("crl", *ca_options, "--previous-crl", crl, "--revoke-cert", cert_path, "--output", root/"next.crl")
            cert = x509.load_der_x509_certificate(cert_path.read_bytes())
            final_crl = x509.load_der_x509_crl((root/"next.crl").read_bytes())
            self.assertIsNotNone(final_crl.get_revoked_certificate_by_serial_number(cert.serial_number))
            self.assertIn(e.digest(cert_path.read_bytes()), json.loads(new_policy.read_bytes())["revoked_subjects"])

    def test_encrypted_ca_secret_from_redirected_stdin(self):
        # The persistent LAB authority stores an encrypted PKCS#8 key and a
        # DPAPI-wrapped envelope. Only the envelope bytes reach this CLI.
        password = b"p" * 64
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ca_path, key_path, crl_path = (root / name for name in ("ca.der", "ca-key.pem", "initial.crl"))
            ca_path.write_bytes(self.ca.public_bytes(serialization.Encoding.DER))
            key_path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password)))
            args = ["enrollment.py", "--scope", "LAB_ONLY", "--password-stdin", "crl",
                    "--ca-cert", str(ca_path), "--ca-key", str(key_path),
                    "--ca-sha256", self.ca_hash, "--initial", "--output", str(crl_path)]
            stdout, stderr = io.StringIO(), io.StringIO()
            stream = io.TextIOWrapper(io.BytesIO(password + b"\n"))
            with patch.object(sys, "argv", args), patch.object(sys, "stdin", stream), \
                 contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(0, e.main(), stderr.getvalue())
            self.assertNotIn(password.decode(), stdout.getvalue() + stderr.getvalue())
            e.verify_crl(x509.load_der_x509_crl(crl_path.read_bytes()), self.ca, e.now_utc())
            with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"short\n"))):
                with self.assertRaises(ValueError):
                    e.secret_password(True)

    @unittest.skipUnless(os.environ.get("KVPN_TEST_RUST") == "1", "validation Rust facultative")
    def test_real_rust_policy_validator(self):
        cargo = Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
        crate = Path(__file__).resolve().parents[3] / "crates" / "kvp-policy"
        rust = r'''use kvp_policy::{RevisionStore, VerifiedPolicy};
use std::{fs, path::Path, time::{SystemTime, UNIX_EPOCH}};
fn main() {
    let p = std::env::args().nth(1).unwrap(); let p = Path::new(&p);
    let load = |name: &str| fs::read(p.join(name)).unwrap();
    let public = load("public"); let cert = load("client"); let cert2 = load("client2");
    fs::write(p.join("journal"), b"").unwrap();
    let mut store = RevisionStore::open(&p.join("journal"), "org-lab", &public, &[7u8;32]).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let first = VerifiedPolicy::verify_and_commit(&load("p1"), &load("s1"), &public, "org-lab", now, &mut store).unwrap();
    assert_eq!(first.authorize("org-lab", "hub", &cert, now).unwrap().port_id, 1);
    assert_eq!(first.authorize("org-lab", "hub", &cert2, now).unwrap().port_id, 2);
    let second = VerifiedPolicy::verify_and_commit(&load("p2"), &load("s2"), &public, "org-lab", now, &mut store).unwrap();
    assert!(second.authorize("org-lab", "hub", &cert, now).is_err());
    assert_eq!(second.authorize("org-lab", "hub", &cert2, now).unwrap().port_id, 2);
    assert!(VerifiedPolicy::verify_and_commit(&load("p1"), &load("s1"), &public, "org-lab", now, &mut store).is_err());
}'''
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/"src").mkdir()
            (root/"Cargo.toml").write_text('[package]\nname="kvp-pki-probe"\nversion="0.1.0"\nedition="2021"\n[dependencies]\nkvp-policy={path="'+crate.as_posix()+'"}\n', encoding="utf-8")
            (root/"src"/"main.rs").write_text(rust, encoding="utf-8")
            policy = self.policy()
            cert = bytes(policy["bindings"][0]["certificate_der"])
            client2_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            client2_subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "org-lab"),
                                         x509.NameAttribute(NameOID.COMMON_NAME, "client-2")])
            csr2 = (x509.CertificateSigningRequestBuilder().subject_name(client2_subject)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                    .sign(client2_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
            cert2 = self.make_client(csr_bytes=csr2, expected_csr=e.digest(csr2), profile="client-2")
            cert2_der = cert2.public_bytes(serialization.Encoding.DER)
            policy["max_sessions"] = 2
            policy["bindings"].append({"certificate_der": list(cert2_der), "organization_id": "org-lab", "hub_id": "hub",
                                       "port_id": 2, "vlan_id": 10, "source_mac": [2, 0, 0, 0, 0, 2]})
            policy["rules"] = [{"organization_id": "org-lab", "hub_id": "hub", "from_port": source, "to_port": dest}
                               for source, dest in ((1, 2), (2, 1))]
            e.validate_policy(policy, int(self.now.timestamp()))
            key = ed25519.Ed25519PrivateKey.generate()
            public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            pin = e.digest(public)
            doc1 = json.dumps(policy, separators=(",", ":")).encode()
            sig1, _ = e.sign_policy(doc1, e.digest(doc1), key, pin, None, int(self.now.timestamp()))
            policy["revision"] = 2
            policy["revoked_subjects"] = [e.digest(cert)]
            doc2 = json.dumps(policy, separators=(",", ":")).encode()
            sig2, _ = e.sign_policy(doc2, e.digest(doc2), key, pin, (doc1, sig1, public), int(self.now.timestamp()))
            for name, data in (("p1", doc1), ("s1", sig1), ("p2", doc2), ("s2", sig2),
                               ("public", public), ("client", cert), ("client2", cert2_der)):
                (root/name).write_bytes(data)
            result = subprocess.run([str(cargo), "run", "--offline", "--quiet", "--manifest-path", str(root/"Cargo.toml"), "--", str(root)], capture_output=True, timeout=150)
            self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
