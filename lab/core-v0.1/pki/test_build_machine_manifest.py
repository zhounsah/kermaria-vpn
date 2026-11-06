import hashlib
import json
import os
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

import build_machine_manifest as manifest


class BuildMachineManifestTests(unittest.TestCase):
    def test_public_v2_manifest_and_refusals(self):
        now = datetime.now(timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB_ONLY CA")])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
              .sign(ca_key, hashes.SHA256()))
        client_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        client_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "org-lab"),
                                 x509.NameAttribute(NameOID.COMMON_NAME, "client-1")])
        client = (x509.CertificateBuilder().subject_name(client_name).issuer_name(ca_name)
                  .public_key(client_key.public_key()).serial_number(x509.random_serial_number())
                  .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=2))
                  .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                  .sign(ca_key, hashes.SHA256()))
        ca_der = ca.public_bytes(serialization.Encoding.DER)
        client_der = client.public_bytes(serialization.Encoding.DER)
        with tempfile.TemporaryDirectory() as directory:
            ca_path = Path(directory) / "ca.der"
            client_path = Path(directory) / "client.der"
            ca_path.write_bytes(ca_der)
            client_path.write_bytes(client_der)
            ca_hash = hashlib.sha256(ca_der).hexdigest().upper()
            client_hash = hashlib.sha256(client_der).hexdigest().upper()
            request = {"Version": 2, "Revision": 1, "Organization": "org-lab", "Profiles": [{
                "Id": "client-1", "DisplayName": "Client 1", "AuthorizedSids": ["S-1-5-21-1-2-3-1001"],
                "Settings": {"LOCAL_IP": "198.18.10.2", "REMOTE_IP": "198.18.10.1", "REMOTE_PORT": "4433",
                             "LUID": "1", "INSTANCE_ID": "1" * 32, "MAC": "020000000001",
                             "ORGANIZATION": "org-lab", "HUB": "hub-lab", "PORT": "1", "VLAN": "10",
                             "SERVER_NAME": "kvp-p10-server.lab.invalid"},
                "ClientCertificateDerPath": str(client_path), "ClientCertificateSha256": client_hash}]}
            result = manifest.build(request, str(ca_path), ca_hash)
            profile = result["Profiles"][0]
            self.assertEqual(set(profile["Settings"]), manifest.SETTING_KEYS | {"ROOT_SHA256", "CLIENT_SHA256"})
            self.assertEqual(profile["Settings"]["CLIENT_SHA256"], client_hash)
            self.assertEqual(profile["Settings"]["ROOT_SHA256"], ca_hash)
            self.assertNotIn("Path", str(result))
            source_path = Path(directory) / "request.json"
            output_path = Path(directory) / "profiles.json"
            source_path.write_text(json.dumps(request), encoding="utf-8")
            command = [sys.executable, str(Path(manifest.__file__)), "--source", str(source_path),
                       "--ca-der", str(ca_path), "--ca-sha256", ca_hash, "--output", str(output_path)]
            created = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(created.returncode, 0, created.stderr)
            self.assertEqual(json.loads(output_path.read_text(encoding="utf-8")), result)
            self.assertEqual(json.loads(created.stdout)["manifest_sha256"],
                             hashlib.sha256(output_path.read_bytes()).hexdigest().upper())
            if os.environ.get("KVPN_TEST_AGENT_PARSER") == "1":
                root = Path(__file__).resolve().parents[3]
                project = root / "windows/client/Kermaria.Agent.Tests/Kermaria.Agent.Tests.csproj"
                parsed = subprocess.run(["dotnet", "run", "--project", str(project), "-c", "Release", "--",
                                         "--manifest-json", str(output_path)], cwd=root, capture_output=True, text=True,
                                        timeout=90)
                self.assertEqual(parsed.returncode, 0, parsed.stdout + parsed.stderr)
                self.assertIn("PASS: manifeste public v2", parsed.stdout)
            repeated = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual(json.loads(output_path.read_text(encoding="utf-8")), result)
            with self.assertRaisesRegex(ValueError, "Empreinte"):
                manifest.build(request, str(ca_path), "0" * 64)
            request["Profiles"][0]["Id"] = "other"
            with self.assertRaisesRegex(ValueError, "Identité"):
                manifest.build(request, str(ca_path), ca_hash)


if __name__ == "__main__":
    unittest.main()
