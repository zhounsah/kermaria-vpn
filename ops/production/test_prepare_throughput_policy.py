import json
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from prepare_throughput_policy import prepare


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.seed = self.key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        self.public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.policy = dict(version=2, lab_only=False, organization_id="fixture", revision=8,
                           issued_at=10, expires_at=100, queue_capacity=8,
                           bindings=[dict(organization_id="fixture", hub_id="hub", port_id=i) for i in (1, 2, 3)], rules=[])

    def run_prepare(self, body=None, signature=None, **changes):
        body = body or json.dumps(self.policy).encode()
        args = dict(document=body, signature=signature or self.key.sign(body), public_key=self.public,
                    seed=self.seed, organization="fixture", hub="hub", ports=[1, 2], quota=16_384, now=20)
        args.update(changes)
        return prepare(**args)

    def test_signature_limits_and_forward_rollback(self):
        result = self.run_prepare()
        for body, signature in result.values():
            self.key.public_key().verify(signature, body)
        candidate = json.loads(result["candidate"][0])
        rollback = json.loads(result["rollback"][0])
        self.assertEqual((candidate["revision"], rollback["revision"]), (9, 10))
        self.assertEqual(candidate["queue_capacity"], 128)
        self.assertEqual(candidate["bindings"][0]["max_unicast_frames_per_second"], 16_384)
        self.assertNotIn("max_unicast_frames_per_second", candidate["bindings"][2])
        self.assertEqual(rollback, self.policy | {"revision": 10})
        self.assertEqual(candidate["expires_at"], self.policy["expires_at"])

    def test_refusals(self):
        for changes in (dict(quota=0), dict(quota=65_537), dict(ports=[1, 1]), dict(ports=[99]),
                        dict(now=100), dict(organization="other"), dict(seed=bytes(32))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.run_prepare(**changes)
        with self.assertRaises(InvalidSignature):
            self.run_prepare(signature=bytes(64))

    def test_duplicate_fields_and_preexisting_quota(self):
        with self.assertRaises(ValueError):
            self.run_prepare(body=b'{"version":2,"version":2}')
        self.policy["bindings"][0]["max_unicast_frames_per_second"] = 2
        with self.assertRaises(ValueError):
            self.run_prepare()


if __name__ == "__main__":
    unittest.main()
