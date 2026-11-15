"""Only existing authentic public rev2 is used. No key or policy signing fixture."""
import json
import unittest
from datetime import datetime, timezone
import production_policy_request as request


class PublicAuthorityIntakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (request.TRUST / "policy.json").read_bytes()
        cls.signature = (request.TRUST / "policy.sig").read_bytes()
        cls.public = (request.TRUST / "policy.pub").read_bytes()
        cls.now = datetime(2026, 11, 15, 11, 23, tzinfo=timezone.utc)

    def test_request_is_not_policy_or_approval_and_preserves_revocations(self):
        draft = request.prepare_request(self.raw, self.signature, self.public, self.now)
        self.assertFalse(draft['isAuthorization']); self.assertFalse(draft['isPolicy'])
        self.assertFalse(draft['submitted']); self.assertFalse(draft['authority']['signerInvoked'])
        self.assertFalse(draft['authority']['privateJournalOpened'])
        self.assertEqual(draft['target']['tlsDataTcpPort'], 9443)
        self.assertEqual(draft['revokedSubjectsToPreserve'], sorted(json.loads(self.raw)['revoked_subjects']))
        self.assertTrue(draft['baseEvidence']['signatureVerified'])
        self.assertTrue(draft['baseEvidence']['expiredNow'])
        self.assertEqual(draft['dataAdmission'], 'BLOCKED_EXTERNAL')
        self.assertIsNone(draft['authority']['authorizedRecipient'])
        self.assertIsNone(draft['approvedTyped9443ProfileSha256'])
        # An engine Policy requires bindings/rules/issued_at/lab_only; this
        # review envelope intentionally has none of these grant-bearing fields.
        self.assertFalse({'bindings', 'rules', 'issued_at', 'lab_only'} & draft.keys())

    def test_authentic_expired_rev2_is_not_a_current_candidate(self):
        with self.assertRaisesRegex(request.ReviewError, 'DATA_POLICY_EXPIRED'):
            request.review_received_candidate(self.raw, self.signature, self.public, self.raw, self.signature, self.now)

    def test_old_lab_policy_remains_wrong_production_scope_even_at_historical_time(self):
        old = json.loads(self.raw)
        historical = datetime.fromtimestamp(old['issued_at'], timezone.utc)
        with self.assertRaisesRegex(request.ReviewError, 'PRODUCTION_POLICY_SCOPE_REQUIRED'):
            request.review_received_candidate(self.raw, self.signature, self.public, self.raw, self.signature, historical)

    def test_tampered_signature_or_policy_is_rejected(self):
        for raw, signature in ((self.raw + b' ', self.signature), (self.raw, bytes([self.signature[0] ^ 1]) + self.signature[1:])):
            with self.subTest(size=len(raw)), self.assertRaisesRegex(request.ReviewError, 'DATA_POLICY_SIGNATURE_INVALID'):
                request.prepare_request(raw, signature, self.public, self.now)

    def test_substitute_public_key_is_rejected_before_signature_use(self):
        wrong = bytes([self.public[0] ^ 1]) + self.public[1:]
        with self.assertRaisesRegex(request.ReviewError, 'AUTHORITY_KEY_MISMATCH'):
            request.prepare_request(self.raw, self.signature, wrong, self.now)

    def test_artifact_size_and_duplicate_fields_are_rejected(self):
        for raw, signature in ((b'', self.signature), (self.raw, b'x')):
            with self.assertRaisesRegex(request.ReviewError, 'PUBLIC_ARTIFACT_SIZE_INVALID'):
                request.prepare_request(raw, signature, self.public, self.now)
        with self.assertRaisesRegex(request.ReviewError, 'DUPLICATE_PUBLIC_FIELD'):
            json.loads('{"x":1,"x":2}', object_pairs_hook=request.unique)


if __name__ == '__main__':
    unittest.main()
