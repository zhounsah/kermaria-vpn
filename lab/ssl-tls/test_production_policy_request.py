"""Only existing authentic public rev2 is used. No key or policy signing fixture."""
import json
import copy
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
        cls.facts_path = request.ROOT / 'docs/evidence/reprise-9443-install-authority-20261115/public-machine-facts-20261115-1326.json'
        cls.facts = json.loads(cls.facts_path.read_bytes())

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

    def test_real_reported_hashes_attached_without_approval_or_native_claims(self):
        original = request.prepare_request(self.raw, self.signature, self.public, self.now)
        result = request.attach_reported_machine_facts(original, self.facts, {'path': self.facts_path.name})
        self.assertEqual(result['serverMachinePublicCertificateSha256'], 'CAB32FF8AE6C463911CB72E5089A2329EA64E30F0075D3CB26B3172EBEC0D113')
        self.assertEqual(result['clientMachinePublicCertificateSha256'], 'B0E4E6183D87F0D5AAD3ED1E006AFC97ACED194F605A9AB0BF45538A12E19F8C')
        self.assertEqual(result['environmentPrerequisites']['serverPowerShell']['version'], '7.6.5')
        self.assertEqual(result['environmentPrerequisites']['legacySoftware']['serverMsi072'], 'ABSENT_REPORTED_MSIEXEC_EXIT0')
        self.assertTrue(all(value == 'OPEN' for value in result['verificationStates'].values()))
        self.assertIsNone(result['approvedTyped9443ProfileSha256'])
        self.assertIsNone(result['authority']['authorizedRecipient'])
        self.assertFalse(result['isAuthorization']); self.assertFalse(result['submitted'])
        self.assertFalse(result['authority']['signerInvoked'])
        self.assertEqual(result['authority']['approval'], 'NOT_OBTAINED')
        self.assertEqual(result['revokedSubjectsToPreserve'], original['revokedSubjectsToPreserve'])
        self.assertIsNone(original['serverMachinePublicCertificateSha256'], 'attachment must not mutate historical draft input')
        self.assertIsNone(result['policyLifetimeReview']['requestedPolicyExpiresAtUtc'])
        self.assertFalse(result['policyLifetimeReview']['exactCertificateNotAfterUtcVerified'])

    def test_reported_hash_format_store_and_eku_confusion_rejected(self):
        original = request.prepare_request(self.raw, self.signature, self.public, self.now)
        for field, bad in [('derSha256', 'a' * 40), ('eku', '1.3.6.1.5.5.7.3.2'), ('store', 'CurrentUser/My')]:
            facts = copy.deepcopy(self.facts); facts['machines']['server']['certificate'][field] = bad
            with self.subTest(field=field), self.assertRaisesRegex(request.ReviewError, 'PUBLIC_MACHINE_CERTIFICATE_METADATA_INVALID'):
                request.attach_reported_machine_facts(original, facts, {})

    def test_no_check_report_cannot_claim_native_revocation_key_use_or_signoff(self):
        original = request.prepare_request(self.raw, self.signature, self.public, self.now)
        for field in ('revocationStatus', 'serviceKeyAcl', 'localSystemKeyUse', 'nativeMtls'):
            facts = copy.deepcopy(self.facts); facts['machines']['client']['certificate'][field] = 'PASS'
            with self.subTest(field=field), self.assertRaisesRegex(request.ReviewError, 'PUBLIC_MACHINE_CERTIFICATE_METADATA_INVALID'):
                request.attach_reported_machine_facts(original, facts, {})
        facts = copy.deepcopy(self.facts); facts['scope'] = 'APPROVED'
        with self.assertRaisesRegex(request.ReviewError, 'PUBLIC_OBSERVATION_SCOPE_REQUIRED'):
            request.attach_reported_machine_facts(original, facts, {})


if __name__ == '__main__':
    unittest.main()
