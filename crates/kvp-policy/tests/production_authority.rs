//! All keys/approvals here are isolated ephemeral TEST fixtures, never PROD trust.
use kvp_policy::{fingerprint, production::*};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use std::{cell::Cell, path::PathBuf};

const HISTORICAL_LAB_KEY_SHA256: &str = "20d68a6cf372cc6295d8f5a8fb687a8b9cc611603062861510add19c9c1eb149";
const HISTORICAL_REVOKED_SUBJECT: &str = "f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0";

struct Fixture {
    key: Ed25519KeyPair,
}
impl Fixture {
    fn new() -> Self {
        Self {
            key: Ed25519KeyPair::from_pkcs8(
                Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .unwrap()
                    .as_ref(),
            )
            .unwrap(),
        }
    }
    fn policy(&self, revision: u64, issued: u64, expires: u64, revoked: Vec<String>) -> Vec<u8> {
        serde_json::to_vec(&json!({"version":2,"lab_only":false,"organization_id":"fixture-org","revision":revision,
            "issued_at":issued,"expires_at":expires,"max_sessions":4,"queue_capacity":4,
            "bindings":[{"certificate_der":[1,2,3],"organization_id":"fixture-org","hub_id":"fixture-hub","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]}],
            "rules":[],"revoked_subjects":revoked})).unwrap()
    }
    fn approval(
        &self,
        op: Operation,
        document: &[u8],
        base: Option<Checkpoint>,
        now: u64,
    ) -> ApprovedAction {
        self.approval_until(op, document, base, now, now + 100)
    }
    fn approval_until(
        &self,
        op: Operation,
        document: &[u8],
        base: Option<Checkpoint>,
        now: u64,
        expires_at: u64,
    ) -> ApprovedAction {
        let separate_policy_horizon = expires_at - now > 14_400 || op == Operation::RecoverExpired;
        let a = OwnerApproval {
            version: if separate_policy_horizon { 3 } else { 2 },
            mode: "PRODUCTION_NEW_INSTALLATION".into(),
            operation: op,
            authority_id: "fixture-new-authority".into(),
            organization_id: "fixture-org".into(),
            owner: "fixture-owner".into(),
            custodian: "fixture-custodian".into(),
            approved_at: now,
            expires_at: expires_at.min(now + 14_400),
            policy_sha256: fingerprint(document),
            profile_sha256: "a".repeat(64),
            public_key_sha256: if op == Operation::CreateIssuer {
                None
            } else {
                Some(fingerprint(self.key.public_key().as_ref()))
            },
            base_checkpoint: base,
            revocation_review_sha256: "b".repeat(64),
            excluded_authority_sha256: vec![HISTORICAL_LAB_KEY_SHA256.into()],
            required_revoked_subjects: vec![HISTORICAL_REVOKED_SUBJECT.into()],
            policy_expires_at: separate_policy_horizon.then_some(expires_at),
        };
        let bytes = serde_json::to_vec(&a).unwrap();
        ApprovedAction::parse(&bytes, &fingerprint(&bytes), op, now).unwrap()
    }
    fn issue(
        &self,
        a: &ApprovedAction,
        doc: &[u8],
        history: &[Publication],
        t: Option<&TrustAnchor>,
        now: u64,
    ) -> Result<Publication, Error> {
        issue(a, doc, history, t, now, |_, sign| sign(&self.key))
    }
    fn genesis(&self) -> (Vec<Publication>, TrustAnchor, Checkpoint) {
        let doc = self.policy(1, 10, 100, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
        let a = self.approval(Operation::Genesis, &doc, None, 10);
        let p = self.issue(&a, &doc, &[], None, 10).unwrap();
        let cp = p.checkpoint().unwrap();
        let t = TrustAnchor {
            version: 2,
            mode: "PRODUCTION_NEW_INSTALLATION".into(),
            authority_id: "fixture-new-authority".into(),
            organization_id: "fixture-org".into(),
            issuer_public_key: self.key.public_key().as_ref().to_vec(),
            genesis_sha256: p.sha256(),
            excluded_authority_sha256: Some(vec![HISTORICAL_LAB_KEY_SHA256.into()]),
            required_revoked_subjects: vec![HISTORICAL_REVOKED_SUBJECT.into()],
        };
        (vec![p], t, cp)
    }
}
#[test]
fn explicitly_approved_seven_day_policy_verifies_until_exact_expiry() {
    let f = Fixture::new();
    let now = 100;
    let expires = now + 604_800;
    let document = f.policy(1, now, expires, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = f.approval_until(Operation::Genesis, &document, None, now, expires);
    let publication = f.issue(&approval, &document, &[], None, now).unwrap();
    let checkpoint = publication.checkpoint().unwrap();
    let anchor = TrustAnchor {
        version: 2,
        mode: "PRODUCTION_NEW_INSTALLATION".into(),
        authority_id: "fixture-new-authority".into(),
        organization_id: "fixture-org".into(),
        issuer_public_key: f.key.public_key().as_ref().to_vec(),
        genesis_sha256: publication.sha256(),
        excluded_authority_sha256: Some(vec![HISTORICAL_LAB_KEY_SHA256.into()]),
        required_revoked_subjects: vec![HISTORICAL_REVOKED_SUBJECT.into()],
    };
    let history = [publication];
    assert!(verify_chain(&history, &anchor, &checkpoint, &"a".repeat(64), expires - 1).is_ok());
    assert!(matches!(verify_chain(&history, &anchor, &checkpoint, &"a".repeat(64), expires), Err(Error::Time)));
    let beyond_approval = f.policy(1, now, expires + 1, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let bounded = f.approval_until(Operation::Genesis, &beyond_approval, None, now, expires);
    assert!(matches!(f.issue(&bounded, &beyond_approval, &[], None, now), Err(Error::Approval)));
}

#[test]
fn approval_rejects_more_than_seven_days_future_and_expired_records() {
    let f = Fixture::new();
    let document = f.policy(1, 100, 200, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = json!({
        "version":2,"mode":"PRODUCTION_NEW_INSTALLATION","operation":"CREATE_ISSUER",
        "authority_id":"fixture-new-authority","organization_id":"fixture-org",
        "owner":"fixture-owner","custodian":"fixture-custodian","approved_at":100,
        "expires_at":604_901,"policy_sha256":fingerprint(&document),"profile_sha256":"a".repeat(64),
        "public_key_sha256":null,"base_checkpoint":null,"revocation_review_sha256":"b".repeat(64),
        "excluded_authority_sha256":[],"required_revoked_subjects":[]
    });
    for (approved, expires, now) in [(100, 604_901, 100), (101, 201, 100), (100, 200, 200)] {
        let mut value = approval.clone();
        value["approved_at"] = json!(approved);
        value["expires_at"] = json!(expires);
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(matches!(ApprovedAction::parse(&bytes, &fingerprint(&bytes), Operation::CreateIssuer, now), Err(Error::Approval)));
    }
}

#[test]
fn separate_policy_horizon_preserves_four_hour_action_deadline_and_v2_bytes() {
    let f = Fixture::new();
    let document = f.policy(1, 100, 604_900, vec![]);
    let mut value = json!({
        "version":3,"mode":"PRODUCTION_NEW_INSTALLATION","operation":"CREATE_ISSUER",
        "authority_id":"fixture-new-authority","organization_id":"fixture-org",
        "owner":"fixture-owner","custodian":"fixture-custodian","approved_at":100,
        "expires_at":14_500,"policy_expires_at":604_900,
        "policy_sha256":fingerprint(&document),"profile_sha256":"a".repeat(64),
        "public_key_sha256":null,"base_checkpoint":null,"revocation_review_sha256":"b".repeat(64),
        "excluded_authority_sha256":[],"required_revoked_subjects":[]
    });
    for (version, action_expiry, policy_expiry, now, accepted) in [
        (3, 14_500, Some(604_900), 100, true),
        (3, 14_501, Some(604_900), 100, false),
        (3, 14_500, Some(604_901), 100, false),
        (3, 14_500, None, 100, false),
        (3, 14_500, Some(604_900), 14_500, false),
        (2, 14_500, Some(604_900), 100, false),
        (2, 604_900, None, 100, false),
        (2, 14_500, None, 100, true),
    ] {
        value["version"] = json!(version);
        value["expires_at"] = json!(action_expiry);
        value["policy_expires_at"] = json!(policy_expiry);
        let bytes = serde_json::to_vec(&value).unwrap();
        assert_eq!(ApprovedAction::parse(&bytes, &fingerprint(&bytes), Operation::CreateIssuer, now).is_ok(), accepted);
    }
    value.as_object_mut().unwrap().remove("policy_expires_at");
    let bytes = serde_json::to_vec(&value).unwrap();
    let historical: OwnerApproval = serde_json::from_slice(&bytes).unwrap();
    assert!(!serde_json::to_value(historical).unwrap().as_object().unwrap().contains_key("policy_expires_at"));
}

#[test]
fn exact_approval_required_before_custody_and_no_lab_promotion() {
    let f = Fixture::new();
    let (history, t, cp) = f.genesis();
    let doc = f.policy(2, 20, 90, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let a = f.approval(Operation::Advance, &doc, Some(cp), 20);
    let mut lab: serde_json::Value = serde_json::from_slice(&doc).unwrap();
    lab["lab_only"] = true.into();
    let lab = serde_json::to_vec(&lab).unwrap();
    let lab_a = f.approval(Operation::Advance, &lab, a_base(&history), 20);
    let called = Cell::new(false);
    assert!(issue(&lab_a, &lab, &history, Some(&t), 20, |_, _| {
        called.set(true);
        Err(Error::Storage)
    })
    .is_err());
    assert!(!called.get());
    assert!(matches!(
        f.issue(&a, &lab, &history, Some(&t), 20),
        Err(Error::Approval)
    ));
    assert!(ApprovedAction::parse(b"{}", &fingerprint(b"{}"), Operation::Genesis, 20).is_err());
    assert!(ApprovedAction::parse(b"{}", &"0".repeat(64), Operation::Genesis, 20).is_err());
    assert!(matches!(
        custody::create(std::path::Path::new("nonexistent"), &a),
        Err(Error::Approval)
    ));
}
fn a_base(h: &[Publication]) -> Option<Checkpoint> {
    Some(h.last().unwrap().checkpoint().unwrap())
}
#[test]
fn expired_base_refused_before_private_key_callback() {
    let f = Fixture::new();
    let (h, t, cp) = f.genesis();
    let doc = f.policy(2, 100, 180, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let a = f.approval(Operation::Advance, &doc, Some(cp), 100);
    let called = Cell::new(false);
    assert!(matches!(
        issue(&a, &doc, &h, Some(&t), 100, |_, _| {
            called.set(true);
            Err(Error::Storage)
        }),
        Err(Error::Time)
    ));
    assert!(!called.get());
    assert!(matches!(
        verify_chain(&h, &t, &h[0].checkpoint().unwrap(), &"a".repeat(64), 100),
        Err(Error::Time)
    ));
}

#[test]
fn expired_recovery_uses_the_same_issuer_and_requires_the_successor_checkpoint() {
    let f = Fixture::new();
    let (mut history, trust, base) = f.genesis();
    let document = f.policy(2, 100, 180, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = f.approval(Operation::RecoverExpired, &document, Some(base.clone()), 100);
    let publication = f.issue(&approval, &document, &history, Some(&trust), 100).unwrap();
    let checkpoint = publication.checkpoint().unwrap();
    let body: Statement = serde_json::from_slice(&publication.document).unwrap();
    assert_eq!(body.version, 2);
    assert_eq!(body.previous_sha256, base.publication_sha256);
    let mut ordinary = body.clone();
    ordinary.version = 1;
    let ordinary = serde_json::to_vec(&ordinary).unwrap();
    let signature = f.key.sign(&[DOMAIN, &ordinary].concat()).as_ref().to_vec();
    let legacy = Publication { document: ordinary, signature };
    let legacy_floor = legacy.checkpoint().unwrap();
    assert!(matches!(verify_chain(&[history[0].clone(), legacy], &trust, &legacy_floor,
        &"a".repeat(64), 100), Err(Error::Time)));
    history.push(publication);
    assert!(matches!(verify_chain(&history, &trust, &base, &"a".repeat(64), 100), Err(Error::Replay)));
    assert!(matches!(verify_chain(&history, &trust, &checkpoint, &"a".repeat(64), 99), Err(Error::Time)));
    let active = verify_chain(&history, &trust, &checkpoint, &"a".repeat(64), 100).unwrap();
    assert_eq!(active.document(), document);
    assert_eq!(active.policy().revoked_subjects, [HISTORICAL_REVOKED_SUBJECT]);
    let next = f.policy(3, 110, 190, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let advance = f.approval(Operation::Advance, &next, Some(checkpoint), 110);
    let next = f.issue(&advance, &next, &history, Some(&trust), 110).unwrap();
    let checkpoint = next.checkpoint().unwrap();
    history.push(next);
    assert_eq!(verify_chain(&history, &trust, &checkpoint, &"a".repeat(64), 110).unwrap().policy().revision, 3);
}

#[test]
fn expired_recovery_preserves_ipsec_grants_and_rejects_changes() {
    let f = Fixture::new();
    let mut genesis: serde_json::Value = serde_json::from_slice(&f.policy(1, 10, 100, vec![HISTORICAL_REVOKED_SUBJECT.into()])).unwrap();
    genesis["ipsec_tunnels"] = json!([{"tunnel_id":"site-a", "configuration_sha256":fingerprint(b"config")}]);
    let genesis = serde_json::to_vec(&genesis).unwrap();
    let approval = f.approval(Operation::Genesis, &genesis, None, 10);
    let first = f.issue(&approval, &genesis, &[], None, 10).unwrap();
    let base = first.checkpoint().unwrap();
    let trust = TrustAnchor { version: 2, mode: "PRODUCTION_NEW_INSTALLATION".into(), authority_id: "fixture-new-authority".into(), organization_id: "fixture-org".into(), issuer_public_key: f.key.public_key().as_ref().to_vec(), genesis_sha256: first.sha256(), excluded_authority_sha256: Some(vec![HISTORICAL_LAB_KEY_SHA256.into()]), required_revoked_subjects: vec![HISTORICAL_REVOKED_SUBJECT.into()] };
    let mut next: serde_json::Value = serde_json::from_slice(&genesis).unwrap();
    next["revision"] = json!(2); next["issued_at"] = json!(100); next["expires_at"] = json!(180);
    let mut changed = next.clone(); changed["ipsec_tunnels"][0]["configuration_sha256"] = json!(fingerprint(b"different"));
    let changed = serde_json::to_vec(&changed).unwrap();
    let approval = f.approval(Operation::RecoverExpired, &changed, Some(base.clone()), 100);
    assert!(matches!(f.issue(&approval, &changed, &[first.clone()], Some(&trust), 100), Err(Error::RecoveryScope)));
    let next = serde_json::to_vec(&next).unwrap();
    let approval = f.approval(Operation::RecoverExpired, &next, Some(base), 100);
    let second = f.issue(&approval, &next, &[first.clone()], Some(&trust), 100).unwrap();
    let verified = verify_chain(&[first, second.clone()], &trust, &second.checkpoint().unwrap(), &"a".repeat(64), 100).unwrap();
    assert_eq!(verified.document(), next);
}

#[test]
fn recovery_rejects_wrong_revision_rights_checkpoint_and_premature_approval_before_key_access() {
    let f = Fixture::new();
    let (history, trust, base) = f.genesis();
    let document = f.policy(2, 100, 180, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let mut changed: serde_json::Value = serde_json::from_slice(&document).unwrap();
    changed["queue_capacity"] = 5.into();
    let changed = serde_json::to_vec(&changed).unwrap();
    let wrong_revision = f.policy(3, 100, 180, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let stale_checkpoint = Checkpoint { publication_sha256: "d".repeat(64), ..base.clone() };
    for (proposal, floor, approved_at) in [
        (&changed, base.clone(), 100),
        (&wrong_revision, base.clone(), 100),
        (&document, stale_checkpoint, 100),
        (&document, base, 99),
    ] {
        let approval = f.approval(Operation::RecoverExpired, proposal, Some(floor), approved_at);
        let called = Cell::new(false);
        assert!(issue(&approval, proposal, &history, Some(&trust), 100, |_, _| {
            called.set(true);
            Err(Error::Storage)
        }).is_err());
        assert!(!called.get());
    }
}

#[test]
fn expired_status_verifies_integrity_scope_and_exact_checkpoint_without_admission() {
    let f = Fixture::new();
    let (history, trust, base) = f.genesis();
    let directory = std::env::temp_dir().join(format!("kvp-expired-policy-fixture-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let history_path = directory.join("history.json");
    let trust_path = directory.join("anchor.json");
    let checkpoint_path = directory.join("checkpoint.json");
    let trust_bytes = serde_json::to_vec(&trust).unwrap();
    std::fs::write(&history_path, serde_json::to_vec(&history).unwrap()).unwrap();
    std::fs::write(&trust_path, &trust_bytes).unwrap();
    std::fs::write(&checkpoint_path, serde_json::to_vec(&base).unwrap()).unwrap();
    let files = ProductionPolicyFiles {
        history: history_path,
        publication_directory: None,
        trust_anchor: trust_path,
        trust_anchor_sha256: fingerprint(&trust_bytes),
        checkpoint: checkpoint_path,
        profile_sha256: "a".repeat(64),
    };
    let tip: Statement = serde_json::from_slice(&history[0].document).unwrap();
    let verify = |organization, time| files.verify_expired_bound(
        &tip.policy_document, &tip.policy_signature, &trust.issuer_public_key, organization, time);
    assert!(matches!(verify("fixture-org", 9), Err(Error::Time)));
    assert!(matches!(verify("fixture-org", 99), Err(Error::Time)));
    assert!(matches!(verify("foreign-org", 100), Err(Error::Trust)));
    assert!(matches!(files.verify(100), Err(Error::Time)));
    let status = verify("fixture-org", 100).unwrap();
    assert_eq!(status.revision, 1);
    assert_eq!(status.expires_at, 100);
    assert_eq!(status.policy_sha256, fingerprint(&tip.policy_document));
    std::fs::write(&files.checkpoint, serde_json::to_vec(&Checkpoint {
        revision: 2, ..base
    }).unwrap()).unwrap();
    assert!(matches!(verify("fixture-org", 100), Err(Error::Replay)));
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn monotone_chain_checkpoint_replay_and_equivocation() {
    let f = Fixture::new();
    let (mut h, t, old_cp) = f.genesis();
    let doc = f.policy(2, 20, 110, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let a = f.approval(Operation::Advance, &doc, Some(old_cp.clone()), 20);
    let p = f.issue(&a, &doc, &h, Some(&t), 20).unwrap();
    let cp = p.checkpoint().unwrap();
    h.push(p);
    assert_eq!(
        verify_chain(&h, &t, &cp, &"a".repeat(64), 101)
            .unwrap()
            .policy()
            .revision,
        2
    ); // expired genesis is legitimate history
    assert!(matches!(
        verify_chain(&h, &t, &old_cp, &"a".repeat(64), 21),
        Err(Error::Replay)
    ));
    assert!(matches!(
        verify_chain(&h[..1], &t, &cp, &"a".repeat(64), 21),
        Err(Error::Replay)
    ));
    assert!(f.issue(&a, &doc, &h, Some(&t), 21).is_err()); // stale signed approval
    let skip = f.policy(4, 21, 100, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let skip_a = f.approval(Operation::Advance, &skip, Some(cp.clone()), 21);
    assert!(matches!(
        f.issue(&skip_a, &skip, &h, Some(&t), 21),
        Err(Error::Replay)
    ));
    let mut fork = h.clone();
    fork[1].document.push(b' ');
    assert!(matches!(
        verify_chain(&fork, &t, &cp, &"a".repeat(64), 21),
        Err(Error::Signature)
    ));
}

#[test]
fn checkpoint_custodian_requires_exact_predecessor_and_signed_successor() {
    use kvp_policy::production::checkpoint_custodian::{verify_advance, AdvanceRequest};
    let fixture = Fixture::new();
    let (mut history, trust, first) = fixture.genesis();
    let doc = fixture.policy(2, 20, 110, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = fixture.approval(Operation::Advance, &doc, Some(first.clone()), 20);
    let second = fixture.issue(&approval, &doc, &history, Some(&trust), 20).unwrap();
    let second_checkpoint = second.checkpoint().unwrap();
    history.push(second);
    let request = AdvanceRequest { expected: first.clone(), history: history.clone() };
    let result = verify_advance(&trust, &"a".repeat(64), &first, &request, 21).unwrap();
    assert!(result.advanced);
    assert_eq!(result.checkpoint, second_checkpoint);
    let retry = verify_advance(&trust, &"a".repeat(64), &second_checkpoint, &request, 111).unwrap();
    assert!(!retry.advanced);
    assert!(verify_advance(&trust, &"a".repeat(64), &first, &request, 111).is_err());
    assert!(verify_advance(&trust, &"c".repeat(64), &first, &request, 21).is_err());
    let foreign = Fixture::new();
    let (_, foreign_trust, _) = foreign.genesis();
    assert!(verify_advance(&foreign_trust, &"a".repeat(64), &first, &request, 21).is_err());
    let missing = AdvanceRequest { expected: first.clone(), history: vec![] };
    assert!(verify_advance(&trust, &"a".repeat(64), &first, &missing, 21).is_err());
    let fake_first = Checkpoint { revision: first.revision, publication_sha256: "0".repeat(64) };
    let mismatch = AdvanceRequest { expected: fake_first, history: history.clone() };
    assert!(verify_advance(&trust, &"a".repeat(64), &first, &mismatch, 21).is_err());
    let mut corrupted = history.clone();
    corrupted[1].signature[0] ^= 1;
    let bad = AdvanceRequest { expected: first.clone(), history: corrupted };
    assert!(verify_advance(&trust, &"a".repeat(64), &first, &bad, 21).is_err());
    assert!(verify_advance(&trust, &"a".repeat(64), &second_checkpoint, &mismatch, 21).is_err());

    let fork_doc = fixture.policy(2, 21, 111, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let fork_approval = fixture.approval(Operation::Advance, &fork_doc, Some(first.clone()), 21);
    let fork = fixture.issue(&fork_approval, &fork_doc, &history[..1], Some(&trust), 21).unwrap();
    let fork_request = AdvanceRequest { expected: first.clone(), history: vec![history[0].clone(), fork] };
    assert!(verify_advance(&trust, &"a".repeat(64), &second_checkpoint, &fork_request, 22).is_err());
}

#[test]
fn checkpoint_selects_exact_immutable_history_without_legacy_fallback() {
    let f = Fixture::new();
    let (mut history, trust, first) = f.genesis();
    let document = f.policy(2, 20, 110, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = f.approval(Operation::Advance, &document, Some(first.clone()), 20);
    let second_publication = f.issue(&approval, &document, &history, Some(&trust), 20).unwrap();
    let second = second_publication.checkpoint().unwrap();
    let first_history = history.clone();
    history.push(second_publication);

    let root = std::env::temp_dir().join(format!("kvp-indexed-policy-{}-{}", std::process::id(), &first.publication_sha256[..16]));
    std::fs::create_dir(&root).unwrap();
    let directory = root.join("publications");
    std::fs::create_dir(&directory).unwrap();
    let trust_bytes = serde_json::to_vec(&trust).unwrap();
    let mut files = ProductionPolicyFiles {
        history: root.join("legacy.json"),
        publication_directory: None,
        trust_anchor: root.join("anchor.json"),
        trust_anchor_sha256: fingerprint(&trust_bytes),
        checkpoint: root.join("checkpoint.json"),
        profile_sha256: "a".repeat(64),
    };
    std::fs::write(&files.trust_anchor, &trust_bytes).unwrap();
    std::fs::write(&files.checkpoint, serde_json::to_vec(&first).unwrap()).unwrap();
    std::fs::write(&files.history, serde_json::to_vec(&first_history).unwrap()).unwrap();

    let legacy_json = serde_json::to_value(&files).unwrap();
    assert!(legacy_json.get("publication_directory").is_none());
    let legacy: ProductionPolicyFiles = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy.publication_directory.is_none());
    assert_eq!(legacy.verify(21).unwrap().1.policy().revision, 1);
    assert!(matches!(legacy.verify_identity(&trust.issuer_public_key, "fixture-org", 21, |_| Ok(())), Err(Error::Invalid)));

    files.publication_directory = Some(directory.clone());
    let first_path = publication_history_path(&directory, &first).unwrap();
    let second_path = publication_history_path(&directory, &second).unwrap();
    let indexed: ProductionPolicyFiles = serde_json::from_slice(&serde_json::to_vec(&files).unwrap()).unwrap();
    assert_eq!(indexed.publication_directory, Some(directory.clone()));
    assert!(matches!(files.verify(21), Err(Error::Storage)));
    publish_new(&first_path, &first_history, &trust, &first, &files.profile_sha256, 21).unwrap();
    publish_new(&second_path, &history, &trust, &second, &files.profile_sha256, 21).unwrap();
    assert_eq!(files.verify(21).unwrap().1.policy().revision, 1);
    let checked = files.verify_checked(21, |selected| {
        assert_eq!(selected, first_path);
        std::fs::write(&files.checkpoint, serde_json::to_vec(&second).unwrap()).unwrap();
        Ok(())
    }).unwrap();
    assert_eq!(checked.1.policy().revision, 1);
    assert!(matches!(files.verify_checked(21, |selected| {
        assert_eq!(selected, second_path);
        Err(Error::Storage)
    }), Err(Error::Storage)));

    assert_eq!(files.verify_identity(&trust.issuer_public_key, "fixture-org", 21, |_| Ok(())).unwrap().policy().revision, 2);
    let original: Statement = serde_json::from_slice(&first_history[0].document).unwrap();
    assert!(matches!(files.verify_bound(&original.policy_document, &original.policy_signature,
        &trust.issuer_public_key, "fixture-org", 21), Err(Error::Trust)));
    let mut wrong_profile = files.clone();
    wrong_profile.profile_sha256 = "b".repeat(64);
    assert!(matches!(wrong_profile.verify(21), Err(Error::Trust)));
    let mut wrong_anchor = files.clone();
    wrong_anchor.trust_anchor_sha256 = "b".repeat(64);
    assert!(matches!(wrong_anchor.verify(21), Err(Error::Trust)));
    assert!(matches!(files.verify_identity(&trust.issuer_public_key, "other-org", 21, |_| Ok(())), Err(Error::Trust)));
    assert!(matches!(files.verify_identity(&[0; 32], "fixture-org", 21, |_| Ok(())), Err(Error::Trust)));
    assert!(matches!(files.verify_expired_identity(&trust.issuer_public_key, "fixture-org", 109, |_| Ok(())), Err(Error::Time)));
    assert_eq!(files.verify_expired_identity(&trust.issuer_public_key, "fixture-org", 110, |_| Ok(())).unwrap().revision, 2);
    assert_eq!(files.verify_expired_checked(110, |selected| {
        assert_eq!(selected, second_path);
        Ok(())
    }).unwrap().1.revision, 2);
    assert!(matches!(files.verify_expired_checked(110, |_| Err(Error::Storage)), Err(Error::Storage)));
    assert!(matches!(files.verify_expired_identity(&[0; 32], "fixture-org", 110, |_| Ok(())), Err(Error::Trust)));

    let wrong_digest = Checkpoint { revision: second.revision, publication_sha256: "c".repeat(64) };
    std::fs::write(&files.checkpoint, serde_json::to_vec(&wrong_digest).unwrap()).unwrap();
    assert!(matches!(files.verify(21), Err(Error::Storage)));
    let wrong_path = publication_history_path(&directory, &wrong_digest).unwrap();
    std::fs::write(&wrong_path, serde_json::to_vec(&history).unwrap()).unwrap();
    assert!(matches!(files.verify(21), Err(Error::Replay)));
    std::fs::write(&files.checkpoint, serde_json::to_vec(&second).unwrap()).unwrap();

    // Supplying a different valid history at the selected name is still rejected.
    std::fs::write(&second_path, serde_json::to_vec(&first_history).unwrap()).unwrap();
    assert!(matches!(files.verify(21), Err(Error::Replay)));
    std::fs::remove_file(&second_path).unwrap();
    assert!(matches!(files.verify(21), Err(Error::Storage)));
    assert!(matches!(files.verify_expired_identity(&trust.issuer_public_key, "fixture-org", 110, |_| Ok(())), Err(Error::Storage)));

    let invalid = Checkpoint { revision: 0, publication_sha256: "a".repeat(64) };
    assert!(publication_history_path(&directory, &invalid).is_err());
    let traversal = Checkpoint { revision: 1, publication_sha256: "../".repeat(22) };
    assert!(publication_history_path(&directory, &traversal).is_err());
    assert!(publication_history_path(std::path::Path::new("relative"), &first).is_err());
    std::fs::write(&files.checkpoint, serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(files.verify(21).is_err());
    std::fs::remove_dir_all(root).unwrap();
}
#[test]
fn revocations_cannot_be_removed_or_reauthorized() {
    let f = Fixture::new();
    let (mut h, t, cp) = f.genesis();
    let revoked = fingerprint(&[1, 2, 3]);
    let doc = f.policy(
        2,
        20,
        110,
        vec![HISTORICAL_REVOKED_SUBJECT.into(), revoked.clone()],
    );
    let a = f.approval(Operation::Advance, &doc, Some(cp), 20);
    let p = f.issue(&a, &doc, &h, Some(&t), 20).unwrap();
    let cp = p.checkpoint().unwrap();
    h.push(p);
    let effective = verify_chain(&h, &t, &cp, &"a".repeat(64), 21).unwrap();
    assert!(effective
        .authorize("fixture-org", "fixture-hub", &[1, 2, 3], 21)
        .is_err());
    let cleared = f.policy(3, 21, 100, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let a = f.approval(Operation::Advance, &cleared, Some(cp), 21);
    assert!(matches!(
        f.issue(&a, &cleared, &h, Some(&t), 21),
        Err(Error::Revocation)
    ));
    let empty = f.policy(1, 10, 90, vec![]);
    let a = f.approval(Operation::Genesis, &empty, None, 10);
    assert!(matches!(
        f.issue(&a, &empty, &[], None, 10),
        Err(Error::Revocation)
    ));
}
#[test]
fn trust_key_scope_profile_and_genesis_are_pinned() {
    let f = Fixture::new();
    let (h, t, cp) = f.genesis();
    let other = Fixture::new();
    let mut wrong = t.clone();
    wrong.issuer_public_key = other.key.public_key().as_ref().to_vec();
    assert!(matches!(
        verify_chain(&h, &wrong, &cp, &"a".repeat(64), 20),
        Err(Error::Signature)
    ));
    let mut wrong = t.clone();
    wrong.mode = "LAB_ONLY".into();
    assert!(matches!(wrong.validate(), Err(Error::Trust)));
    let mut wrong = t.clone();
    wrong.genesis_sha256 = "0".repeat(64);
    assert!(verify_chain(&h, &wrong, &cp, &"a".repeat(64), 20).is_err());
    let mut wrong = t.clone();
    wrong.organization_id = "other".into();
    assert!(verify_chain(&h, &wrong, &cp, &"a".repeat(64), 20).is_err());
    assert!(verify_chain(&h, &t, &cp, &"c".repeat(64), 20).is_err());
    // Historical key is PUBLIC bytes, not private material; only fixture read.
    let public = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../lab/evidence/rc1-rust-speed8-20261113/policies/policy.ed25519.pub"),
    )
    .unwrap();
    assert_eq!(fingerprint(&public), HISTORICAL_LAB_KEY_SHA256);
    let mut wrong = t;
    wrong.issuer_public_key = public;
    assert!(matches!(wrong.validate(), Err(Error::Trust)));
}
#[test]
fn atomic_publication_never_overwrites_and_verifies_actual_engine_bytes() {
    let f = Fixture::new();
    let (h, t, cp) = f.genesis();
    let parent = std::env::temp_dir().join(format!("kvp-prod-fixture-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let path = parent.join("revision-1.json");
    publish_new(&path, &h, &t, &cp, &"a".repeat(64), 20).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let received: Vec<Publication> = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        verify_chain(&received, &t, &cp, &"a".repeat(64), 20)
            .unwrap()
            .policy()
            .revision,
        1
    );
    assert!(publish_new(&path, &h, &t, &cp, &"a".repeat(64), 20).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // Remove only this test's fixture files, never any real issuer state.
    std::fs::remove_dir_all(parent).unwrap();
}

#[test]
fn cli_missing_approval_refuses_before_any_real_issuer_operation() {
    let parent = std::env::temp_dir().join(format!("kvp-prod-cli-fixture-{}", std::process::id()));
    std::fs::create_dir(&parent).unwrap();
    let key = parent.join("must-not-be-created.dpapi");
    let public = parent.join("must-not-be-created.pub");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_kvp-production-authority"))
        .arg("create-issuer")
        .arg(parent.join("missing-approval.json"))
        .arg("0".repeat(64))
        .arg(parent.join("missing-policy.json"))
        .arg(&key)
        .arg(&public)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("PRODUCTION_AUTHORITY_REFUSED"));
    assert!(!key.exists() && !public.exists());
    std::fs::remove_dir(parent).unwrap();
}

#[test]
fn duplicate_owner_fields_and_unknown_fields_do_not_authorize_key_operations() {
    let bytes = br#"{"version":1,"version":1}"#;
    assert!(
        ApprovedAction::parse(bytes, &fingerprint(bytes), Operation::CreateIssuer, 20).is_err()
    );
    let bytes = br#"{"version":1,"autoApprove":true}"#;
    assert!(
        ApprovedAction::parse(bytes, &fingerprint(bytes), Operation::CreateIssuer, 20).is_err()
    );
}

fn owner_record(f: &Fixture, document: &[u8]) -> serde_json::Value {
    json!({"version":2,"mode":"PRODUCTION_NEW_INSTALLATION","operation":"GENESIS",
        "authority_id":"fixture-new-authority","organization_id":"fixture-org","owner":"owner",
        "custodian":"custodian","approved_at":10,"expires_at":110,
        "policy_sha256":fingerprint(document),"profile_sha256":"a".repeat(64),
        "public_key_sha256":fingerprint(f.key.public_key().as_ref()),"base_checkpoint":null,
        "revocation_review_sha256":"b".repeat(64),"excluded_authority_sha256":[],
        "required_revoked_subjects":[]})
}
fn parse_record(record: &serde_json::Value) -> Result<ApprovedAction, Error> {
    let bytes = serde_json::to_vec(record).unwrap();
    ApprovedAction::parse(&bytes, &fingerprint(&bytes), Operation::Genesis, 10)
}
#[test]
fn owner_exclusion_rejects_exact_issuer_before_custody() {
    let f = Fixture::new(); let doc = f.policy(1,10,100,vec![]);
    let mut record = owner_record(&f,&doc);
    record["excluded_authority_sha256"] = json!([fingerprint(f.key.public_key().as_ref())]);
    assert!(matches!(parse_record(&record), Err(Error::Trust)));
}
#[test]
fn owner_exclusion_accepts_distinct_issuer() {
    let f = Fixture::new(); let doc = f.policy(1,10,100,vec![]);
    let mut record = owner_record(&f,&doc);
    record["excluded_authority_sha256"] = json!([HISTORICAL_LAB_KEY_SHA256]);
    assert!(parse_record(&record).unwrap().ensure_issuer_allowed(f.key.public_key().as_ref()).is_ok());
}
#[test]
fn owner_sets_reject_duplicates_and_malformed_hashes() {
    let f = Fixture::new(); let doc = f.policy(1,10,100,vec![]);
    for field in ["excluded_authority_sha256", "required_revoked_subjects"] {
        for value in [json!(["bad"]), json!(["a".repeat(64), "a".repeat(64)]), json!(["A".repeat(64)])] {
            let mut r = owner_record(&f,&doc); r[field] = value;
            assert!(matches!(parse_record(&r), Err(Error::Approval)));
        }
    }
}
#[test]
fn owner_sets_are_required_even_when_empty() {
    let f = Fixture::new(); let doc = f.policy(1,10,100,vec![]);
    for field in ["excluded_authority_sha256", "required_revoked_subjects"] {
        let mut r = owner_record(&f,&doc); r.as_object_mut().unwrap().remove(field);
        assert!(matches!(parse_record(&r), Err(Error::Approval)));
    }
}
#[test]
fn owner_set_bytes_are_covered_by_approval_pin() {
    let f = Fixture::new(); let doc = f.policy(1,10,100,vec![]);
    let mut r = owner_record(&f,&doc); let old = serde_json::to_vec(&r).unwrap();
    r["excluded_authority_sha256"] = json!(["c".repeat(64)]);
    let changed = serde_json::to_vec(&r).unwrap();
    assert!(matches!(ApprovedAction::parse(&changed,&fingerprint(&old),Operation::Genesis,10),Err(Error::Approval)));
}
#[test]
fn trust_anchor_rejects_owner_excluded_key_and_bad_set() {
    let f=Fixture::new(); let (_,mut t,_) = f.genesis();
    t.excluded_authority_sha256.as_mut().unwrap().push(fingerprint(&t.issuer_public_key));
    assert!(matches!(t.validate(),Err(Error::Trust)));
    t.excluded_authority_sha256=Some(vec!["not-a-digest".into()]);
    assert!(matches!(t.validate(),Err(Error::Trust)));
}
#[test]
fn advance_cannot_drop_owner_trust_constraints() {
    let f=Fixture::new(); let (history,t,cp)=f.genesis();
    let doc=f.policy(2,20,90,vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let mut r=owner_record(&f,&doc); r["operation"] = json!("ADVANCE");
    r["approved_at"]=json!(20); r["expires_at"]=json!(120); r["base_checkpoint"]=json!(cp);
    for (exclusions, revocations) in [(json!([]),json!([HISTORICAL_REVOKED_SUBJECT])),
        (json!([HISTORICAL_LAB_KEY_SHA256]),json!([]))] {
        r["excluded_authority_sha256"]=exclusions; r["required_revoked_subjects"]=revocations;
        let bytes=serde_json::to_vec(&r).unwrap();
        let a=ApprovedAction::parse(&bytes,&fingerprint(&bytes),Operation::Advance,20).unwrap();
        let called=Cell::new(false);
        assert!(matches!(issue(&a,&doc,&history,Some(&t),20,|_,_| {called.set(true); Err(Error::Storage)}),Err(Error::Trust)));
        assert!(!called.get());
    }
}
#[test]
fn empty_owner_approved_genesis_has_no_grants_and_refuses_admission() {
    let f=Fixture::new(); let mut p:serde_json::Value=serde_json::from_slice(&f.policy(1,10,100,vec![])).unwrap();
    p["bindings"]=json!([]); p["rules"]=json!([]);
    let doc=serde_json::to_vec(&p).unwrap(); let a=parse_record(&owner_record(&f,&doc)).unwrap();
    let publication=f.issue(&a,&doc,&[],None,10).unwrap();
    let trust=genesis_trust(&a,&publication,f.key.public_key().as_ref(),10).unwrap();
    let verified=verify_chain(&[publication.clone()],&trust,&publication.checkpoint().unwrap(),&"a".repeat(64),10).unwrap();
    assert!(verified.policy().bindings.is_empty() && verified.policy().rules.is_empty());
    assert!(verified.authorize("fixture-org","fixture-hub",&[1,2,3],10).is_err());
}

fn legacy_anchor(anchor: &TrustAnchor) -> TrustAnchor {
    let mut old = serde_json::to_value(anchor).unwrap();
    old["version"] = json!(1);
    old.as_object_mut().unwrap().remove("excluded_authority_sha256");
    serde_json::from_value(old).unwrap()
}

#[test]
fn pinned_v1_anchor_without_exclusions_verifies_original_bytes_readonly() {
    let f = Fixture::new();
    let (history, current, checkpoint) = f.genesis();
    let legacy = legacy_anchor(&current);
    assert!(legacy.excluded_authority_sha256.is_none());
    let statement: serde_json::Value = serde_json::from_slice(&history[0].document).unwrap();
    assert_eq!(statement["version"], 1);
    assert_eq!(statement.as_object().unwrap().len(), 15);
    let anchor_bytes = serde_json::to_vec_pretty(&legacy).unwrap();
    assert!(!serde_json::from_slice::<serde_json::Value>(&anchor_bytes).unwrap()
        .as_object().unwrap().contains_key("excluded_authority_sha256"));
    let original_pin = fingerprint(&anchor_bytes);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.codex/rust-v1-test-fixtures")
        .join(format!("public-anchor-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let files = ProductionPolicyFiles {
        trust_anchor: root.join("anchor.json"), trust_anchor_sha256: original_pin.clone(),
        history: root.join("history.json"), checkpoint: root.join("checkpoint.json"),
        publication_directory: None,
        profile_sha256: "a".repeat(64),
    };
    std::fs::write(&files.trust_anchor, &anchor_bytes).unwrap();
    let checkpoint_bytes = serde_json::to_vec(&checkpoint).unwrap();
    std::fs::write(&files.checkpoint, &checkpoint_bytes).unwrap();
    std::fs::write(&files.history, serde_json::to_vec(&history).unwrap()).unwrap();
    let (read, policy) = files.verify(20).unwrap();
    assert_eq!(read.version, 1);
    assert!(read.excluded_authority_sha256.is_none());
    assert_eq!(policy.policy().revision, 1);
    assert_eq!(files.trust_anchor_sha256, original_pin);
    assert_eq!(std::fs::read(&files.trust_anchor).unwrap(), anchor_bytes);
    assert_eq!(std::fs::read(&files.checkpoint).unwrap(), checkpoint_bytes);
    let mut wrong_pin = files.clone(); wrong_pin.trust_anchor_sha256 = "0".repeat(64);
    assert!(matches!(wrong_pin.verify(20), Err(Error::Trust)));
    // Only public files created by this fixture; no journal or issuer is opened.
    for path in [&files.trust_anchor, &files.checkpoint, &files.history] {
        std::fs::remove_file(path).unwrap();
    }
    std::fs::remove_dir(root).unwrap();
}

#[test]
fn legacy_anchor_advance_requires_explicit_v2_provisioning_before_custody() {
    let f = Fixture::new();
    let (history, anchor, cp) = f.genesis();
    let legacy = legacy_anchor(&anchor);
    let before = serde_json::to_vec(&legacy).unwrap();
    let doc = f.policy(2, 20, 90, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = f.approval(Operation::Advance, &doc, Some(cp), 20);
    let called = Cell::new(false);
    assert!(matches!(issue(&approval, &doc, &history, Some(&legacy), 20, |_, _| {
        called.set(true); Err(Error::Storage)
    }), Err(Error::MigrationRequired)));
    assert!(!called.get());
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), before);
}

#[test]
fn legacy_verification_still_checks_signature_checkpoint_and_revocations() {
    let f = Fixture::new();
    let (history, anchor, cp) = f.genesis();
    let legacy = legacy_anchor(&anchor);
    let mut wrong = legacy.clone();
    wrong.issuer_public_key = Fixture::new().key.public_key().as_ref().to_vec();
    assert!(matches!(verify_chain(&history, &wrong, &cp, &"a".repeat(64), 20), Err(Error::Signature)));
    let mut wrong_cp = cp.clone(); wrong_cp.revision += 1;
    assert!(matches!(verify_chain(&history, &legacy, &wrong_cp, &"a".repeat(64), 20), Err(Error::Replay)));
    let mut wrong = legacy;
    wrong.required_revoked_subjects.push("c".repeat(64));
    assert!(matches!(verify_chain(&history, &wrong, &cp, &"a".repeat(64), 20), Err(Error::Revocation)));
}

#[test]
fn v2_anchor_requires_explicit_exclusions_and_revocations() {
    let f = Fixture::new(); let (_, anchor, _) = f.genesis();
    assert_eq!(anchor.version, 2);
    let mut value = serde_json::to_value(&anchor).unwrap();
    value.as_object_mut().unwrap().remove("excluded_authority_sha256");
    let missing: TrustAnchor = serde_json::from_value(value.clone()).unwrap();
    assert!(matches!(missing.validate(), Err(Error::Trust)));
    value["excluded_authority_sha256"] = serde_json::Value::Null;
    let null: TrustAnchor = serde_json::from_value(value).unwrap();
    assert!(matches!(null.validate(), Err(Error::Trust)));
    let mut value = serde_json::to_value(&anchor).unwrap();
    value.as_object_mut().unwrap().remove("required_revoked_subjects");
    assert!(serde_json::from_value::<TrustAnchor>(value).is_err());
    let mut ambiguous = anchor; ambiguous.version = 1;
    assert!(matches!(ambiguous.validate(), Err(Error::Trust)));
}

#[test]
fn v1_owner_approval_cannot_authorize_any_new_operation() {
    let f = Fixture::new(); let doc = f.policy(1, 10, 100, vec![]);
    for operation in [Operation::CreateIssuer, Operation::Genesis, Operation::Advance] {
        let mut value = owner_record(&f, &doc);
        value["version"] = json!(1); value["operation"] = json!(operation);
        if operation == Operation::CreateIssuer { value["public_key_sha256"] = json!(null); }
        if operation == Operation::Advance {
            value["base_checkpoint"] = json!({"revision":1,"publication_sha256":"a".repeat(64)});
        }
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(matches!(ApprovedAction::parse(&bytes, &fingerprint(&bytes), operation, 10), Err(Error::Approval)));
    }
}

#[test]
fn explicitly_provisioned_v2_anchor_and_owner_approval_can_advance_existing_chain() {
    let f = Fixture::new(); let (history, anchor, cp) = f.genesis();
    let legacy = legacy_anchor(&anchor);
    let original = serde_json::to_vec(&legacy).unwrap();
    // Simulate separate, explicit owner provisioning of a new reviewed anchor.
    // The verifier neither performs this operation nor changes an existing pin.
    let mut provisioned = legacy.clone();
    provisioned.version = 2;
    provisioned.excluded_authority_sha256 = Some(vec![HISTORICAL_LAB_KEY_SHA256.into()]);
    assert_ne!(fingerprint(&serde_json::to_vec(&provisioned).unwrap()), fingerprint(&original));
    let doc = f.policy(2, 20, 90, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let approval = f.approval(Operation::Advance, &doc, Some(cp), 20);
    let next = f.issue(&approval, &doc, &history, Some(&provisioned), 20).unwrap();
    let floor = next.checkpoint().unwrap();
    let mut extended = history; extended.push(next);
    assert_eq!(verify_chain(&extended, &provisioned, &floor, &"a".repeat(64), 20).unwrap().policy().revision, 2);
    assert_eq!(serde_json::to_vec(&legacy).unwrap(), original);
}

#[test]
fn legacy_anchor_cannot_publish_new_files() {
    let f = Fixture::new(); let (history, anchor, cp) = f.genesis();
    let legacy = legacy_anchor(&anchor);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.codex/rust-v1-test-fixtures")
        .join(format!("must-not-publish-{}.json", std::process::id()));
    assert!(!path.exists());
    assert!(matches!(publish_new(&path, &history, &legacy, &cp, &"a".repeat(64), 20), Err(Error::MigrationRequired)));
    assert!(!path.exists());
}

#[test]
fn cli_legacy_advance_refuses_before_publication_lock_or_private_key_access() {
    let f = Fixture::new(); let (history, anchor, cp) = f.genesis();
    let legacy = legacy_anchor(&anchor);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let policy = f.policy(2, now, now + 50, vec![HISTORICAL_REVOKED_SUBJECT.into()]);
    let mut approval = owner_record(&f, &policy);
    approval["operation"] = json!("ADVANCE"); approval["approved_at"] = json!(now);
    approval["expires_at"] = json!(now + 100); approval["base_checkpoint"] = json!(cp);
    approval["excluded_authority_sha256"] = json!([HISTORICAL_LAB_KEY_SHA256]);
    approval["required_revoked_subjects"] = json!([HISTORICAL_REVOKED_SUBJECT]);
    let approval_bytes = serde_json::to_vec(&approval).unwrap();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../.codex/rust-v1-test-fixtures")
        .join(format!("legacy-cli-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap(); let root = root.canonicalize().unwrap();
    let files = [
        ("approval.json", approval_bytes.clone()), ("policy.json", policy),
        ("issuer.pub", f.key.public_key().as_ref().to_vec()),
        ("history.json", serde_json::to_vec(&history).unwrap()),
        ("anchor.json", serde_json::to_vec_pretty(&legacy).unwrap()),
    ];
    for (name, bytes) in &files { std::fs::write(root.join(name), bytes).unwrap(); }
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_kvp-production-authority"))
        .arg("advance").arg(root.join("approval.json")).arg(fingerprint(&approval_bytes))
        .arg(root.join("policy.json")).arg(root.join("must-not-exist.dpapi"))
        .arg(root.join("issuer.pub")).arg(root.join("history.json")).arg(root.join("anchor.json"))
        .output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("legacy trust anchor is verification-only"));
    assert!(!root.join("publications").exists());
    assert!(!root.join("must-not-exist.dpapi").exists());
    for (name, bytes) in &files {
        assert_eq!(std::fs::read(root.join(name)).unwrap(), *bytes);
        std::fs::remove_file(root.join(name)).unwrap();
    }
    std::fs::remove_dir(root).unwrap();
}
