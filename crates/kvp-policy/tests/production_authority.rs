//! All keys/approvals here are isolated ephemeral TEST fixtures, never PROD trust.
use kvp_policy::{fingerprint, production::*};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use std::{cell::Cell, path::PathBuf};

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
        let a = OwnerApproval {
            version: 1,
            mode: "PRODUCTION_NEW_INSTALLATION".into(),
            operation: op,
            authority_id: "fixture-new-authority".into(),
            organization_id: "fixture-org".into(),
            owner: "fixture-owner".into(),
            custodian: "fixture-custodian".into(),
            approved_at: now,
            expires_at: now + 100,
            policy_sha256: fingerprint(document),
            profile_sha256: "a".repeat(64),
            public_key_sha256: if op == Operation::CreateIssuer {
                None
            } else {
                Some(fingerprint(self.key.public_key().as_ref()))
            },
            base_checkpoint: base,
            revocation_review_sha256: "b".repeat(64),
            required_revoked_subjects: vec![HISTORICAL_REVOKED_SUBJECT.into()],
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
            version: 1,
            mode: "PRODUCTION_NEW_INSTALLATION".into(),
            authority_id: "fixture-new-authority".into(),
            organization_id: "fixture-org".into(),
            issuer_public_key: self.key.public_key().as_ref().to_vec(),
            genesis_sha256: p.sha256(),
            required_revoked_subjects: vec![HISTORICAL_REVOKED_SUBJECT.into()],
        };
        (vec![p], t, cp)
    }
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
