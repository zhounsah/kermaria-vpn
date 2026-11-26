// Ephemeral TEST authority only; no real trust or approvals.
use kvp_policy::{fingerprint, production::*};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
const HISTORICAL_REVOKED_SUBJECT: &str =
    "f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0";
// Shared across lib and process tests; each uses a subset of these public fixtures.
#[allow(dead_code)]
pub(crate) struct Fixture {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) files: ProductionPolicyFiles,
    pub(crate) config: PathBuf,
    pub(crate) policy: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}
impl Fixture {
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::with_fixture_binding(true)
    }
    #[allow(dead_code)]
    pub(crate) fn empty() -> Self {
        Self::with_fixture_binding(false)
    }
    fn with_fixture_binding(include_binding: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let bindings = if include_binding { vec![json!({"certificate_der":[1,2,3],"organization_id":"fixture-org","hub_id":"fixture-hub","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]})] } else { vec![] };
        let policy=serde_json::to_vec(&json!({"version":2,"lab_only":false,"organization_id":"fixture-org","revision":1,
            "issued_at":now-1,"expires_at":now+100,"max_sessions":4,"queue_capacity":4,
            "bindings":bindings,
            "rules":[],"revoked_subjects":[HISTORICAL_REVOKED_SUBJECT]})).unwrap();
        let a=serde_json::to_vec(&json!({"version":2,"mode":"PRODUCTION_NEW_INSTALLATION","operation":"GENESIS",
            "authority_id":"fixture-issuer","organization_id":"fixture-org","owner":"fixture-owner","custodian":"fixture-custodian",
            "approved_at":now-1,"expires_at":now+100,"policy_sha256":fingerprint(&policy),"profile_sha256":"a".repeat(64),
            "public_key_sha256":fingerprint(key.public_key().as_ref()),"base_checkpoint":null,
            "revocation_review_sha256":"b".repeat(64),"excluded_authority_sha256":[],"required_revoked_subjects":[HISTORICAL_REVOKED_SUBJECT]})).unwrap();
        let approved =
            ApprovedAction::parse(&a, &fingerprint(&a), Operation::Genesis, now).unwrap();
        let p = issue(&approved, &policy, &[], None, now, |_, sign| sign(&key)).unwrap();
        let trust = genesis_trust(&approved, &p, key.public_key().as_ref(), now).unwrap();
        let floor = p.checkpoint().unwrap();
        let statement: Statement = serde_json::from_slice(&p.document).unwrap();
        let signature = statement.policy_signature;
        let trust_bytes = serde_json::to_vec(&trust).unwrap();
        fs::write(root.join("trust.json"), &trust_bytes).unwrap();
        fs::write(root.join("floor.json"), serde_json::to_vec(&floor).unwrap()).unwrap();
        fs::write(
            root.join("history.json"),
            serde_json::to_vec(&vec![p]).unwrap(),
        )
        .unwrap();
        fs::write(root.join("policy.json"), &policy).unwrap();
        fs::write(root.join("policy.sig"), &signature).unwrap();
        fs::write(root.join("issuer.pub"), key.public_key().as_ref()).unwrap();
        let files = ProductionPolicyFiles {
            history: root.join("history.json"),
            publication_directory: None,
            trust_anchor: root.join("trust.json"),
            trust_anchor_sha256: fingerprint(&trust_bytes),
            checkpoint: root.join("floor.json"),
            profile_sha256: "a".repeat(64),
        };
        let config = root.join("config.json");
        fs::write(&config,serde_json::to_vec(&json!({"mode":"ACTIVE_CANDIDATE","bind_ip":"10.251.0.1","port":9443,"allowed_peers":["10.251.0.2"],
            "server_certificate_der":root.join("absent-server.der"),"server_certificate_sha256":"a".repeat(64),
            "client_ca_der":root.join("absent-ca.der"),"client_base_crl_der":root.join("absent-crl.der"),
            "policy_document":root.join("policy.json"),"policy_signature":root.join("policy.sig"),"policy_public_key":root.join("issuer.pub"),
            "policy_organization":"fixture-org","policy_state":root.join("must-not-be-created.state"),"policy_journal_key":root.join("must-not-be-read.key"),
            "listeners_file":root.join("must-not-be-created.listeners"),"production_authority":files})).unwrap()).unwrap();
        Self {
            directory,
            files,
            config,
            policy,
            signature,
        }
    }
}
