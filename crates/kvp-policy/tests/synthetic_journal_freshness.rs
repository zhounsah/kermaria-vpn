//! Synthetic anti-rollback boundary: no real authority or journal is accessed.
//! An authentic old journal and an authentic signed chain do not prove freshness.
use kvp_policy::{fingerprint, production::{verify_chain, Checkpoint, Error, Publication, Statement, TrustAnchor, DOMAIN}, RevisionStore};
use ring::{hmac, signature::{Ed25519KeyPair, KeyPair}};
use serde_json::json;
use std::{fs::{self, OpenOptions}, io::Write, time::{SystemTime, UNIX_EPOCH}};

const ORG: &str = "fixture-org";
const SECRET: [u8; 32] = [0x41; 32]; // Public test constant, never a real journal key.

fn policy(revision: u64, issued: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({"version":2,"lab_only":false,"organization_id":ORG,"revision":revision,
        "issued_at":issued,"expires_at":200,"max_sessions":4,"queue_capacity":4,
        "bindings":[{"certificate_der":[1,2,3],"organization_id":ORG,"hub_id":"fixture-hub",
          "port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]}],"rules":[],"revoked_subjects":[]})).unwrap()
}

fn publication(key: &Ed25519KeyPair, revision: u64, issued: u64, previous: String, document: Vec<u8>) -> Publication {
    let statement = Statement { version: 1, mode: "PRODUCTION_NEW_INSTALLATION".into(),
        authority_id: "fixture-authority".into(), organization_id: ORG.into(), revision,
        previous_sha256: previous, issued_at: issued, expires_at: 200, profile_sha256: "a".repeat(64),
        approval_sha256: "b".repeat(64), owner: "fixture-owner".into(), custodian: "fixture-custodian".into(),
        revocation_review_sha256: "c".repeat(64), policy_signature: key.sign(&document).as_ref().to_vec(), policy_document: document };
    let document = serde_json::to_vec(&statement).unwrap();
    let mut signed = DOMAIN.to_vec(); signed.extend_from_slice(&document);
    Publication { signature: key.sign(&signed).as_ref().to_vec(), document }
}

fn journal_record(document: &[u8], public_key: &[u8]) -> String {
    let message = format!("v2 {ORG} 1 {} {} {}", fingerprint(document), fingerprint(public_key), "0".repeat(64));
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &SECRET), message.as_bytes());
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("{message} {hex}\n")
}

#[test]
fn authentic_old_journal_and_signed_chain_do_not_establish_freshness() {
    // Deterministic, public test key. All evidence is generated locally by this test.
    let key = Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).unwrap();
    let one = policy(1, 10); let two = policy(2, 20);
    let first = publication(&key, 1, 10, "0".repeat(64), one.clone());
    let second = publication(&key, 2, 20, first.sha256(), two);
    let old_checkpoint = first.checkpoint().unwrap();
    let current_checkpoint: Checkpoint = second.checkpoint().unwrap();
    let trust = TrustAnchor { version: 2, mode: "PRODUCTION_NEW_INSTALLATION".into(),
        authority_id: "fixture-authority".into(), organization_id: ORG.into(),
        issuer_public_key: key.public_key().as_ref().to_vec(), genesis_sha256: first.sha256(),
        excluded_authority_sha256: Some(vec![]), required_revoked_subjects: vec![] };
    let chain = vec![first.clone(), second];
    assert_eq!(verify_chain(&chain, &trust, &current_checkpoint, &"a".repeat(64), 30).unwrap().policy().revision, 2);
    assert_eq!(verify_chain(&chain[..1], &trust, &old_checkpoint, &"a".repeat(64), 30).unwrap().policy().revision, 1);
    assert!(matches!(verify_chain(&chain[..1], &trust, &current_checkpoint, &"a".repeat(64), 30), Err(Error::Replay)));
    assert!(matches!(verify_chain(&chain, &trust, &old_checkpoint, &"a".repeat(64), 30), Err(Error::Replay)));

    // A new isolated directory, never an existing test or operational journal.
    let id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("kvp-synthetic-freshness-{}-{id}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("synthetic-old-journal.txt");
    let mut file = OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
    file.write_all(journal_record(&one, key.public_key().as_ref()).as_bytes()).unwrap();
    file.sync_all().unwrap(); drop(file);
    let journal = RevisionStore::open_read_only(&path, ORG, key.public_key().as_ref(), &SECRET).unwrap();
    assert!(journal.matches_current_policy(1, &one));
    assert!(!journal.matches_current_policy(2, &one));
    drop(journal);
    let damaged_path = dir.join("synthetic-tampered-journal.txt");
    let mut damaged = journal_record(&one, key.public_key().as_ref()).into_bytes();
    let last_tag_byte = damaged.len() - 2;
    damaged[last_tag_byte] = if damaged[last_tag_byte] == b'0' { b'1' } else { b'0' };
    let mut file = OpenOptions::new().write(true).create_new(true).open(&damaged_path).unwrap();
    file.write_all(&damaged).unwrap(); file.sync_all().unwrap(); drop(file);
    assert!(RevisionStore::open_read_only(&damaged_path, ORG, key.public_key().as_ref(), &SECRET).is_err());
    // Even with the complete verified newer chain, matching its ancestor does not
    // authenticate which journal position is current. No recovery is authorized.
    assert_eq!(old_checkpoint.revision, 1);
    assert_eq!(current_checkpoint.revision, 2);
    // Keep only this newly created synthetic fixture for inspection; no cleanup of old files.
}
