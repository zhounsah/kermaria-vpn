use kvp_policy::{
    fingerprint, propose_port_change, Error, PortChange, RevisionStore, VerifiedPolicy,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;

#[test]
fn signed_changes_are_scoped_and_revocation_survives_verification() {
    let key = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let path = std::env::temp_dir().join(format!("kvp-port-change-{}", std::process::id()));
    std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", key.public_key().as_ref(), &[7; 32]).unwrap();
    let base = serde_json::to_vec(&json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":1,"issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
        "bindings":[{"certificate_der":[1],"organization_id":"org-a","hub_id":"hub","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]},
                    {"certificate_der":[2],"organization_id":"org-a","hub_id":"hub","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
        "rules":[],"revoked_subjects":[]})).unwrap();
    let current = VerifiedPolicy::verify_and_commit(
        &base,
        key.sign(&base).as_ref(),
        key.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    let cert = fingerprint(&[1]);
    let hash = fingerprint(&base);
    let propose = |org, rev, digest: &str, change| {
        propose_port_change(&current, org, "hub", 1, &cert, rev, digest, change, 20, 90)
    };
    assert!(matches!(
        propose("org-b", 1, &hash, PortChange::RevokeCertificate),
        Err(Error::Denied)
    ));
    assert!(matches!(
        propose("org-a", 2, &hash, PortChange::RevokeCertificate),
        Err(Error::Replay)
    ));
    assert!(matches!(
        propose("org-a", 1, &"0".repeat(64), PortChange::RevokeCertificate),
        Err(Error::Replay)
    ));
    assert!(propose(
        "org-a",
        1,
        &hash,
        PortChange::Edit {
            mac: [2, 0, 0, 0, 0, 2],
            acl: &[]
        }
    )
    .is_err());
    assert!(propose(
        "org-a",
        1,
        &hash,
        PortChange::Edit {
            mac: [2, 0, 0, 0, 0, 3],
            acl: &[(1, 99)]
        }
    )
    .is_err());
    let edited = propose(
        "org-a",
        1,
        &hash,
        PortChange::Edit {
            mac: [2, 0, 0, 0, 0, 3],
            acl: &[(1, 2), (2, 1)],
        },
    )
    .unwrap();
    assert_eq!(edited.bindings[0].source_mac, [2, 0, 0, 0, 0, 3]);
    assert_eq!(edited.rules.len(), 2);
    let edit_path = path.with_extension("edit");
    std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(&edit_path)
        .unwrap();
    let mut edit_store =
        RevisionStore::open(&edit_path, "org-a", key.public_key().as_ref(), &[7; 32]).unwrap();
    VerifiedPolicy::verify_and_commit(
        &base,
        key.sign(&base).as_ref(),
        key.public_key().as_ref(),
        "org-a",
        20,
        &mut edit_store,
    )
    .unwrap();
    let edited_bytes = serde_json::to_vec(&edited).unwrap();
    let applied_edit = VerifiedPolicy::verify_and_commit(
        &edited_bytes,
        key.sign(&edited_bytes).as_ref(),
        key.public_key().as_ref(),
        "org-a",
        20,
        &mut edit_store,
    )
    .unwrap();
    assert_eq!(
        applied_edit
            .authorize("org-a", "hub", &[1], 20)
            .unwrap()
            .source_mac,
        [2, 0, 0, 0, 0, 3]
    );
    assert_eq!(applied_edit.policy().rules.len(), 2);
    drop(edit_store);
    std::fs::remove_file(edit_path).unwrap();
    let revoked = propose("org-a", 1, &hash, PortChange::RevokeCertificate).unwrap();
    let bytes = serde_json::to_vec(&revoked).unwrap();
    let verified = VerifiedPolicy::verify_and_commit(
        &bytes,
        key.sign(&bytes).as_ref(),
        key.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    assert!(verified.authorize("org-a", "hub", &[1], 20).is_err());
    assert!(verified.authorize("org-a", "hub", &[2], 20).is_ok());
    drop(store);
    let reopened =
        RevisionStore::open(&path, "org-a", key.public_key().as_ref(), &[7; 32]).unwrap();
    assert!(verified.check_current(20, &reopened).is_ok());
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}
