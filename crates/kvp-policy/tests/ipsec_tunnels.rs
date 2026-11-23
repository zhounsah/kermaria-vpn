use kvp_policy::{fingerprint, Error, RevisionStore, VerifiedPolicy};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{json, Value};

struct Fixture {
    key: Ed25519KeyPair,
    dir: std::path::PathBuf,
    store: RevisionStore,
    _cleanup: Cleanup,
}
struct Cleanup(std::path::PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!(
            "kvp-ipsec-policy-{}-{}",
            std::process::id(),
            fingerprint(key.public_key().as_ref())
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::File::create(dir.join("revision")).unwrap();
        let store = RevisionStore::open(
            &dir.join("revision"),
            "fixture-org",
            key.public_key().as_ref(),
            &[7; 32],
        )
        .unwrap();
        Self {
            key,
            dir: dir.clone(),
            store,
            _cleanup: Cleanup(dir),
        }
    }
    fn verify(&mut self, document: &Value, lab: bool) -> Result<VerifiedPolicy, Error> {
        let bytes = serde_json::to_vec(document).unwrap();
        let signature = self.key.sign(&bytes);
        if lab {
            VerifiedPolicy::verify_and_commit(
                &bytes,
                signature.as_ref(),
                self.key.public_key().as_ref(),
                "fixture-org",
                20,
                &mut self.store,
            )
        } else {
            VerifiedPolicy::verify_active_candidate_and_commit_checked(
                &bytes,
                signature.as_ref(),
                self.key.public_key().as_ref(),
                "fixture-org",
                20,
                &mut self.store,
                |_| Ok(()),
            )
        }
    }
}
fn document() -> Value {
    json!({"version":2,"lab_only":false,"organization_id":"fixture-org","revision":1,
        "issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
        "bindings":[],"rules":[],"revoked_subjects":[]})
}
fn grant() -> Value {
    json!({"tunnel_id":"site-a", "configuration_sha256":fingerprint(b"configuration")})
}

#[test]
fn exact_grant_is_bound_to_organization_time_and_current_signed_document() {
    let mut f = Fixture::new();
    let mut d = document();
    d["ipsec_tunnels"] = json!([grant()]);
    let old = f.verify(&d, false).unwrap();
    assert_eq!(
        old.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 20, &f.store),
        Ok(())
    );
    for (org, id, bytes) in [
        ("other", "site-a", b"configuration".as_slice()),
        ("fixture-org", "site-b", b"configuration"),
        ("fixture-org", "site-a", b"Configuration"),
    ] {
        assert_eq!(
            old.authorize_ipsec_tunnel(org, id, bytes, 20, &f.store),
            Err(Error::Denied)
        );
    }
    assert_eq!(
        old.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 9, &f.store),
        Err(Error::Time)
    );
    assert_eq!(
        old.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 100, &f.store),
        Err(Error::Time)
    );
    std::fs::File::create(f.dir.join("other")).unwrap();
    let other_store = RevisionStore::open(
        &f.dir.join("other"),
        "fixture-org",
        f.key.public_key().as_ref(),
        &[8; 32],
    )
    .unwrap();
    assert_eq!(
        old.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 20, &other_store),
        Err(Error::Replay)
    );
    d["revision"] = json!(2);
    d["ipsec_tunnels"] = json!([]);
    let next = f.verify(&d, false).unwrap();
    assert_eq!(
        old.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 20, &f.store),
        Err(Error::Replay)
    );
    assert_eq!(
        next.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 20, &f.store),
        Err(Error::Denied)
    );
    assert_eq!(f.verify(&document(), false).err(), Some(Error::Replay));
}

#[test]
fn optional_and_empty_grants_deny_and_lab_never_grants() {
    for value in [None, Some(json!([]))] {
        let mut f = Fixture::new();
        let mut d = document();
        if let Some(v) = value {
            d["ipsec_tunnels"] = v;
        }
        let policy = f.verify(&d, false).unwrap();
        assert_eq!(
            policy.authorize_ipsec_tunnel("fixture-org", "site-a", b"configuration", 20, &f.store),
            Err(Error::Denied)
        );
        d["lab_only"] = json!(true);
        let mut lab = Fixture::new();
        let policy = lab.verify(&d, true).unwrap();
        assert_eq!(
            policy.authorize_ipsec_tunnel(
                "fixture-org",
                "site-a",
                b"configuration",
                20,
                &lab.store
            ),
            Err(Error::Denied)
        );
        d["ipsec_tunnels"] = json!([grant()]);
        assert_eq!(lab.verify(&d, true).err(), Some(Error::Invalid));
    }
}

#[test]
fn malformed_duplicate_or_oversized_grants_are_rejected_before_commit() {
    let cases = vec![
        json!(null),
        json!([grant(), grant()]),
        json!([{"tunnel_id":"bad id","configuration_sha256":fingerprint(b"configuration")}]),
        json!([{"tunnel_id":"a","configuration_sha256":"A".repeat(64)}]),
        json!([{"tunnel_id":"a","configuration_sha256":"0".repeat(63)}]),
        json!([{"tunnel_id":"a","configuration_sha256":fingerprint(b"x"),"extra":true}]),
        json!([{"tunnel_id":"a"}]),
        json!((0..257)
            .map(
                |i| json!({"tunnel_id":format!("id-{i}"),"configuration_sha256":fingerprint(b"x")})
            )
            .collect::<Vec<_>>()),
    ];
    for value in cases {
        let mut f = Fixture::new();
        let mut d = document();
        d["ipsec_tunnels"] = value;
        assert_eq!(f.verify(&d, false).err(), Some(Error::Invalid));
        assert!(f.verify(&document(), false).is_ok());
    }
}

#[test]
fn signature_covers_the_grant() {
    let mut f = Fixture::new();
    let mut d = document();
    d["ipsec_tunnels"] = json!([grant()]);
    let bytes = serde_json::to_vec(&d).unwrap();
    let sig = f.key.sign(&bytes);
    d["ipsec_tunnels"][0]["configuration_sha256"] = json!(fingerprint(b"changed"));
    assert_eq!(
        VerifiedPolicy::verify_active_candidate_and_commit_checked(
            &serde_json::to_vec(&d).unwrap(),
            sig.as_ref(),
            f.key.public_key().as_ref(),
            "fixture-org",
            20,
            &mut f.store,
            |_| Ok(())
        )
        .err(),
        Some(Error::Signature)
    );
}
