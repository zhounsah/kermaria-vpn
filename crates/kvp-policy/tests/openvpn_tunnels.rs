use kvp_policy::{fingerprint, Error, RevisionStore, VerifiedPolicy};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    signer: Ed25519KeyPair,
    store: Option<RevisionStore>,
    path: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let path = std::env::temp_dir().join(format!(
            "kvp-openvpn-policy-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let store =
            RevisionStore::open(&path, "LAB_ONLY", signer.public_key().as_ref(), &[7; 32]).unwrap();
        Self {
            signer,
            store: Some(store),
            path,
        }
    }
    fn verify(&mut self, doc: &Value) -> Result<VerifiedPolicy, Error> {
        let bytes = serde_json::to_vec(doc).unwrap();
        self.bytes(&bytes)
    }
    fn bytes(&mut self, bytes: &[u8]) -> Result<VerifiedPolicy, Error> {
        VerifiedPolicy::verify_and_commit(
            bytes,
            self.signer.sign(bytes).as_ref(),
            self.signer.public_key().as_ref(),
            "LAB_ONLY",
            20,
            self.store.as_mut().unwrap(),
        )
    }
    fn store(&self) -> &RevisionStore {
        self.store.as_ref().unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.store.take());
        let _ = std::fs::remove_file(&self.path);
    }
}
fn policy() -> Value {
    json!({"version":2,"lab_only":true,"organization_id":"LAB_ONLY","revision":1,
        "issued_at":10,"expires_at":100,"max_sessions":2,"queue_capacity":4,
        "bindings":[
            {"certificate_der":[1],"organization_id":"LAB_ONLY","hub_id":"dev","port_id":1,
             "vlan_id":10,"source_mac":[2,0,0,0,0,1]},
            {"certificate_der":[2],"organization_id":"LAB_ONLY","hub_id":"dev","port_id":2,
             "vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
        "rules":[{"organization_id":"LAB_ONLY","hub_id":"dev","from_port":1,"to_port":2},
                 {"organization_id":"LAB_ONLY","hub_id":"dev","from_port":2,"to_port":1}],
        "revoked_subjects":[],"openvpn_tunnels":[{
            "provider_id":"openvpn-dev-1","hub_id":"dev","port_id":1,"peer_port_id":2,
            "certificate_sha256":fingerprint(&[1]),"peer_certificate_sha256":fingerprint(&[2]),
            "role":1,"image_sha256":"aa".repeat(32),"config_sha256":"bb".repeat(32),
            "connected_subnet":"10.253.125.0/30","nonce":"cc".repeat(32),"issued_at":10,"expires_at":100}]})
}
#[test]
fn exact_identity_expiry_current_journal_and_signed_revocation() {
    let mut f = Fixture::new();
    let doc = policy();
    let p = f.verify(&doc).unwrap();
    assert!(p
        .authorize_openvpn_tunnel("openvpn-dev-1", &[1], 20, f.store())
        .is_ok());
    for (id, der, time) in [
        ("other", &[1][..], 20),
        ("openvpn-dev-1", &[2][..], 20),
        ("openvpn-dev-1", &[1][..], 9),
        ("openvpn-dev-1", &[1][..], 100),
    ] {
        assert!(p
            .authorize_openvpn_tunnel(id, der, time, f.store())
            .is_err());
    }
    // La politique de révocation est valide et doit avancer le journal.
    let mut revoked = doc.clone();
    revoked["revision"] = json!(2);
    revoked["revoked_subjects"] = json!([fingerprint(&[2])]);
    revoked["openvpn_tunnels"] = json!([]);
    let current = f.verify(&revoked).unwrap();
    assert!(current
        .authorize_openvpn_tunnel("openvpn-dev-1", &[1], 20, f.store())
        .is_err());
    assert!(matches!(
        p.authorize_openvpn_tunnel("openvpn-dev-1", &[1], 20, f.store()),
        Err(Error::Replay)
    ));
    assert!(matches!(f.verify(&doc), Err(Error::Replay)));
    // Réouverture réelle du journal, même anti-rejeu.
    drop(f.store.take());
    f.store = Some(
        RevisionStore::open(
            &f.path,
            "LAB_ONLY",
            f.signer.public_key().as_ref(),
            &[7; 32],
        )
        .unwrap(),
    );
    assert!(matches!(f.verify(&doc), Err(Error::Replay)));
}
#[test]
fn invalid_signed_tunnel_documents_do_not_advance_the_journal() {
    let base = policy();
    for (field, value) in [
        ("role", json!(0)),
        ("connected_subnet", json!("0.0.0.0/0")),
        ("peer_port_id", json!(1)),
        ("peer_certificate_sha256", json!(fingerprint(&[1]))),
        ("certificate_sha256", json!(fingerprint(&[3]))),
        ("hub_id", json!("elsewhere")),
        ("expires_at", json!(101)),
        ("issued_at", json!(9)),
        ("nonce", json!("A".repeat(64))),
        ("config_sha256", json!("")),
        ("unexpected", json!(true)),
    ] {
        let mut f = Fixture::new();
        let mut bad = base.clone();
        bad["revision"] = json!(2);
        bad["openvpn_tunnels"][0][field] = value;
        assert!(f.verify(&bad).is_err(), "{field}");
        assert!(f.verify(&base).is_ok(), "journal advanced for {field}");
    }
    for mutation in 0..4 {
        let mut f = Fixture::new();
        let mut bad = base.clone();
        bad["revision"] = json!(2);
        match mutation {
            0 => {
                bad["rules"].as_array_mut().unwrap().pop();
            }
            1 => {
                bad["bindings"][1]["vlan_id"] = json!(11);
            }
            2 => {
                bad["revoked_subjects"] = json!([fingerprint(&[2])]);
            }
            _ => {
                let duplicate = bad["openvpn_tunnels"][0].clone();
                bad["openvpn_tunnels"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
        }
        assert!(f.verify(&bad).is_err());
        assert!(f.verify(&base).is_ok());
    }
}
#[test]
fn legacy_policy_has_no_tunnel_authority_and_duplicate_fields_are_rejected() {
    let mut f = Fixture::new();
    let mut legacy = policy();
    legacy.as_object_mut().unwrap().remove("openvpn_tunnels");
    let p = f.verify(&legacy).unwrap();
    assert!(p
        .authorize_openvpn_tunnel("openvpn-dev-1", &[1], 20, f.store())
        .is_err());
    let text = serde_json::to_string(&policy()).unwrap();
    let duplicate = text.replacen('{', "{\"openvpn_tunnels\":[],", 1);
    assert!(f.bytes(duplicate.as_bytes()).is_err());
}
