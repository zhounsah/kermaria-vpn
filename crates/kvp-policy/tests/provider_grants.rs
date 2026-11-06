use kvp_policy::{
    fingerprint, ClientDns, ClientRoute, Error, ProviderLayer, ProviderProtocol, ProviderRequest,
    RevisionStore, VerifiedPolicy,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
fn ephemeral_signer() -> Ed25519KeyPair {
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap()
}
struct Fixture {
    signer: Ed25519KeyPair,
    store: RevisionStore,
    _cleanup: Cleanup,
}
struct Cleanup(std::path::PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let signer = ephemeral_signer();
        let path = std::env::temp_dir().join(format!(
            "kvp-provider-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let store =
            RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[7; 32]).unwrap();
        Self {
            signer,
            store,
            _cleanup: Cleanup(path),
        }
    }
    fn verify(&mut self, document: &Value) -> Result<VerifiedPolicy, Error> {
        let bytes = serde_json::to_vec(document).unwrap();
        let sig = self.signer.sign(&bytes);
        VerifiedPolicy::verify_and_commit(
            &bytes,
            sig.as_ref(),
            self.signer.public_key().as_ref(),
            "org-a",
            20,
            &mut self.store,
        )
    }
}
fn policy() -> Value {
    let hash = fingerprint(&[1]);
    json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":2,"issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
        "bindings":[
          {"certificate_der":[1],"organization_id":"org-a","hub_id":"hub-a","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]},
          {"certificate_der":[2],"organization_id":"org-a","hub_id":"hub-b","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
        "rules":[{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},
                 {"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],
        "revoked_subjects":[],
        "router":{"interfaces":[
          {"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
          {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
          "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],
          "client_networks":[{"hub_id":"hub-a","port_id":1,"certificate_sha256":hash,
          "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],
          "dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}]}]},
        "provider_grants":[{"organization_id":"org-a","certificate_sha256":hash,"hub_id":"hub-a","port_id":1,
          "provider_id":"wg-lab","protocol":"wireguard","layer":"l3","routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],
          "dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}],"policy_revision":2,"policy_expires_at":100}]})
}
fn request<'a>(routes: &'a [ClientRoute], dns: &'a [ClientDns]) -> ProviderRequest<'a> {
    ProviderRequest {
        organization_id: "org-a",
        certificate_der: &[1],
        hub_id: "hub-a",
        port_id: 1,
        provider_id: "wg-lab",
        protocol: ProviderProtocol::Wireguard,
        layer: ProviderLayer::L3,
        routes,
        dns,
    }
}
#[test]
fn signed_exact_selection_expiry_and_current_revision() {
    let mut f = Fixture::new();
    let doc = policy();
    let verified = f.verify(&doc).unwrap();
    let g = &verified.provider_grants()[0];
    let mut req = request(&g.routes, &g.dns);
    assert!(verified.authorize_provider(&req, 20, &f.store).is_ok());
    req.organization_id = "org-b";
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.organization_id = "org-a";
    req.certificate_der = &[2];
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.certificate_der = &[1];
    req.port_id = 2;
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.port_id = 1;
    req.provider_id = "other";
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.provider_id = "wg-lab";
    req.protocol = ProviderProtocol::Quic;
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.protocol = ProviderProtocol::Wireguard;
    req.layer = ProviderLayer::L2;
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.layer = ProviderLayer::L3;
    req.routes = &[];
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.routes = &g.routes;
    req.dns = &[];
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    req.dns = &g.dns;
    assert_eq!(
        verified
            .authorize_provider(&req, 100, &f.store)
            .unwrap_err(),
        Error::Time
    );
    let mut next = doc.clone();
    next["revision"] = json!(3);
    next["provider_grants"] = json!([]);
    next["router"]["client_networks"] = json!([]);
    next["revoked_subjects"] = json!([fingerprint(&[1])]);
    let revoked = f.verify(&next).unwrap();
    assert_eq!(
        revoked.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
    assert_eq!(
        verified.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Replay
    );
    assert!(matches!(f.verify(&doc), Err(Error::Replay)));
}
#[test]
fn signed_invalid_grants_never_advance_journal() {
    let mut f = Fixture::new();
    let base = policy();
    let mut cases: Vec<Value> = Vec::new();
    for (field, value) in [
        ("organization_id", json!("org-b")),
        ("certificate_sha256", json!(fingerprint(&[2]))),
        ("hub_id", json!("hub-b")),
        ("port_id", json!(2)),
        ("provider_id", json!("")),
        ("policy_revision", json!(1)),
        ("policy_expires_at", json!(99)),
        (
            "routes",
            json!([{"prefix":"10.3.0.0/24","next_hop":"10.1.0.1"}]),
        ),
        (
            "dns",
            json!([{"suffix":"other.example","servers":["10.2.0.53"]}]),
        ),
        ("layer", json!("l2")),
        ("protocol", json!("unknown")),
    ] {
        let mut d = base.clone();
        d["provider_grants"][0][field] = value;
        cases.push(d);
    }
    let mut duplicate = base.clone();
    duplicate["provider_grants"]
        .as_array_mut()
        .unwrap()
        .push(base["provider_grants"][0].clone());
    cases.push(duplicate);
    let mut ambiguous = base.clone();
    let mut other = base["provider_grants"][0].clone();
    other["protocol"] = json!("quic");
    ambiguous["provider_grants"]
        .as_array_mut()
        .unwrap()
        .push(other);
    cases.push(ambiguous);
    let mut revoked = base.clone();
    revoked["revoked_subjects"] = json!([fingerprint(&[1])]);
    cases.push(revoked);
    let mut acl = base.clone();
    acl["rules"] = json!([]);
    cases.push(acl);
    let mut missing = base.clone();
    missing["provider_grants"][0]
        .as_object_mut()
        .unwrap()
        .remove("dns");
    cases.push(missing);
    for (i, d) in cases.iter().enumerate() {
        assert!(matches!(f.verify(d), Err(Error::Invalid)), "case {i}");
    }
    assert!(f.verify(&base).is_ok());
}
#[test]
fn signature_legacy_quic_and_replay_equivocation() {
    let mut f = Fixture::new();
    let mut doc = policy();
    let bytes = serde_json::to_vec(&doc).unwrap();
    let other = ephemeral_signer();
    assert!(matches!(
        VerifiedPolicy::verify_and_commit(
            &bytes,
            other.sign(&bytes).as_ref(),
            f.signer.public_key().as_ref(),
            "org-a",
            20,
            &mut f.store
        ),
        Err(Error::Signature)
    ));
    doc.as_object_mut().unwrap().remove("provider_grants");
    let old = f.verify(&doc).unwrap();
    let example = policy();
    let g: kvp_policy::ProviderGrant =
        serde_json::from_value(example["provider_grants"][0].clone()).unwrap();
    assert_eq!(
        old.authorize_provider(&request(&g.routes, &g.dns), 20, &f.store)
            .unwrap_err(),
        Error::Denied
    );
    assert!(matches!(f.verify(&policy()), Err(Error::Replay)));
    let mut l2 = policy();
    l2["revision"] = json!(3);
    l2["provider_grants"][0]["policy_revision"] = json!(3);
    l2["provider_grants"][0]["protocol"] = json!("quic");
    l2["provider_grants"][0]["layer"] = json!("l2");
    let checked = f.verify(&l2).unwrap();
    let grant = &checked.provider_grants()[0];
    let mut req = request(&grant.routes, &grant.dns);
    req.protocol = ProviderProtocol::Quic;
    req.layer = ProviderLayer::L2;
    assert!(checked.authorize_provider(&req, 20, &f.store).is_ok());
}

#[test]
fn signed_duplicate_json_field_is_rejected_before_commit() {
    let mut f = Fixture::new();
    let text = serde_json::to_string(&policy()).unwrap();
    let text = text.replacen(
        "\"provider_grants\":",
        "\"provider_grants\":[],\"provider_grants\":",
        1,
    );
    let bytes = text.as_bytes();
    let signature = f.signer.sign(bytes);
    assert!(matches!(
        VerifiedPolicy::verify_and_commit(
            bytes,
            signature.as_ref(),
            f.signer.public_key().as_ref(),
            "org-a",
            20,
            &mut f.store
        ),
        Err(Error::Invalid)
    ));
    assert!(f.verify(&policy()).is_ok());
}

#[test]
fn sstp_signed_l3_only_and_legacy_policy_denies() {
    let mut f = Fixture::new();
    let mut legacy = policy();
    legacy.as_object_mut().unwrap().remove("provider_grants");
    let old = f.verify(&legacy).unwrap();
    let template = policy();
    let grant: kvp_policy::ProviderGrant =
        serde_json::from_value(template["provider_grants"][0].clone()).unwrap();
    let mut req = request(&grant.routes, &grant.dns);
    req.protocol = ProviderProtocol::Sstp;
    assert_eq!(
        old.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );

    let mut sstp = template;
    sstp["revision"] = json!(3);
    sstp["provider_grants"][0]["policy_revision"] = json!(3);
    sstp["provider_grants"][0]["protocol"] = json!("sstp");
    let mut forbidden = sstp.clone();
    forbidden["provider_grants"][0]["layer"] = json!("l2");
    assert!(matches!(f.verify(&forbidden), Err(Error::Invalid)));
    let checked = f.verify(&sstp).unwrap();
    assert_eq!(
        checked.provider_grants()[0].protocol,
        ProviderProtocol::Sstp
    );
    assert!(checked.authorize_provider(&req, 20, &f.store).is_ok());
    req.layer = ProviderLayer::L2;
    assert_eq!(
        checked.authorize_provider(&req, 20, &f.store).unwrap_err(),
        Error::Denied
    );
}

#[test]
fn provider_json_names_are_exact_and_round_trip() {
    for (name, protocol) in [
        ("quic", ProviderProtocol::Quic),
        ("wireguard", ProviderProtocol::Wireguard),
        ("openvpn", ProviderProtocol::Openvpn),
        ("ikev2", ProviderProtocol::Ikev2),
        ("sstp", ProviderProtocol::Sstp),
    ] {
        assert_eq!(serde_json::to_value(protocol).unwrap(), json!(name));
        assert_eq!(
            serde_json::from_value::<ProviderProtocol>(json!(name)).unwrap(),
            protocol
        );
    }
    for invalid in ["SSTP", "Sstp", "wire_guard", "ike_v2", "", "default"] {
        assert!(serde_json::from_value::<ProviderProtocol>(json!(invalid)).is_err());
    }
    assert_eq!(
        serde_json::to_value(ProviderLayer::L2).unwrap(),
        json!("l2")
    );
    assert_eq!(
        serde_json::to_value(ProviderLayer::L3).unwrap(),
        json!("l3")
    );
}
