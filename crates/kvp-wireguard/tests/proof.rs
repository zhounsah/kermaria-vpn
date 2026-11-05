use kvp_policy::{RevisionStore, VerifiedPolicy};
use kvp_wireguard::{
    proof::{verify_binding, Denial},
    Peer, Prefix,
};
use ring::{
    digest,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;

fn fingerprint() -> String {
    digest::digest(&digest::SHA256, &[1])
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn policy(revoked: bool) -> VerifiedPolicy {
    let thumb = fingerprint();
    let mut document = json!({
        "version": 2, "lab_only": true, "organization_id": "org-a",
        "revision": 2, "issued_at": 10, "expires_at": 100,
        "max_sessions": 4, "queue_capacity": 4,
        "bindings": [{"certificate_der":[1], "organization_id":"org-a", "hub_id":"hub-a",
          "port_id":1, "vlan_id":10, "source_mac":[2,0,0,0,0,1]},
          {"certificate_der":[2], "organization_id":"org-a", "hub_id":"hub-b",
          "port_id":2, "vlan_id":10, "source_mac":[2,0,0,0,0,2]}],
        "rules": [
          {"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},
          {"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}
        ],
        "revoked_subjects":[],
        "router": {
          "interfaces":[
            {"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,
             "address":"10.1.0.1","network":"10.1.0.0","prefix":24,
             "mac":[2,0,0,0,1,1],"mtu":1500,
             "neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
            {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,
             "address":"10.2.0.1","network":"10.2.0.0","prefix":24,
             "mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}
          ],
          "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],
          "client_networks":[{"hub_id":"hub-a","port_id":1,
            "certificate_sha256":thumb,
            "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[]}]
        }
    });
    if revoked {
        document["revoked_subjects"] = json!([thumb]);
        document["router"]["client_networks"] = json!([]);
    }
    let bytes = serde_json::to_vec(&document).unwrap();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revision");
    std::fs::write(&path, []).unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[4; 32]).unwrap();
    VerifiedPolicy::verify_and_commit(
        &bytes,
        signer.sign(&bytes).as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap()
}

fn peer(org: &str, network: &str) -> Peer {
    let route = Prefix::new(network.parse().unwrap(), 24).unwrap();
    Peer::propose(org, [3; 32], vec![route], org, &[route]).unwrap()
}
#[test]
fn refuses_missing_signed_wireguard_key_binding() {
    let p = policy(false);
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[1], "hub-a", 1, 20),
        Denial::MissingWireGuardBindingAndRevocation
    );
}
#[test]
fn refuses_cross_org_revoked_identity_and_ungranted_routes() {
    let p = policy(false);
    assert_eq!(
        verify_binding(&p, &peer("org-b", "10.2.0.0"), &[1], "hub-a", 1, 20),
        Denial::OrganizationMismatch
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.3.0.0"), &[1], "hub-a", 1, 20),
        Denial::RouteNotGranted
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[2], "hub-a", 1, 20),
        Denial::PrincipalNotBound
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[1], "hub-a", 1, 100),
        Denial::PolicyTime
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[], "hub-a", 1, 20),
        Denial::InvalidRequest
    );
    let revoked = policy(true);
    assert_eq!(
        verify_binding(&revoked, &peer("org-a", "10.2.0.0"), &[1], "hub-a", 1, 20),
        Denial::PrincipalRevoked
    );
}

#[test]
fn altered_signed_policy_is_rejected_before_proof_check() {
    let verified = policy(false);
    let mut document = verified.document().to_vec();
    document.push(b' ');
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revision");
    std::fs::write(&path, []).unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[4; 32]).unwrap();
    assert!(VerifiedPolicy::verify_and_commit(
        &document,
        verified.signature(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store
    )
    .is_err());
}
