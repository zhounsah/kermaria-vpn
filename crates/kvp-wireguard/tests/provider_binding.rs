use kvp_policy::{
    fingerprint, Error, ProviderLayer, ProviderProtocol, ProviderRequest, RevisionStore,
    VerifiedPolicy, WireGuardKeyRegistry, WireGuardKeyScope,
};
use kvp_wireguard::{
    observation::{PeerHandshake, Snapshot},
    provider_binding::{
        attest_handshake_possession, verify_provider_binding, ProviderBindingError,
    },
    Peer, Prefix,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;

struct Registry {
    permitted: bool,
}
impl WireGuardKeyRegistry for Registry {
    fn check(&mut self, s: &WireGuardKeyScope<'_>) -> Result<(), Error> {
        if self.permitted && s.organization_id == "org-a" && s.key == &[3; 32] {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
}
#[test]
fn signed_policy_candidate_stays_closed_for_handshake_and_policy_change() {
    let cert = [1u8];
    let mut doc = json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":2,"issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
      "bindings":[{"certificate_der":[1],"organization_id":"org-a","hub_id":"hub-a","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]},
        {"certificate_der":[2],"organization_id":"org-a","hub_id":"hub-b","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
      "rules":[{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},{"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],"revoked_subjects":[],
      "router":{"interfaces":[{"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
         {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
         "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],"client_networks":[{"hub_id":"hub-a","port_id":1,"certificate_sha256":fingerprint(&cert),"routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[]}]},
      "provider_grants":[{"organization_id":"org-a","certificate_sha256":fingerprint(&cert),"hub_id":"hub-a","port_id":1,"provider_id":"wg-lab","protocol":"wireguard","layer":"l3","wireguard_public_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[],"policy_revision":2,"policy_expires_at":100}]});
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("revision");
    std::fs::write(&path, []).unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[7; 32]).unwrap();
    let bytes = serde_json::to_vec(&doc).unwrap();
    let policy = VerifiedPolicy::verify_and_commit(
        &bytes,
        signer.sign(&bytes).as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    let grant = &policy.provider_grants()[0];
    let request = ProviderRequest {
        organization_id: "org-a",
        certificate_der: &cert,
        hub_id: "hub-a",
        port_id: 1,
        provider_id: "wg-lab",
        protocol: ProviderProtocol::Wireguard,
        layer: ProviderLayer::L3,
        routes: &grant.routes,
        dns: &grant.dns,
    };
    let route = Prefix::new("10.2.0.0".parse().unwrap(), 24).unwrap();
    let peer = Peer::propose("org-a", [3; 32], vec![route], "org-a", &[route]).unwrap();
    let mut registry = Registry { permitted: true };
    let candidate =
        verify_provider_binding(&policy, &request, &peer, 20, &store, &mut registry).unwrap();
    let snapshot = Snapshot {
        peers: vec![PeerHandshake {
            public_key: [3; 32],
            last_handshake_unix: Some(20),
        }],
    };
    assert_eq!(
        attest_handshake_possession(&candidate, &snapshot),
        Err(ProviderBindingError::HandshakePossessionUnavailable)
    );
    registry.permitted = false;
    assert_eq!(
        verify_provider_binding(&policy, &request, &peer, 20, &store, &mut registry),
        Err(ProviderBindingError::Denied)
    );
    registry.permitted = true;
    let wrong = Peer::propose("org-a", [4; 32], vec![route], "org-a", &[route]).unwrap();
    assert_eq!(
        verify_provider_binding(&policy, &request, &wrong, 20, &store, &mut registry),
        Err(ProviderBindingError::Denied)
    );
    let other_route = Prefix::new("10.3.0.0".parse().unwrap(), 24).unwrap();
    let wrong =
        Peer::propose("org-a", [3; 32], vec![other_route], "org-a", &[other_route]).unwrap();
    assert_eq!(
        verify_provider_binding(&policy, &request, &wrong, 20, &store, &mut registry),
        Err(ProviderBindingError::Denied)
    );
    doc["revision"] = json!(3);
    doc["provider_grants"] = json!([]);
    doc["router"]["client_networks"] = json!([]);
    doc["revoked_subjects"] = json!([fingerprint(&cert)]);
    let new_bytes = serde_json::to_vec(&doc).unwrap();
    VerifiedPolicy::verify_and_commit(
        &new_bytes,
        signer.sign(&new_bytes).as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    assert_eq!(
        verify_provider_binding(&policy, &request, &peer, 20, &store, &mut registry),
        Err(ProviderBindingError::Denied)
    );
}
