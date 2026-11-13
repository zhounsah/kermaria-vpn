use kvp_ikev2_readonly::{evaluate, Decision, ExplicitBinding, Observation, Reason, SessionState};
use kvp_policy::{RevisionStore, VerifiedPolicy};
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

fn policy() -> VerifiedPolicy {
    let thumb = fingerprint();
    let document = json!({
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

#[test]
fn explicit_binding_matches_signed_grant_only() {
    let p = policy();
    let thumb = fingerprint();
    let mut o = Observation {
        organization_id: "org-a",
        session_id: "session-a",
        certificate_sha256: &thumb,
        state: SessionState::Active,
        observed_at: 20,
    };
    let mut b = ExplicitBinding {
        organization_id: "org-a",
        session_id: "session-a",
        certificate_sha256: &thumb,
        hub_id: "hub-a",
        port_id: 1,
        route_prefix: "10.2.0.0/24",
    };
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Candidate { policy_revision: 2 }
    );
    for route in ["0.0.0.0/0", "10.2.0.1/24", "10.3.0.0/24", "10.2.0.0/024"] {
        b.route_prefix = route;
        assert_eq!(
            evaluate(&p, &o, &b, 20, 30),
            Decision::Denied(Reason::NoRouteGrant)
        );
    }
    b.route_prefix = "10.2.0.0/24";
    b.hub_id = "hub-b";
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::NoRouteGrant)
    );
    b.hub_id = "hub-a";
    b.port_id = 2;
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::NoRouteGrant)
    );
    b.port_id = 1;
    o.organization_id = "org-b";
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::ScopeMismatch)
    );
    o.organization_id = "org-a";
    o.session_id = "session-b";
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::ScopeMismatch)
    );
    o.session_id = "session-a";
    o.certificate_sha256 = "other";
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::ScopeMismatch)
    );
    o.certificate_sha256 = &thumb;
    b.session_id = "";
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::InvalidBinding)
    );
    b.session_id = "session-a";
    b.certificate_sha256 = "ABC";
    assert_eq!(
        evaluate(&p, &o, &b, 20, 30),
        Decision::Denied(Reason::InvalidBinding)
    );
}

#[test]
fn stale_future_unknown_and_expired_fail_closed() {
    let p = policy();
    let thumb = fingerprint();
    let mut o = Observation {
        organization_id: "org-a",
        session_id: "session-a",
        certificate_sha256: &thumb,
        state: SessionState::Active,
        observed_at: 20,
    };
    let b = ExplicitBinding {
        organization_id: "org-a",
        session_id: "session-a",
        certificate_sha256: &thumb,
        hub_id: "hub-a",
        port_id: 1,
        route_prefix: "10.2.0.0/24",
    };
    assert_eq!(
        evaluate(&p, &o, &b, 100, 30),
        Decision::Denied(Reason::PolicyTime)
    );
    assert_eq!(
        evaluate(&p, &o, &b, 19, 30),
        Decision::Denied(Reason::StaleObservation)
    );
    assert_eq!(
        evaluate(&p, &o, &b, 51, 30),
        Decision::Denied(Reason::StaleObservation)
    );
    assert_eq!(
        evaluate(&p, &o, &b, 20, 0),
        Decision::Denied(Reason::StaleObservation)
    );
    assert_eq!(
        evaluate(&p, &o, &b, 20, 301),
        Decision::Denied(Reason::StaleObservation)
    );
    for state in [SessionState::Inactive, SessionState::Unknown] {
        o.state = state;
        assert_eq!(
            evaluate(&p, &o, &b, 20, 30),
            Decision::Denied(Reason::SessionNotActive)
        );
    }
}
