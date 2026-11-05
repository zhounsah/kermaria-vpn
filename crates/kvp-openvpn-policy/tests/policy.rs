use kvp_openvpn_policy::{check, leaf_digest, Binding, Check, Denial, Observation};
use kvp_policy::{fingerprint, RevisionStore, VerifiedPolicy};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;

fn policy(revoked: bool) -> VerifiedPolicy {
    let digest = fingerprint(&[1]);
    let mut doc = json!({
        "version": 2, "lab_only": true, "organization_id": "org-a", "revision": 2,
        "issued_at": 10, "expires_at": 100, "max_sessions": 4, "queue_capacity": 4,
        "bindings": [
            {"certificate_der":[1], "organization_id":"org-a", "hub_id":"hub-a", "port_id":1, "vlan_id":10, "source_mac":[2,0,0,0,0,1]},
            {"certificate_der":[2], "organization_id":"org-a", "hub_id":"hub-b", "port_id":2, "vlan_id":10, "source_mac":[2,0,0,0,0,2]}
        ],
        "rules": [{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},
                  {"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],
        "revoked_subjects": [],
        "router": {
            "interfaces": [
                {"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
                {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}
            ],
            "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],
            "client_networks":[{"hub_id":"hub-a","port_id":1,"certificate_sha256":digest,"routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[]}]
        }
    });
    if revoked {
        doc["revoked_subjects"] = json!([fingerprint(&[1])]);
        doc["router"]["client_networks"] = json!([]);
    }
    let bytes = serde_json::to_vec(&doc).unwrap();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revision");
    std::fs::write(&path, []).unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[4; 32]).unwrap();
    let signature = signer.sign(&bytes);
    assert!(VerifiedPolicy::verify_and_commit(
        &bytes,
        &[0; 64],
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store
    )
    .is_err());
    if !revoked {
        let mut missing_acl = doc.clone();
        missing_acl["rules"] = json!([]);
        let bad = serde_json::to_vec(&missing_acl).unwrap();
        assert!(VerifiedPolicy::verify_and_commit(
            &bad,
            signer.sign(&bad).as_ref(),
            signer.public_key().as_ref(),
            "org-a",
            20,
            &mut store
        )
        .is_err());
    }
    let verified = VerifiedPolicy::verify_and_commit(
        &bytes,
        signature.as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    let mut old = doc.clone();
    old["revision"] = json!(1);
    let old_bytes = serde_json::to_vec(&old).unwrap();
    assert!(VerifiedPolicy::verify_and_commit(
        &old_bytes,
        signer.sign(&old_bytes).as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store
    )
    .is_err());
    verified
}

#[test]
fn parses_only_exact_leaf_digest_rejects_ambiguity() {
    let colon = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
    let leaf = format!("tls_digest_sha256_0={colon}");
    assert_eq!(
        leaf_digest(["password=not-retained", leaf.as_str()]).unwrap(),
        "ab".repeat(32)
    );
    assert_eq!(
        leaf_digest([leaf.as_str(), leaf.as_str()]),
        Err(Denial::DuplicateDigest)
    );
    assert_eq!(
        leaf_digest(["tls_digest_sha256_1=anything"]),
        Err(Denial::MissingDigest)
    );
    for invalid in ["AB:CD", "aa\n", "aa:zz"] {
        assert_eq!(
            leaf_digest([format!("tls_digest_sha256_0={invalid}").as_str()]),
            Err(Denial::InvalidDigest)
        );
    }
    assert_eq!(
        leaf_digest(std::iter::repeat_n("x=y", 129)),
        Err(Denial::InvalidDigest)
    );
}

#[test]
fn checks_signed_policy_scope_route_time_revision_and_revocation() {
    let p = policy(false);
    let digest = fingerprint(&[1]);
    let mut obs = Observation {
        client_id: 7,
        key_id: 8,
        certificate_sha256: &digest,
        observed_at: 20,
    };
    let mut binding = Binding {
        organization_id: "org-a",
        session_id: "session-a",
        client_id: 7,
        key_id: 8,
        hub_id: "hub-a",
        port_id: 1,
        route_prefix: "10.2.0.0/24",
        certificate_der: &[1],
    };
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 2),
        Check::Candidate { policy_revision: 2 }
    );
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 3),
        Check::Denied(Denial::RevisionMismatch)
    );
    for (now, age) in [(100, 30), (19, 30), (51, 30), (20, 0), (20, 301)] {
        assert_eq!(
            check(&p, &obs, &binding, now, age, 2),
            Check::Denied(Denial::PolicyTime)
        );
    }
    binding.organization_id = "org-b";
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 2),
        Check::Denied(Denial::ScopeMismatch)
    );
    binding.organization_id = "org-a";
    obs.key_id = 9;
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 2),
        Check::Denied(Denial::ScopeMismatch)
    );
    obs.key_id = 8;
    binding.session_id = "";
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 2),
        Check::Denied(Denial::InvalidBinding)
    );
    binding.session_id = "session-a";
    binding.port_id = 2;
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 2),
        Check::Denied(Denial::CertificateMismatch)
    );
    binding.port_id = 1;
    for route in ["0.0.0.0/0", "10.2.0.1/24", "10.3.0.0/24"] {
        binding.route_prefix = route;
        assert_eq!(
            check(&p, &obs, &binding, 20, 30, 2),
            Check::Denied(Denial::RouteMissing)
        );
    }
    binding.route_prefix = "10.2.0.0/24";
    obs.certificate_sha256 = "untrusted";
    assert_eq!(
        check(&p, &obs, &binding, 20, 30, 2),
        Check::Denied(Denial::CertificateMismatch)
    );
    obs.certificate_sha256 = &digest;
    assert_eq!(
        check(&policy(true), &obs, &binding, 20, 30, 2),
        Check::Denied(Denial::Revoked)
    );
}
