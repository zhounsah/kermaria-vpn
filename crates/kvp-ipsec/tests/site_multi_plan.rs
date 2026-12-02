#![cfg(any(windows, target_os = "linux"))]
use kvp_ipsec::strongswan::{validate_windows_site_documents, BackendError};

fn tunnel(
    id: &str,
    peer: &str,
    identity: &str,
    remote: &str,
    reqid: u32,
    credential: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "tunnel_id": id, "local_address":"192.0.2.10", "wan_interface":"wan0",
        "remote_endpoint":peer, "local_identity":format!("local-{id}.example"), "remote_identity":identity, "request_id_base":reqid,
        "ike_version":"ikev2", "authentication":{"type":"pre_shared_key","credential":credential},
        "network":{"mode":"policy_based"}, "local_subnets":["192.0.2.0/24"],
        "remote_subnets":[remote], "profile":{"mode":"auto"}
    }))
    .unwrap()
}

#[test]
fn multi_plan_rejects_resource_and_identity_conflicts_without_effects() {
    let first = tunnel(
        "site-a",
        "203.0.113.1",
        "peer-a.example",
        "10.1.0.0/24",
        100,
        "key-a",
    );
    let second = tunnel(
        "site-b",
        "203.0.113.2",
        "peer-b.example",
        "10.2.0.0/24",
        200,
        "key-b",
    );
    assert!(validate_windows_site_documents(&[]).is_ok());
    assert!(validate_windows_site_documents(&[&first, &second]).is_ok());
    let conflicts = [
        tunnel(
            "site-a",
            "203.0.113.2",
            "peer-b.example",
            "10.2.0.0/24",
            200,
            "key-b",
        ),
        tunnel(
            "site-b",
            "203.0.113.2",
            "peer-b.example",
            "10.2.0.0/24",
            100,
            "key-b",
        ),
        tunnel(
            "site-b",
            "203.0.113.2",
            "peer-b.example",
            "10.2.0.0/24",
            200,
            "key-a",
        ),
        tunnel(
            "site-b",
            "203.0.113.2",
            "peer-b.example",
            "10.1.0.128/25",
            200,
            "key-b",
        ),
        tunnel(
            "site-b",
            "203.0.113.2",
            "@PEER-A.EXAMPLE",
            "10.2.0.0/24",
            200,
            "key-b",
        ),
    ];
    for other in conflicts {
        assert!(matches!(
            validate_windows_site_documents(&[&first, &other]),
            Err(BackendError::Rejected)
        ));
    }
    let mut shared_local: serde_json::Value = serde_json::from_slice(&second).unwrap();
    shared_local["local_identity"] = serde_json::json!("LOCAL-SITE-A.EXAMPLE");
    let shared_local = serde_json::to_vec(&shared_local).unwrap();
    assert!(matches!(
        validate_windows_site_documents(&[&first, &shared_local]),
        Err(BackendError::Rejected)
    ));
    let mut cross_owner: serde_json::Value = serde_json::from_slice(&second).unwrap();
    cross_owner["local_identity"] = serde_json::json!("peer-a.example");
    let cross_owner = serde_json::to_vec(&cross_owner).unwrap();
    assert!(matches!(
        validate_windows_site_documents(&[&first, &cross_owner]),
        Err(BackendError::Rejected)
    ));
    assert!(matches!(
        validate_windows_site_documents(&[&first, b"{}"]),
        Err(BackendError::InvalidInput)
    ));
    assert!(matches!(
        validate_windows_site_documents(&vec![&first[..]; 257]),
        Err(BackendError::LimitExceeded)
    ));
}

#[test]
fn windows_review_accepts_signed_custom_ports_without_enabling_runtime() {
    let original = tunnel(
        "site-a",
        "203.0.113.1",
        "peer-a.example",
        "10.1.0.0/24",
        100,
        "key-a",
    );
    let mut document: serde_json::Value = serde_json::from_slice(&original).unwrap();
    document["local_ike_port"] = serde_json::json!(55424);
    document["local_natt_port"] = serde_json::json!(55425);
    let custom = serde_json::to_vec(&document).unwrap();
    assert!(validate_windows_site_documents(&[&custom]).is_ok());
    let parsed = kvp_ipsec::Tunnel::parse(&custom).unwrap();
    assert!(matches!(
        parsed.prepare(),
        Err(kvp_ipsec::Error::UnsupportedLocalPorts)
    ));
    document["local_natt_port"] = serde_json::json!(500);
    assert!(matches!(
        validate_windows_site_documents(&[&serde_json::to_vec(&document).unwrap()]),
        Err(BackendError::InvalidInput)
    ));
}
