use kvp_ipsec::{validate_plan_set, Error, Tunnel};
use serde_json::{json, Value};

fn document() -> Value {
    json!({
        "tunnel_id": "example",
        "local_address": "192.0.2.10",
        "wan_interface": "uplink0",
        "remote_endpoint": "partner.example.net",
        "local_identity": "198.51.100.10",
        "remote_identity": "@partner.example.net",
        "request_id_base": 2000,
        "ike_version": "ikev1",
        "authentication": { "type": "pre_shared_key", "credential": "peer-key-reference" },
        "network": { "mode": "policy_based" },
        "local_subnets": ["10.0.1.0/24", "10.0.2.0/24"],
        "remote_subnets": ["10.10.0.0/24", "10.10.1.0/24"],
        "profile": {
            "mode": "manual",
            "ike_cipher": "aes256", "ike_integrity": "sha1", "ike_group": "modp2048", "ike_lifetime_seconds": 28800,
            "esp_cipher": "aes256", "esp_integrity": "sha1", "esp_pfs_group": "modp2048", "esp_lifetime_seconds": 3600,
        },
        "mtu": 1400,
        "mss": 1360,
    })
}

fn parse(value: &Value) -> Result<Tunnel, Error> {
    Tunnel::parse(&serde_json::to_vec(value).unwrap())
}

#[test]
fn windows_wan_names_accept_internal_spaces_without_changing_other_labels() {
    let mut value = document();
    value["wan_interface"] = json!("Ethernet 2");
    value["local_subnets"] = json!(["10.0.1.0/24"]);
    value["remote_subnets"] = json!(["10.10.0.0/24"]);
    value["mtu"] = Value::Null;
    value["mss"] = Value::Null;
    let bytes = serde_json::to_vec(&value).unwrap();
    let tunnel = Tunnel::parse(&bytes).expect("Windows interface name");
    assert!(matches!(tunnel.prepare(), Err(Error::Field("WAN binding"))));
    let windows =
        kvp_ipsec::strongswan::prepare_windows_site(&bytes, false).expect("Windows VICI profile");
    assert_eq!(windows.connection(), "kvp-example");
    assert!(kvp_ipsec::strongswan::validate_windows_site_documents(&[&bytes]).is_ok());

    for rejected in [
        " Ethernet",
        "Ethernet ",
        "Ethernet\t2",
        "Ethernet\n2",
        "Ethernet;2",
        "Ethernet\"2",
        "Ethernet/2",
        "Ethernet 1234567",
        "éthernet 2",
    ] {
        value["wan_interface"] = json!(rejected);
        assert!(
            matches!(parse(&value), Err(Error::Field("WAN binding"))),
            "{rejected:?}"
        );
    }
    value["wan_interface"] = json!("Ethernet 123456");
    assert!(parse(&value).is_ok(), "15-byte interface name is allowed");
    value["tunnel_id"] = json!("bad tunnel");
    assert!(matches!(parse(&value), Err(Error::Field("tunnel_id"))));
    value["tunnel_id"] = json!("example");
    value["authentication"]["credential"] = json!("bad credential");
    assert!(matches!(parse(&value), Err(Error::Field("authentication"))));
}

#[test]
fn local_ports_validate_and_linux_plan_refuses_explicit_settings() {
    let mut value = document();
    value["local_ike_port"] = json!(55424);
    value["local_natt_port"] = json!(55425);
    let parsed = parse(&value).expect("valid signed port settings");
    assert!(matches!(
        parsed.prepare(),
        Err(Error::UnsupportedLocalPorts)
    ));
    for (ike, natt) in [
        (0, 4500),
        (500, 500),
        (4500, 55425),
        (55424, 500),
        (65536, 4500),
    ] {
        value["local_ike_port"] = json!(ike);
        value["local_natt_port"] = json!(natt);
        assert!(parse(&value).is_err());
    }
    assert!(parse(&document()).unwrap().prepare().is_ok());
}

#[test]
fn policy_based_ikev1_emits_each_pair_with_exact_proposals_and_no_secret() {
    let plan = parse(&document()).unwrap().prepare().unwrap();
    assert_eq!(plan.children.len(), 4);
    assert_eq!(plan.reqids, [2000, 2001, 2002, 2003]);
    assert!(plan
        .nftables_forwarding
        .contains("ipsec out reqid { 2000, 2001, 2002, 2003 } counter drop"));
    assert!(plan.static_routes.is_empty());
    let config = plan.swanctl_connections;
    assert!(config.contains("version = 1"));
    assert!(config.contains("aggressive = no"));
    assert!(config.contains("proposals = aes256-sha1-modp2048"));
    assert!(config.contains("kvp-example-net-3 {\n        mode = tunnel\n        local_ts = 10.0.2.0/24\n        remote_ts = 10.10.0.0/24"));
    assert!(!config.contains("peer-key-reference"));
    assert!(!config.contains("0.0.0.0/0"));
}

#[test]
fn route_based_ikev2_separates_negotiation_from_the_network_scope() {
    let mut value = document();
    value["ike_version"] = json!("ikev2");
    value["network"] =
        json!({"mode":"route_based", "interface_id": 31, "tunnel_address":"203.0.113.1/30"});
    value["profile"] = json!({"mode":"auto"});
    value["authentication"] =
        json!({"type":"certificate", "certificate":"local.pem", "remote_ca":"remote-ca.pem"});
    let automatic = parse(&value).unwrap().prepare().unwrap();
    assert_eq!(automatic.children.len(), 1);
    assert_eq!(automatic.static_routes, automatic.remote_subnets);
    assert!(automatic.swanctl_connections.contains("if_id_out = 31"));
    assert!(automatic
        .nftables_forwarding
        .contains("oifname \"kvp0000001f\" counter drop"));
    assert!(automatic
        .swanctl_connections
        .contains("local_ts = 0.0.0.0/0"));
    assert!(automatic
        .swanctl_connections
        .contains("revocation = strict"));
    value["network"]["manual_routes"] = json!(true);
    let manual = parse(&value).unwrap().prepare().unwrap();
    assert!(manual.static_routes.is_empty());
    assert_eq!(manual.remote_subnets.len(), 2);
}

#[test]
fn rejects_overlaps_transport_loops_and_implicit_broad_authorization() {
    let mut value = document();
    value["remote_subnets"] = json!(["10.0.0.0/16"]);
    assert_eq!(parse(&value).unwrap_err(), Error::Overlap);
    value["remote_subnets"] = json!(["0.0.0.0/0"]);
    assert!(parse(&value).is_err());
    value["remote_subnets"] = json!(["192.0.2.0/24"]);
    assert_eq!(parse(&value).unwrap_err(), Error::GatewayOverlap);
    value["remote_subnets"] = json!(["10.10.0.1/24"]);
    assert!(parse(&value).is_err());
}

#[test]
fn rejects_injection_and_does_not_share_ikev1_compatibility_with_ikev2() {
    let mut value = document();
    value["remote_identity"] = json!("peer.example.net\ninclude /tmp/other.conf");
    assert!(parse(&value).is_err());
    let mut value = document();
    value["ike_version"] = json!("ikev2");
    assert!(parse(&value).is_err());
    value["profile"] = json!({"mode":"auto"});
    let plan = parse(&value).unwrap().prepare().unwrap();
    assert!(!plan.swanctl_connections.contains("sha1"));
}

#[test]
fn multiple_peers_can_share_the_service_address_with_distinct_routes_and_keys() {
    let mut second = document();
    second["tunnel_id"] = json!("other-peer");
    second["remote_endpoint"] = json!("second.example.net");
    second["remote_subnets"] = json!(["10.20.0.0/24"]);
    let first_plan = || parse(&document()).unwrap().prepare().unwrap();
    let check = |second: &Value| {
        validate_plan_set(&[first_plan(), parse(second).unwrap().prepare().unwrap()])
    };
    assert_eq!(check(&second), Err(Error::Conflict("IPsec request ID")));
    second["request_id_base"] = json!(3000);
    assert_eq!(
        check(&second),
        Err(Error::Conflict("pre-shared key reference"))
    );
    second["authentication"]["credential"] = json!("other-key-reference");
    assert_eq!(check(&second), Ok(()));
    second["remote_subnets"] = json!(["10.10.0.0/16"]);
    assert_eq!(check(&second), Err(Error::Conflict("remote prefixes")));
}
