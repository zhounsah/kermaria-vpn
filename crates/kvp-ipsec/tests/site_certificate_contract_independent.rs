#![cfg(any(windows, target_os = "linux"))]

use kvp_ipsec::{
    strongswan::{prepare_windows_site, BackendError, Ikev2LeaseProfile, StrongSwan},
    Tunnel,
};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    path::PathBuf,
};

fn certificate_fixture() -> Value {
    json!({
        "tunnel_id":"fixture-cert", "local_address":"192.0.2.10", "wan_interface":"wan0",
        "remote_endpoint":"peer.example", "local_identity":"local.example", "remote_identity":"peer.example",
        "request_id_base":1200, "ike_version":"ikev2",
        "authentication":{"type":"certificate","certificate":"fixture.pem","remote_ca":"ca.pem"},
        "network":{"mode":"policy_based"}, "local_subnets":["192.0.2.0/24"],
        "remote_subnets":["198.51.100.0/24"], "profile":{"mode":"auto"}
    })
}

#[test]
fn certified_lease_rejects_bad_pins_and_identities_before_vici() {
    let path =
        std::env::temp_dir().join(format!("kvp-cert-nonexistent-{}.sock", std::process::id()));
    assert!(!path.exists());
    let backend = StrongSwan {
        swanctl: PathBuf::new(),
        uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
    };
    // These are syntactic fixtures, not real certificates or a trust-chain proof.
    let server = [0x30u8; 48];
    let mut peer = [0x31u8; 48];
    peer[0] = 0x30;
    let server_pin = kvp_policy::fingerprint(&server);
    let peer_pin = kvp_policy::fingerprint(&peer);
    let wrong_pin = "0".repeat(64);
    let prefixes = ["10.31.0.0/24".to_string()];
    let mut lease = Ikev2LeaseProfile {
        lease_id: "00112233445566778899aabbccddeeff",
        server_endpoint: "10.20.1.1".parse().unwrap(),
        peer_endpoint: "10.20.1.2".parse().unwrap(),
        client_address: "10.30.0.3".parse().unwrap(),
        server_identity: "server.example",
        peer_identity: "peer.example",
        server_certificate: &server,
        peer_certificate: &peer,
        server_certificate_sha256: &wrong_pin,
        peer_certificate_sha256: &peer_pin,
        protected_prefixes: &prefixes,
    };
    assert!(matches!(
        backend.stage_ikev2_lease(&lease),
        Err(BackendError::InvalidInput)
    ));
    lease.server_certificate_sha256 = &server_pin;
    lease.peer_identity = "server.example";
    assert!(matches!(
        backend.stage_ikev2_lease(&lease),
        Err(BackendError::InvalidInput)
    ));
    lease.peer_identity = "peer.example";
    lease.peer_certificate = &server;
    lease.peer_certificate_sha256 = &server_pin;
    assert!(matches!(
        backend.stage_ikev2_lease(&lease),
        Err(BackendError::InvalidInput)
    ));
    lease.peer_certificate = &peer;
    lease.peer_certificate_sha256 = &peer_pin;
    // With all local checks passing, absence of the local test socket is observed.
    assert!(matches!(
        backend.stage_ikev2_lease(&lease),
        Err(BackendError::Io(_)) | Err(BackendError::Timeout)
    ));
}

#[test]
fn certificate_contract_requires_explicit_identities_and_strict_revocation() {
    let fixture = certificate_fixture();
    let bytes = serde_json::to_vec(&fixture).unwrap();
    let plan = Tunnel::parse(&bytes).unwrap().prepare().unwrap();
    assert!(plan.swanctl_connections.contains("revocation = strict"));
    assert!(matches!(
        prepare_windows_site(&bytes, false),
        Err(BackendError::Unsupported)
    ));
    for (field, value) in [
        ("local_identity", Value::Null),
        ("remote_identity", Value::Null),
    ] {
        let mut bad = fixture.clone();
        bad[field] = value;
        assert!(Tunnel::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    for path in [
        "../key.pem",
        "ca/other.pem",
        "ca\\other.pem",
        "ca.key",
        "ca.pem\ninclude evil",
    ] {
        let mut bad = fixture.clone();
        bad["authentication"]["remote_ca"] = json!(path);
        assert!(
            Tunnel::parse(&serde_json::to_vec(&bad).unwrap()).is_err(),
            "invalid CA reference accepted"
        );
    }
    let mut bad = fixture.clone();
    bad["ike_version"] = json!("ikev1");
    assert!(Tunnel::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
}

#[test]
fn certificate_loader_rejects_vici_refusal_and_missing_receipt() {
    for (reply, rejected) in [
        (
            vec![
                1, 3, 7, b's', b'u', b'c', b'c', b'e', b's', b's', 0, 2, b'n', b'o',
            ],
            true,
        ),
        (vec![1], false),
    ] {
        let path = std::env::temp_dir().join(format!(
            "kvp-cert-contract-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        #[cfg(windows)]
        let listener = {
            use socket2::{Domain, SockAddr, Socket, Type};
            let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            s.listen(1).unwrap();
            s
        };
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0u8; 4];
            stream.read_exact(&mut len).unwrap();
            let mut request = vec![0; u32::from_be_bytes(len) as usize];
            stream.read_exact(&mut request).unwrap();
            assert!(request.starts_with(b"\0\x09load-cert"));
            assert!(request
                .windows(b"fixture-der".len())
                .any(|x| x == b"fixture-der"));
            assert!(!request
                .windows(b"clear-creds".len())
                .any(|x| x == b"clear-creds"));
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        });
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
        };
        let result = backend.load_x509(b"fixture-der", true);
        if rejected {
            assert!(matches!(result, Err(BackendError::Rejected)));
        } else {
            assert!(matches!(result, Err(BackendError::Protocol)));
        }
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
