//! LAB_ONLY: signed first-port promotion against the real local server.
use base64::Engine as _;
use kvp_server::{Binding, Policy};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn http(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    body: &str,
) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut result = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut result))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8(result).unwrap()
}

#[tokio::test]
async fn first_port_is_signed_loaded_and_restored_without_unsigned_ports() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issue = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    };
    let (server_cert, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
    let (old_cert, old_key) = issue("old", ExtendedKeyUsagePurpose::ClientAuth);
    let (new_cert, new_key) = issue("new", ExtendedKeyUsagePurpose::ClientAuth);
    let (other_cert, _) = issue("other", ExtendedKeyUsagePurpose::ClientAuth);
    let signing_pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signing = Ed25519KeyPair::from_pkcs8(signing_pkcs8.as_ref()).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let policy = Policy {
        version: 2,
        lab_only: true,
        organization_id: "org-a".into(),
        revision: 1,
        issued_at: now - 1,
        expires_at: now + 600,
        max_sessions: 4,
        queue_capacity: 4,
        bindings: vec![Binding {
            certificate_der: old_cert.clone(),
            organization_id: "org-a".into(),
            hub_id: "existing".into(),
            port_id: 1,
            vlan_id: 10,
            source_mac: [2, 0, 0, 0, 0, 1],
            max_unicast_frames_per_second: None,
        }],
        rules: vec![],
        revoked_subjects: vec![],
        router: None,
        ethernet_segments: Vec::new(),
        local_account_freshness: Vec::new(),
        ip_access_rules: None,
        peer_unicast_quotas: Vec::new(),
    };
    let bytes = serde_json::to_vec(&policy).unwrap();
    for (name, data) in [
        ("policy", bytes.clone()),
        ("sig", signing.sign(&bytes).as_ref().to_vec()),
        ("pub", signing.public_key().as_ref().to_vec()),
        ("priv", signing_pkcs8.as_ref().to_vec()),
        ("secret", vec![7; 32]),
        ("control", vec![]),
        ("engine-journal", vec![]),
        ("signer-journal", vec![]),
    ] {
        std::fs::write(path(name), data).unwrap();
    }
    let token = "b".repeat(32);
    let read_token = "a".repeat(32);
    let open_server = || {
        let (source, verified) = kvp_server::PolicySource::open(
            path("policy"),
            path("sig"),
            signing.public_key().as_ref().to_vec(),
            "org-a".into(),
            path("engine-journal"),
            &[7; 32],
        )
        .unwrap();
        let endpoint = kvp_transport_quic::server_endpoint_policy_lab(
            "127.0.0.1:0".parse().unwrap(),
            vec![CertificateDer::from(server_cert.clone())],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(server_key.clone())),
            CertificateDer::from(ca.der().to_vec()),
        )
        .unwrap();
        let quic_addr = endpoint.local_addr().unwrap();
        let mut server = kvp_server::Server::new(endpoint, verified).unwrap();
        server
            .enable_control(kvp_server::ControlConfig {
                organization_id: "org-a".into(),
                token: token.clone(),
                journal_path: path("control"),
            })
            .unwrap();
        server.set_policy_source(source);
        let status = server
            .status_service(kvp_server::StatusConfig {
                organization_id: "org-a".into(),
                token: read_token.clone(),
                port: 0,
            })
            .unwrap();
        (server, status, quic_addr)
    };
    let (server, status, _) = open_server();
    let listener = status.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(listener));
    let server_task = tokio::spawn(server.run(std::future::pending()));
    let hub = serde_json::json!({"organization":"org-a", "id":"empty", "name":"Empty", "reasonHash":"a".repeat(64), "key":"391a568f-bec0-4924-badd-94c5fa0b8caa"}).to_string();
    assert!(http(addr, "POST", "/internal/v1/hubs", &token, &hub)
        .await
        .starts_with("HTTP/1.1 201"));
    let mut request = serde_json::json!({"organization":"org-a", "hubId":"empty", "portId":42, "vlanId":20, "clientId":"new-client", "mac":"02:00:00:00:00:42", "certificateThumbprint":kvp_policy::fingerprint(&new_cert), "certificateDerBase64":base64::engine::general_purpose::STANDARD.encode(&new_cert), "acl":[], "idempotencyKey":"491a568f-bec0-4924-badd-94c5fa0b8caa", "reasonHash":"a".repeat(64)});
    let ep = "/internal/v1/enrollments";
    let mut bad = request.clone();
    bad["hubId"] = "unknown".into();
    assert!(http(addr, "POST", ep, &token, &bad.to_string())
        .await
        .starts_with("HTTP/1.1 409"));
    bad = request.clone();
    bad["organization"] = "org-b".into();
    assert!(http(addr, "POST", ep, &token, &bad.to_string())
        .await
        .starts_with("HTTP/1.1 403"));
    bad = request.clone();
    bad["vlanId"] = 0.into();
    assert!(http(addr, "POST", ep, &token, &bad.to_string())
        .await
        .starts_with("HTTP/1.1 400"));
    bad = request.clone();
    bad["acl"] = serde_json::json!([{"fromPort":42,"toPort":1}]);
    assert!(http(addr, "POST", ep, &token, &bad.to_string())
        .await
        .starts_with("HTTP/1.1 409"));
    assert!(http(addr, "POST", ep, &token, &request.to_string())
        .await
        .starts_with("HTTP/1.1 201"));
    let deletion = hub.replace(
        "391a568f-bec0-4924-badd-94c5fa0b8caa",
        "691a568f-bec0-4924-badd-94c5fa0b8caa",
    );
    assert!(
        http(addr, "POST", "/internal/v1/hubs/delete", &token, &deletion)
            .await
            .starts_with("HTTP/1.1 409")
    );
    let before = http(
        addr,
        "GET",
        "/internal/v1/status?organization=org-a",
        &read_token,
        "",
    )
    .await;
    assert!(before.contains("\"id\":\"empty\",\"ports\":[]"));
    assert!(http(
        addr,
        "POST",
        "/internal/v1/enrollments/apply",
        &token,
        &request.to_string()
    )
    .await
    .starts_with("HTTP/1.1 409"));
    // Stop after the request is durable, before any signature is produced.
    server_task.abort();
    status_task.abort();
    let _ = server_task.await;
    let _ = status_task.await;
    let (server, status, _) = open_server();
    let listener = status.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(listener));
    let server_task = tokio::spawn(server.run(std::future::pending()));
    assert!(http(
        addr,
        "GET",
        "/internal/v1/enrollments/pending?organization=org-a&clientId=new-client",
        &token,
        ""
    )
    .await
    .starts_with("HTTP/1.1 200"));
    assert!(http(addr, "POST", ep, &token, &request.to_string())
        .await
        .starts_with("HTTP/1.1 200"));
    std::fs::write(path("request"), serde_json::to_vec(&request).unwrap()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_kvp-enrollment-approve-lab"))
        .current_dir(dir.path())
        .args([
            "request",
            "policy",
            "sig",
            "pub",
            "priv",
            "signer-journal",
            "secret",
            &(now + 500).to_string(),
            "out",
            "out.sig",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let signed = std::fs::read(path("out")).unwrap();
    let signature = std::fs::read(path("out.sig")).unwrap();
    // A wrong signature must not advance the engine or create a port.
    std::fs::write(path("policy"), &signed).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(http(
        addr,
        "GET",
        "/internal/v1/status?organization=org-a",
        &read_token,
        ""
    )
    .await
    .contains("\"id\":\"empty\",\"ports\":[]"));
    std::fs::write(path("sig"), &signature).unwrap();
    let mut applied = false;
    for _ in 0..30 {
        if http(
            addr,
            "POST",
            "/internal/v1/enrollments/apply",
            &token,
            &request.to_string(),
        )
        .await
        .starts_with("HTTP/1.1 200")
        {
            applied = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(applied);
    let status = http(
        addr,
        "GET",
        "/internal/v1/status?organization=org-a",
        &read_token,
        "",
    )
    .await;
    assert!(status.contains("\"id\":\"empty\",\"ports\":[{\"id\":42,\"state\":\"disconnected\"}]"));
    request["clientId"] = "other-client".into();
    request["idempotencyKey"] = "591a568f-bec0-4924-badd-94c5fa0b8caa".into();
    request["mac"] = "02:00:00:00:00:43".into();
    request["certificateThumbprint"] = kvp_policy::fingerprint(&other_cert).into();
    request["certificateDerBase64"] = base64::engine::general_purpose::STANDARD
        .encode(&other_cert)
        .into();
    request["acl"] = serde_json::json!([{"fromPort":42,"toPort":43}]);
    assert!(http(addr, "POST", ep, &token, &request.to_string())
        .await
        .starts_with("HTTP/1.1 409"));
    request["portId"] = 43.into();
    request["vlanId"] = 21.into();
    assert!(http(addr, "POST", ep, &token, &request.to_string())
        .await
        .starts_with("HTTP/1.1 409"));
    assert!(
        http(addr, "POST", "/internal/v1/hubs/delete", &token, &deletion)
            .await
            .starts_with("HTTP/1.1 409")
    );
    // Abrupt cancellation after policy commit; replay both journals on restart.
    server_task.abort();
    status_task.abort();
    let _ = server_task.await;
    let _ = status_task.await;
    let (server, status, quic_addr) = open_server();
    let listener = status.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(listener));
    let server_task = tokio::spawn(server.run(std::future::pending()));
    let status = http(
        addr,
        "GET",
        "/internal/v1/status?organization=org-a",
        &read_token,
        "",
    )
    .await;
    assert!(status.contains("\"id\":\"empty\",\"ports\":[{\"id\":42,\"state\":\"disconnected\"}]"));
    let mut client = kvp_transport_quic::connect(
        quic_addr,
        "localhost",
        CertificateDer::from(ca.der().to_vec()),
        vec![CertificateDer::from(new_cert.clone())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(new_key.clone())),
        "org-a",
        "empty",
    )
    .await
    .unwrap();
    client.await_admission().await.unwrap();
    let mut other = kvp_transport_quic::connect(
        quic_addr,
        "localhost",
        CertificateDer::from(ca.der().to_vec()),
        vec![CertificateDer::from(old_cert.clone())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(old_key)),
        "org-a",
        "existing",
    )
    .await
    .unwrap();
    other.await_admission().await.unwrap();
    let status = http(
        addr,
        "GET",
        "/internal/v1/status?organization=org-a",
        &read_token,
        "",
    )
    .await;
    assert!(status.contains("\"id\":42,\"state\":\"connected\""));
    let ep = "/internal/v1/effective-sessions?organization=org-a";
    let get_sessions = || async {
        let response = http(addr, "GET", ep, &token, "").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(!response.contains("PRIVATE KEY"));
        assert!(!response.contains(&base64::engine::general_purpose::STANDARD.encode(&new_key)));
        assert!(!response.contains(&base64::engine::general_purpose::STANDARD.encode(&new_cert)));
        serde_json::from_str::<serde_json::Value>(response.split("\r\n\r\n").nth(1).unwrap())
            .unwrap()
    };
    let snapshot = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let value = get_sessions().await;
            if value["sessions"].as_array().unwrap().len() == 2 {
                break value;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let sessions = snapshot["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    let first = sessions.iter().find(|s| s["portId"] == 42).unwrap();
    assert_eq!(
        first["certificateThumbprint"],
        kvp_policy::fingerprint(&new_cert)
    );
    let old_generation = first["generation"].as_str().unwrap().to_owned();
    let second = sessions.iter().find(|s| s["portId"] == 1).unwrap();
    assert_eq!(
        second["certificateThumbprint"],
        kvp_policy::fingerprint(&old_cert)
    );
    assert!(http(
        addr,
        "GET",
        "/internal/v1/effective-sessions?organization=org-b",
        &token,
        ""
    )
    .await
    .starts_with("HTTP/1.1 403"));
    client.close();
    let mut removed = false;
    for _ in 0..50 {
        if get_sessions().await["sessions"].as_array().unwrap().len() == 1 {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(removed);
    let mut client = kvp_transport_quic::connect(
        quic_addr,
        "localhost",
        CertificateDer::from(ca.der().to_vec()),
        vec![CertificateDer::from(new_cert.clone())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(new_key.clone())),
        "org-a",
        "empty",
    )
    .await
    .unwrap();
    client.await_admission().await.unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let value = get_sessions().await;
            if value["sessions"].as_array().unwrap().len() == 2 {
                break value;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let first = snapshot["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["portId"] == 42)
        .unwrap();
    assert_ne!(first["generation"], old_generation);
    assert_eq!(
        first["certificateThumbprint"],
        kvp_policy::fingerprint(&new_cert)
    );
    let stale = serde_json::json!({"organization":"org-a","id":"empty", "name":format!("42-{old_generation}"), "reasonHash":"a".repeat(64), "key":"791a568f-bec0-4924-badd-94c5fa0b8caa"}).to_string();
    assert!(http(
        addr,
        "POST",
        "/internal/v1/sessions/disconnect",
        &token,
        &stale
    )
    .await
    .starts_with("HTTP/1.1 409"));
    let snapshot = get_sessions().await;
    assert_eq!(
        snapshot["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["portId"] == 42)
            .unwrap()["certificateThumbprint"],
        kvp_policy::fingerprint(&new_cert)
    );
    client.close();
    other.close();
    server_task.abort();
    status_task.abort();
}
