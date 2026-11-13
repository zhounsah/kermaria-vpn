use kvp_policy::{fingerprint, RevisionStore, VerifiedPolicy};
use kvp_server::enrollment::{PortChange, PortChangeRequest};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;

#[test]
fn proposed_revocation_requires_new_signed_effective_policy() {
    let key = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revisions");
    std::fs::write(&path, b"").unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", key.public_key().as_ref(), &[7; 32]).unwrap();
    let base = serde_json::to_vec(&json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":1,"issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
        "bindings":[{"certificate_der":[1],"organization_id":"org-a","hub_id":"hub","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]}],"rules":[],"revoked_subjects":[]})).unwrap();
    let verified = VerifiedPolicy::verify_and_commit(
        &base,
        key.sign(&base).as_ref(),
        key.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    let mut request = PortChangeRequest {
        organization: "org-a".into(),
        hub_id: "hub".into(),
        port_id: 1,
        certificate_thumbprint: fingerprint(&[1]),
        base_revision: 1,
        base_sha256: fingerprint(&base),
        idempotency_key: "391a568f-bec0-4924-badd-94c5fa0b8caa".into(),
        reason_hash: "c".repeat(64),
        change: PortChange::RevokeCertificate,
    };
    assert!(!request.matches_applied(&verified));
    let proposal = request.propose(&verified, 20, 90).unwrap();
    let bytes = serde_json::to_vec(&proposal).unwrap();
    let updated = VerifiedPolicy::verify_and_commit(
        &bytes,
        key.sign(&bytes).as_ref(),
        key.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap();
    assert!(request.matches_applied(&updated));
    assert!(updated.authorize("org-a", "hub", &[1], 20).is_err());
    request.organization = "org-b".into();
    assert!(!request.matches_applied(&updated));
    assert!(request.propose(&verified, 20, 90).is_err());
}

#[tokio::test]
async fn real_http_journal_signer_and_reload_confirm_revocation() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        token: &str,
        body: &str,
    ) -> String {
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        socket.write_all(format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        let mut output = Vec::new();
        socket.read_to_end(&mut output).await.unwrap();
        String::from_utf8(output).unwrap()
    }
    let dir = tempfile::tempdir().unwrap();
    let path = |s: &str| dir.path().join(s);
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issue = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params.extended_key_usages = vec![usage];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    };
    let (server_cert, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, _) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
    let key_doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(key_doc.as_ref()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let policy = json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":1,"issued_at":now-1,"expires_at":now+600,"max_sessions":4,"queue_capacity":4,
        "bindings":[{"certificate_der":client_cert,"organization_id":"org-a","hub_id":"hub","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]}],"rules":[],"revoked_subjects":[]});
    let bytes = serde_json::to_vec(&policy).unwrap();
    for (name, data) in [
        ("policy", bytes.clone()),
        ("sig", key.sign(&bytes).as_ref().to_vec()),
        ("pub", key.public_key().as_ref().to_vec()),
        ("priv", key_doc.as_ref().to_vec()),
        ("secret", vec![7; 32]),
        ("engine", vec![]),
        ("signer", vec![]),
        ("control", vec![]),
    ] {
        std::fs::write(path(name), data).unwrap();
    }
    let (source, verified) = kvp_server::PolicySource::open(
        path("policy"),
        path("sig"),
        key.public_key().as_ref().to_vec(),
        "org-a".into(),
        path("engine"),
        &[7; 32],
    )
    .unwrap();
    let endpoint = kvp_transport_quic::server_endpoint_policy_lab(
        "127.0.0.1:0".parse().unwrap(),
        vec![CertificateDer::from(server_cert)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(server_key)),
        CertificateDer::from(ca.der().to_vec()),
    )
    .unwrap();
    let mut server = kvp_server::Server::new(endpoint, verified).unwrap();
    let token = "b".repeat(32);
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
            token: "a".repeat(32),
            port: 0,
        })
        .unwrap();
    let listener = status.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(listener));
    let server_task = tokio::spawn(server.run(std::future::pending()));
    let request = json!({"organization":"org-a","hubId":"hub","portId":1,"certificateThumbprint":fingerprint(&client_cert),"baseRevision":1,"baseSha256":fingerprint(&bytes),"idempotencyKey":"391a568f-bec0-4924-badd-94c5fa0b8caa","reasonHash":"c".repeat(64),"change":{"operation":"revoke_certificate"}});
    let body = request.to_string();
    let route = "/internal/v1/port-changes";
    let base_response = http(
        addr,
        "GET",
        "/internal/v1/port-changes/base?organization=org-a",
        &token,
        "",
    )
    .await;
    assert!(base_response.starts_with("HTTP/1.1 200"));
    assert!(base_response.contains(&fingerprint(&bytes)));
    assert!(http(addr, "POST", route, &"x".repeat(32), &body)
        .await
        .starts_with("HTTP/1.1 401"));
    let mut foreign = request.clone();
    foreign["organization"] = "org-b".into();
    assert!(http(addr, "POST", route, &token, &foreign.to_string())
        .await
        .starts_with("HTTP/1.1 403"));
    assert!(http(addr, "POST", route, &token, &body)
        .await
        .starts_with("HTTP/1.1 201"));
    assert!(http(addr, "POST", route, &token, &body)
        .await
        .starts_with("HTTP/1.1 200"));
    let mut changed = request.clone();
    changed["portId"] = 2.into();
    assert!(http(addr, "POST", route, &token, &changed.to_string())
        .await
        .starts_with("HTTP/1.1 409"));
    assert!(http(
        addr,
        "POST",
        "/internal/v1/port-changes/apply",
        &token,
        &body
    )
    .await
    .starts_with("HTTP/1.1 409"));
    let pending = http(addr,"GET","/internal/v1/port-changes/pending?organization=org-a&idempotencyKey=391a568f-bec0-4924-badd-94c5fa0b8caa",&token,"").await;
    assert!(pending.starts_with("HTTP/1.1 200"));
    std::fs::write(path("request"), pending.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_kvp-port-change-approve-lab"))
        .current_dir(dir.path())
        .args([
            "request",
            "policy",
            "sig",
            "pub",
            "priv",
            "signer",
            "secret",
            &(now + 600).to_string(),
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
    let output_again =
        std::process::Command::new(env!("CARGO_BIN_EXE_kvp-port-change-approve-lab"))
            .current_dir(dir.path())
            .args([
                "request",
                "policy",
                "sig",
                "pub",
                "priv",
                "signer",
                "secret",
                &(now + 600).to_string(),
                "out",
                "out.sig",
            ])
            .output()
            .unwrap();
    assert!(
        output_again.status.success(),
        "reprise signataire : {}",
        String::from_utf8_lossy(&output_again.stderr)
    );
    std::fs::write(path("sig"), std::fs::read(path("out.sig")).unwrap()).unwrap();
    std::fs::write(path("policy"), std::fs::read(path("out")).unwrap()).unwrap();
    let mut applied = false;
    for _ in 0..30 {
        if http(
            addr,
            "POST",
            "/internal/v1/port-changes/apply",
            &token,
            &body,
        )
        .await
        .starts_with("HTTP/1.1 200")
        {
            applied = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(applied, "politique non appliquée");
    status_task.abort();
    server_task.abort();
}
