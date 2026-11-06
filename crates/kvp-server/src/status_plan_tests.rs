use super::*;
use kvp_core::provider_selection::{Provider, ProviderState, ResourceClaims, ResourceSnapshot};
use kvp_protocol::v2::AccessProtocol;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Double {
    snapshot: Mutex<ResourceSnapshot>,
    epoch: Mutex<u64>,
}
impl PlanningAuthority for Double {
    fn snapshot(&self, _engine: &State) -> Option<(ResourceSnapshot, Vec<Provider>)> {
        Some((
            self.snapshot.lock().ok()?.clone(),
            vec![
                Provider {
                    organization_id: "org-a".into(),
                    id: "quic-lab".into(),
                    protocol: AccessProtocol::Quic,
                    l2: false,
                    l3: true,
                    state: ProviderState::Ready,
                },
                Provider {
                    organization_id: "org-a".into(),
                    id: "wg-lab".into(),
                    protocol: AccessProtocol::Wireguard,
                    l2: false,
                    l3: true,
                    state: ProviderState::Ready,
                },
            ],
        ))
    }
    fn current_epoch(&self, _engine: &State) -> Option<(String, u64)> {
        Some(("lab-owner".into(), *self.epoch.lock().ok()?))
    }
}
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
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8(response).unwrap()
}
fn body(response: &str) -> Value {
    serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

fn reopen_control(engine: &Arc<Mutex<State>>, path: &std::path::Path) {
    let mut state = engine.lock().unwrap();
    drop(state.control.take());
    state.control = Some(
        crate::control::ControlStore::open(crate::ControlConfig {
            organization_id: "org-a".into(),
            token: "b".repeat(32),
            journal_path: path.to_owned(),
        })
        .unwrap(),
    );
}

fn control_journal(engine: &Arc<Mutex<State>>) -> Vec<u8> {
    engine
        .lock()
        .unwrap()
        .control
        .as_mut()
        .unwrap()
        .test_journal_bytes()
        .unwrap()
}

#[tokio::test]
async fn signed_grant_live_session_and_lab_owner_are_required_for_plan() {
    let dir = tempfile::tempdir().unwrap();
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
    let (client_cert, client_key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let now = crate::unix_now().unwrap();
    let hash = kvp_policy::fingerprint(&client_cert);
    let mut document = json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":2,"issued_at":now-10,"expires_at":now+600,"max_sessions":4,"queue_capacity":4,
        "bindings":[
          {"certificate_der":client_cert,"organization_id":"org-a","hub_id":"hub-a","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]},
          {"certificate_der":[2],"organization_id":"org-a","hub_id":"hub-b","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
        "rules":[{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},{"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],"revoked_subjects":[],
        "router":{"interfaces":[
          {"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
          {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
          "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],"client_networks":[{"hub_id":"hub-a","port_id":1,"certificate_sha256":hash,
          "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}]}]},
        "provider_grants":[{"organization_id":"org-a","certificate_sha256":hash,"hub_id":"hub-a","port_id":1,"provider_id":"quic-lab","protocol":"quic","layer":"l3",
          "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}],"policy_revision":2,"policy_expires_at":now+600},
          {"organization_id":"org-a","certificate_sha256":hash,"hub_id":"hub-a","port_id":1,"provider_id":"wg-lab","protocol":"wireguard","layer":"l3",
          "wireguard_public_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
          "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}],"policy_revision":2,"policy_expires_at":now+600}]});
    let bytes = serde_json::to_vec(&document).unwrap();
    let policy_path = dir.path().join("policy");
    let sig_path = dir.path().join("sig");
    std::fs::write(&policy_path, &bytes).unwrap();
    std::fs::write(&sig_path, signer.sign(&bytes).as_ref()).unwrap();
    // Windows requires both journals to be provisioned before their exclusive open.
    std::fs::write(dir.path().join("revision"), []).unwrap();
    std::fs::write(dir.path().join("control"), []).unwrap();
    let (source, verified) = crate::PolicySource::open(
        policy_path.clone(),
        sig_path.clone(),
        signer.public_key().as_ref().to_vec(),
        "org-a".into(),
        dir.path().join("revision"),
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
    let mut server = crate::Server::new(endpoint, verified).unwrap();
    server
        .enable_control(crate::ControlConfig {
            organization_id: "org-a".into(),
            token: "b".repeat(32),
            journal_path: dir.path().join("control"),
        })
        .unwrap();
    server.set_policy_source(source);
    let config = || StatusConfig {
        organization_id: "org-a".into(),
        token: "a".repeat(32),
        port: 0,
    };
    let default_status = server.status_service(config()).unwrap();
    let default_listener = default_status.bind().await.unwrap();
    let default_addr = default_listener.local_addr().unwrap();
    let default_task = tokio::spawn(default_status.serve(default_listener));
    let authority = Arc::new(Double {
        snapshot: Mutex::new(ResourceSnapshot {
            provenance: "lab-owner".into(),
            epoch_before: 7,
            epoch_after: 7,
            captured_at: now - 1,
            expires_at: now + 300,
            all_providers_and_organizations: true,
            routes_complete: true,
            dns_complete: true,
            claims: vec![
                ResourceClaims {
                    organization_id: "org-a".into(),
                    provider_id: "quic-lab".into(),
                    routes: vec![],
                    dns_suffixes: vec![],
                },
                ResourceClaims {
                    organization_id: "org-a".into(),
                    provider_id: "wg-lab".into(),
                    routes: vec![],
                    dns_suffixes: vec![],
                },
            ],
        }),
        epoch: Mutex::new(7),
    });
    let mut status = server.status_service(config()).unwrap();
    Arc::get_mut(&mut status.state).unwrap().authority = authority.clone();
    let listener = status.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(listener));
    let engine = server.state.clone();
    let server_task = tokio::spawn(server.run(std::future::pending()));
    // The default service has the installed engine source, not the planning
    // double. Exercise it over real HTTP before any QUIC session exists.
    let authority_path = "/internal/v1/provider-authority?organization=org-a";
    for (token, path, code) in [
        ("a".repeat(32), authority_path.to_owned(), "401"),
        (
            "b".repeat(32),
            authority_path.replace("org-a", "org-b"),
            "403",
        ),
    ] {
        assert!(http(default_addr, "GET", &path, &token, "")
            .await
            .starts_with(&format!("HTTP/1.1 {code}")));
    }
    let response = http(default_addr, "GET", authority_path, &"b".repeat(32), "").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("cache-control: no-store"));
    let before_admission = body(&response);
    assert_eq!(before_admission["inventory"]["sessionsObserved"], 0);
    assert_eq!(
        before_admission["inventory"]["ports"][0]["session"],
        "absent"
    );
    assert_eq!(
        before_admission["inventory"]["ports"][0]["generation"],
        Value::Null
    );
    assert_eq!(
        before_admission["inventory"]["routerPorts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let mut client = kvp_transport_quic::connect(
        quic_addr,
        "localhost",
        CertificateDer::from(ca.der().to_vec()),
        vec![CertificateDer::from(client_cert)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(client_key)),
        "org-a",
        "hub-a",
    )
    .await
    .unwrap();
    client.await_admission().await.unwrap();
    let sessions = body(
        &http(
            addr,
            "GET",
            "/internal/v1/effective-sessions?organization=org-a",
            &"b".repeat(32),
            "",
        )
        .await,
    );
    let generation = sessions["sessions"][0]["generation"].as_str().unwrap();
    // WG consultation uses the REAL admitted mTLS session and real signed
    // policy/journal, never the planning Double installed on the other status.
    use crate::wireguard_binding::{BindingError, WireGuardBindingMonitor, WireGuardBindingTarget};
    let wg_target = WireGuardBindingTarget {
        organization: "org-a".into(),
        hub_id: "hub-a".into(),
        port_id: 1,
        generation: generation.into(),
        policy_revision: 2,
        policy_sha256: kvp_policy::fingerprint(&bytes),
        provider_id: "wg-lab".into(),
        public_key: [3; 32],
        routes: vec![kvp_policy::ClientRoute {
            prefix: "10.2.0.0/24".into(),
            next_hop: "10.1.0.1".parse().unwrap(),
        }],
        dns: vec![kvp_policy::ClientDns {
            suffix: "internal.example".into(),
            servers: vec!["10.2.0.53".parse().unwrap()],
        }],
    };
    let monitor = |target| WireGuardBindingMonitor::new(engine.clone(), &"b".repeat(32), target);
    for token in ["", &"a".repeat(32), &"b".repeat(31)] {
        assert!(matches!(
            WireGuardBindingMonitor::new(engine.clone(), token, wg_target.clone()),
            Err(BindingError::Denied)
        ));
    }
    for mutation in 0..13 {
        let mut wrong = wg_target.clone();
        match mutation {
            0 => wrong.organization = "org-b".into(),
            1 => wrong.hub_id = "hub-b".into(),
            2 => wrong.port_id = 2,
            3 => wrong.generation = "00".repeat(16),
            4 => wrong.policy_revision = 1,
            5 => wrong.policy_sha256 = "0".repeat(64),
            6 => wrong.provider_id = "quic-lab".into(),
            7 => wrong.public_key = [4; 32],
            8 => wrong.routes.clear(),
            9 => wrong.routes[0].next_hop = "10.1.0.9".parse().unwrap(),
            10 => wrong.dns.clear(),
            11 => wrong.generation = "AB".repeat(16),
            _ => wrong.public_key = [0; 32],
        }
        assert!(monitor(wrong).is_err(), "WG target mutation {mutation}");
    }
    let before_binding = control_journal(&engine);
    let mut wg_monitor = monitor(wg_target.clone()).unwrap();
    let binding = wg_monitor.observe().unwrap();
    assert_eq!(
        binding.grant().wireguard_public_key.as_deref(),
        document["provider_grants"][1]["wireguard_public_key"].as_str()
    );
    assert_eq!(binding.grant().certificate_sha256, hash);
    assert_eq!(
        binding
            .generation()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        generation
    );
    assert!(binding.checked_at() < binding.expires_at());
    assert_eq!(control_journal(&engine), before_binding);
    // Explicit state faults: the transport fixture above remains real, these
    // mutations do not pretend to be network events or certificate issuance.
    for change_generation in [false, true] {
        let mut guarded = monitor(wg_target.clone()).unwrap();
        let original = {
            let mut state = engine.lock().unwrap();
            let session = state
                .sessions
                .get_mut(&("org-a".into(), "hub-a".into(), 1))
                .unwrap();
            let original = session.generation;
            if change_generation {
                session.generation = [99; 16];
            } else {
                session.admitted = false;
            }
            original
        };
        assert!(matches!(guarded.observe(), Err(BindingError::Denied)));
        {
            let mut state = engine.lock().unwrap();
            let session = state
                .sessions
                .get_mut(&("org-a".into(), "hub-a".into(), 1))
                .unwrap();
            session.generation = original;
            session.admitted = true;
        }
        assert!(matches!(guarded.observe(), Err(BindingError::Invalidated)));
    }
    let mut rotated = monitor(wg_target.clone()).unwrap();
    engine.lock().unwrap().control.as_mut().unwrap().token = "c".repeat(32);
    assert!(matches!(rotated.observe(), Err(BindingError::Denied)));
    engine.lock().unwrap().control.as_mut().unwrap().token = "b".repeat(32);
    assert!(matches!(rotated.observe(), Err(BindingError::Invalidated)));
    let response = http(default_addr, "GET", authority_path, &"b".repeat(32), "").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let observed = body(&response);
    assert_eq!(observed["scope"], "engine_virtual_resources");
    assert_eq!(observed["machineOwnership"], "unavailable");
    assert_eq!(observed["activation"], "unavailable");
    assert_eq!(observed["fallback"], false);
    assert_eq!(observed["inventory"]["sessionsObserved"], 1);
    assert_eq!(observed["inventory"]["ports"][0]["session"], "admitted");
    assert_eq!(observed["inventory"]["ports"][0]["generation"], generation);
    assert_eq!(
        observed["inventory"]["policySha256"],
        kvp_policy::fingerprint(&bytes)
    );
    assert!(
        observed["inventory"]["epoch"].as_u64().unwrap()
            > before_admission["inventory"]["epoch"].as_u64().unwrap()
    );
    let repeated = body(&http(default_addr, "GET", authority_path, &"b".repeat(32), "").await);
    assert_eq!(
        repeated["inventory"]["epoch"],
        observed["inventory"]["epoch"]
    );
    assert_eq!(
        repeated["inventory"]["provenance"],
        observed["inventory"]["provenance"]
    );
    // Diagnostic bodies contain neither certificate bytes nor credentials.
    assert!(!response.contains(&"b".repeat(32)));
    assert!(!response.contains("certificate_der") && !response.contains("Connected"));
    let request = json!({"organization":"org-a", "hubId":"hub-a", "portId":1, "generation":generation,
        "correlationId":"0123456789abcdef0123456789abcdef",
        "idempotencyKey":"11111111-2222-4333-8444-555555555555","reasonHash":"a".repeat(64),
        "policyRevision":2,"policySha256":kvp_policy::fingerprint(&bytes),"providerId":"quic-lab","protocol":"quic","layer":"l3",
        "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}]});
    let path = "/internal/v1/providers/plan";
    for value in [
        json!(null),
        json!(0),
        json!(""),
        json!("a".repeat(31)),
        json!("a".repeat(33)),
        json!("A".repeat(32)),
        json!("g".repeat(32)),
        json!("é".repeat(32)),
        json!(format!("{}\r\n", "a".repeat(30))),
    ] {
        let mut invalid = request.clone();
        invalid["correlationId"] = value;
        assert!(
            http(addr, "POST", path, &"b".repeat(32), &invalid.to_string())
                .await
                .starts_with("HTTP/1.1 400")
        );
    }
    let mut missing = request.clone();
    missing.as_object_mut().unwrap().remove("correlationId");
    let duplicate = request.to_string().replacen(
        "{",
        "{\"correlationId\":\"0123456789abcdef0123456789abcdef\",",
        1,
    );
    let unknown_case = request
        .to_string()
        .replacen("correlationId", "CorrelationId", 1);
    for invalid in [missing.to_string(), duplicate, unknown_case] {
        assert!(http(addr, "POST", path, &"b".repeat(32), &invalid)
            .await
            .starts_with("HTTP/1.1 400"));
    }
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &"x".repeat(16385))
            .await
            .starts_with("HTTP/1.1 413")
    );
    assert!(http(
        default_addr,
        "POST",
        path,
        &"b".repeat(32),
        &request.to_string()
    )
    .await
    .starts_with("HTTP/1.1 503"));
    assert!(
        http(addr, "POST", path, &"a".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 401")
    );
    // LAB_ONLY: WG has both a signed grant and a ready inventory double, but
    // the server has no global key registry or possession proof. A rejected
    // plan must not append a candidate audit or configure any peer.
    let journal_path = dir.path().join("control");
    let before_wg = control_journal(&engine);
    let mut wg_request = request.clone();
    wg_request["providerId"] = "wg-lab".into();
    wg_request["protocol"] = "wireguard".into();
    wg_request["idempotencyKey"] = "11111111-2222-4333-8444-555555555558".into();
    let wg_response = http(addr, "POST", path, &"b".repeat(32), &wg_request.to_string()).await;
    assert!(wg_response.starts_with("HTTP/1.1 403"), "{wg_response}");
    assert_eq!(control_journal(&engine), before_wg);
    let response = http(addr, "POST", path, &"b".repeat(32), &request.to_string()).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let candidate = body(&response);
    assert_eq!(candidate["result"], "candidate");
    assert_eq!(candidate["fallback"], false);
    assert_eq!(candidate["providerId"], "quic-lab");
    assert_eq!(candidate["resourceEpoch"], 7);
    assert_eq!(candidate["routes"], request["routes"]);
    // The journal is the durable audit of the candidate; neither the signed
    // routes/DNS nor the control token or the reason hash are stored in clear.
    let journal = String::from_utf8(control_journal(&engine)).unwrap();
    assert!(journal.contains("\"action\":\"provider.plan\""));
    assert!(journal.contains("\"result\":\"candidate_prepared\""));
    assert!(!journal.contains("10.2.0.0/24") && !journal.contains("internal.example"));
    assert!(!journal.contains(&"b".repeat(32)) && !journal.contains(&"a".repeat(64)));
    let mut retried = request.clone();
    retried["correlationId"] = "fedcba9876543210fedcba9876543210".into();
    let parsed: ProviderPlanRequest = serde_json::from_value(request.clone()).unwrap();
    let retried_parsed: ProviderPlanRequest = serde_json::from_value(retried.clone()).unwrap();
    let canonical = serde_json::to_vec(&parsed).unwrap();
    assert_eq!(canonical, serde_json::to_vec(&retried_parsed).unwrap());
    assert!(!String::from_utf8(canonical)
        .unwrap()
        .contains("correlationId"));
    let mut divergent = request.clone();
    divergent["reasonHash"] = "c".repeat(64).into();
    for payload in [&request, &retried, &divergent] {
        assert!(
            http(addr, "POST", path, &"b".repeat(32), &payload.to_string())
                .await
                .starts_with("HTTP/1.1 409")
        );
    }
    reopen_control(&engine, &journal_path);
    for payload in [&request, &retried, &divergent] {
        assert!(
            http(addr, "POST", path, &"b".repeat(32), &payload.to_string())
                .await
                .starts_with("HTTP/1.1 409")
        );
    }
    let original_request = request.clone();
    let mut request = request;
    request["idempotencyKey"] = "11111111-2222-4333-8444-555555555557".into();
    for (field, value) in [
        ("organization", json!("org-b")),
        ("hubId", json!("hub-b")),
        ("generation", json!("00".repeat(16))),
        ("providerId", json!("other")),
        ("protocol", json!("wireguard")),
        ("policyRevision", json!(1)),
        (
            "routes",
            json!([{"prefix":"10.3.0.0/24","next_hop":"10.1.0.1"}]),
        ),
        (
            "dns",
            json!([{"suffix":"other.example","servers":["10.2.0.53"]}]),
        ),
        ("fallback", json!(true)),
    ] {
        let mut wrong = request.clone();
        wrong[field] = value;
        assert!(
            !http(addr, "POST", path, &"b".repeat(32), &wrong.to_string())
                .await
                .starts_with("HTTP/1.1 200"),
            "{field}"
        );
    }
    let saved_hash = {
        let mut state = engine.lock().unwrap();
        let session = state
            .sessions
            .get_mut(&("org-a".into(), "hub-a".into(), 1))
            .unwrap();
        let saved = session.certificate_sha256;
        session.certificate_sha256 = Some([99; 32]);
        saved
    };
    // Fault injection in native engine state is explicitly not a new TLS fact.
    assert!(matches!(
        wg_monitor.observe(),
        Err(BindingError::Unavailable)
    ));
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 403")
    );
    // Fault injection (not native evidence): an observed TLS identity that no
    // longer matches the binding makes the actual source unavailable.
    assert!(
        http(default_addr, "GET", authority_path, &"b".repeat(32), "")
            .await
            .starts_with("HTTP/1.1 503")
    );
    engine
        .lock()
        .unwrap()
        .sessions
        .get_mut(&("org-a".into(), "hub-a".into(), 1))
        .unwrap()
        .certificate_sha256 = saved_hash;
    assert!(matches!(
        wg_monitor.observe(),
        Err(BindingError::Invalidated)
    ));
    // A new consultation can recover; an invalidated instance cannot.
    assert!(monitor(wg_target.clone()).unwrap().observe().is_ok());
    assert!(
        http(default_addr, "GET", authority_path, &"b".repeat(32), "")
            .await
            .starts_with("HTTP/1.1 200")
    );
    // A missing actual port cannot be replaced with its signed declaration.
    let saved_port = {
        let mut state = engine.lock().unwrap();
        let hub = state.fabric.hub_mut("org-a", "org-a", "hub-a").unwrap();
        let port = hub.port(1).unwrap().clone();
        hub.detach_port(1).unwrap();
        port
    };
    assert!(monitor(wg_target.clone()).is_err());
    assert!(
        http(default_addr, "GET", authority_path, &"b".repeat(32), "")
            .await
            .starts_with("HTTP/1.1 503")
    );
    engine
        .lock()
        .unwrap()
        .fabric
        .hub_mut("org-a", "org-a", "hub-a")
        .unwrap()
        .attach_port(1, saved_port)
        .unwrap();
    *authority.epoch.lock().unwrap() = 8;
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    *authority.epoch.lock().unwrap() = 7;
    authority
        .snapshot
        .lock()
        .unwrap()
        .claims
        .push(ResourceClaims {
            organization_id: "org-b".into(),
            provider_id: "other".into(),
            routes: vec!["10.2.0.0/24".into()],
            dns_suffixes: vec![],
        });
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    authority.snapshot.lock().unwrap().claims.pop();
    authority
        .snapshot
        .lock()
        .unwrap()
        .claims
        .push(ResourceClaims {
            organization_id: "org-b".into(),
            provider_id: "other".into(),
            routes: vec![],
            dns_suffixes: vec!["child.internal.example".into()],
        });
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    authority.snapshot.lock().unwrap().claims.pop();
    let snapshot_expiration = authority.snapshot.lock().unwrap().expires_at;
    authority.snapshot.lock().unwrap().expires_at = crate::unix_now().unwrap();
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    authority.snapshot.lock().unwrap().expires_at = snapshot_expiration;
    // A real candidate reaches the journal write, which is fault-injected at
    // the same write/sync boundary. No 200 is possible and the store poisons.
    let before_failure = control_journal(&engine);
    let mut failed = request.clone();
    failed["idempotencyKey"] = "11111111-2222-4333-8444-555555555556".into();
    engine
        .lock()
        .unwrap()
        .control
        .as_mut()
        .unwrap()
        .inject_write_failure();
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &failed.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &failed.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    assert_eq!(control_journal(&engine), before_failure);
    reopen_control(&engine, &journal_path);
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &failed.to_string())
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &failed.to_string())
            .await
            .starts_with("HTTP/1.1 409")
    );
    authority.snapshot.lock().unwrap().claims.clear();
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );

    let expires = crate::unix_now().unwrap() + 15;
    let mut stale_wg_monitor = monitor(wg_target.clone()).unwrap();
    document["expires_at"] = expires.into();
    document["revision"] = 3.into();
    document["provider_grants"] = json!([]);
    document["revoked_subjects"] = json!([hash]);
    document["router"]["client_networks"] = json!([]);
    let next = serde_json::to_vec(&document).unwrap();
    // Advance the real revision journal first while the engine still holds the
    // old policy: the old signed grant must immediately fail as a replay.
    {
        let state = engine.lock().unwrap();
        let mut store = state.revision_store.as_ref().unwrap().lock().unwrap();
        kvp_policy::VerifiedPolicy::verify_and_commit(
            &next,
            signer.sign(&next).as_ref(),
            signer.public_key().as_ref(),
            "org-a",
            crate::unix_now().unwrap(),
            &mut store,
        )
        .unwrap();
    }
    // Journal advancement fences the old binding BEFORE policy reload.
    assert!(stale_wg_monitor.observe().is_err());
    assert!(monitor(wg_target.clone()).is_err());
    assert!(
        http(default_addr, "GET", authority_path, &"b".repeat(32), "")
            .await
            .starts_with("HTTP/1.1 503")
    );
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 403")
    );
    std::fs::write(&sig_path, signer.sign(&next).as_ref()).unwrap();
    std::fs::write(&policy_path, &next).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if engine.lock().unwrap().policy.revision == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    let after_revocation =
        body(&http(default_addr, "GET", authority_path, &"b".repeat(32), "").await);
    assert_eq!(after_revocation["inventory"]["policyRevision"], 3);
    assert_eq!(after_revocation["inventory"]["sessionsObserved"], 0);
    assert_eq!(
        after_revocation["inventory"]["ports"][0]["session"],
        "absent"
    );
    assert!(
        after_revocation["inventory"]["epoch"].as_u64().unwrap()
            > observed["inventory"]["epoch"].as_u64().unwrap()
    );
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &request.to_string())
            .await
            .starts_with("HTTP/1.1 409")
    );
    let mut revoked = request.clone();
    revoked["policyRevision"] = 3.into();
    revoked["policySha256"] = kvp_policy::fingerprint(&next).into();
    assert!(
        http(addr, "POST", path, &"b".repeat(32), &revoked.to_string())
            .await
            .starts_with("HTTP/1.1 403")
    );
    // Stop the actual server and status listeners, reopen the durable journal
    // in a new server instance, and retry the original request without a session.
    client.close();
    status_task.abort();
    default_task.abort();
    server_task.abort();
    let _ = status_task.await;
    let _ = default_task.await;
    let _ = server_task.await;
    drop(engine);
    let (source2, verified2) = crate::PolicySource::open(
        policy_path.clone(),
        sig_path.clone(),
        signer.public_key().as_ref().to_vec(),
        "org-a".into(),
        dir.path().join("revision"),
        &[7; 32],
    )
    .unwrap();
    let endpoint2 = kvp_transport_quic::server_endpoint_policy_lab(
        "127.0.0.1:0".parse().unwrap(),
        vec![CertificateDer::from(server_cert)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(server_key)),
        CertificateDer::from(ca.der().to_vec()),
    )
    .unwrap();
    let mut server2 = crate::Server::new(endpoint2, verified2).unwrap();
    server2
        .enable_control(crate::ControlConfig {
            organization_id: "org-a".into(),
            token: "b".repeat(32),
            journal_path: journal_path.clone(),
        })
        .unwrap();
    server2.set_policy_source(source2);
    let mut status2 = server2.status_service(config()).unwrap();
    Arc::get_mut(&mut status2.state).unwrap().authority = authority.clone();
    let listener2 = status2.bind().await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let status_task2 = tokio::spawn(status2.serve(listener2));
    let server_task2 = tokio::spawn(server2.run(std::future::pending()));
    assert!(http(
        addr2,
        "POST",
        path,
        &"b".repeat(32),
        &original_request.to_string()
    )
    .await
    .starts_with("HTTP/1.1 409"));
    let mut original_divergent = original_request.clone();
    original_divergent["reasonHash"] = "c".repeat(64).into();
    assert!(http(
        addr2,
        "POST",
        path,
        &"b".repeat(32),
        &original_divergent.to_string()
    )
    .await
    .starts_with("HTTP/1.1 409"));
    tokio::time::timeout(Duration::from_secs(18), async {
        while crate::unix_now().unwrap() < expires {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        http(addr2, "POST", path, &"b".repeat(32), &revoked.to_string())
            .await
            .starts_with("HTTP/1.1 503")
    );
    status_task2.abort();
    server_task2.abort();
}
