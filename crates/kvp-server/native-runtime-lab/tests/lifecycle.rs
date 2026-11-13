//! Les certificats/grants sont des fixtures. Le test opt-in utilise le vrai
//! OpenVPN ; le test ordinaire utilise un double explicitement nommé.
#![cfg(target_os = "linux")]
use kvp_server::{
    provider_runtime::{HeldBackend, HeldRequest, RuntimePhase, StopReason},
    StatusConfig,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::{
    io,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
async fn get(addr: std::net::SocketAddr, path: &str, token: &str) -> (u16, Value) {
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    socket.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let code = text.split_whitespace().nth(1).unwrap().parse().unwrap();
    (
        code,
        text.split_once("\r\n\r\n")
            .filter(|(_, b)| !b.is_empty())
            .map(|(_, b)| serde_json::from_str(b).unwrap())
            .unwrap_or(Value::Null),
    )
}
struct Double {
    stops: Arc<AtomicUsize>,
    fail_stop: bool,
    fail_observe: bool,
}
impl HeldBackend for Double {
    fn observe_held(&mut self) -> io::Result<u32> {
        if self.fail_observe {
            Err(io::Error::other("injected observation failure"))
        } else {
            Ok(12345)
        }
    }
    fn stop(&mut self) -> io::Result<()> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        if self.fail_stop {
            Err(io::Error::other("injected cleanup failure"))
        } else {
            Ok(())
        }
    }
}
enum Backend {
    Double(Double),
    Native(Box<kvp_server_native_runtime_lab::NativeHeld>),
}
impl HeldBackend for Backend {
    fn observe_held(&mut self) -> io::Result<u32> {
        match self {
            Self::Double(b) => b.observe_held(),
            Self::Native(b) => b.observe_held(),
        }
    }
    fn stop(&mut self) -> io::Result<()> {
        match self {
            Self::Double(b) => b.stop(),
            Self::Native(b) => b.stop(),
        }
    }
}
struct Material {
    cert: Vec<u8>,
    key: Vec<u8>,
}
fn backend(
    native: bool,
    parent: &Path,
    stops: Arc<AtomicUsize>,
    fail_stop: bool,
    fail_observe: bool,
    material: &Material,
) -> io::Result<Backend> {
    if native {
        kvp_server_native_runtime_lab::NativeHeld::launch(
            Path::new(&std::env::var("KVPN_NATIVE_OPENVPN_IMAGE").unwrap()),
            &std::env::var("KVPN_NATIVE_OPENVPN_SHA256").unwrap(),
            parent,
            kvp_server_native_runtime_lab::HoldIdentity {
                certificate_der: &material.cert,
                private_key_pkcs8_der: &material.key,
            },
        )
        .map(|native| Backend::Native(Box::new(native)))
    } else {
        Ok(Backend::Double(Double {
            stops,
            fail_stop,
            fail_observe,
        }))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_policy_and_lifecycle_with_explicit_backend_double() {
    exercise(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires qualified OpenVPN 2.7.8, root private namespace and explicit LAB_ONLY opt-in"]
async fn native_openvpn_held_mtls_revocation_and_teardown() {
    exercise(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires qualified OpenVPN, root in fresh private namespaces and LAB_ONLY opt-in"]
async fn native_openvpn_network_drift_quarantines_engine() {
    exercise(true, true).await;
}

async fn exercise(native: bool, drift: bool) {
    let tmpdir = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
    let dir = tempfile::tempdir_in(if native { "/tmp" } else { &tmpdir }).unwrap();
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
    let now = now();
    let hash = ring::digest::digest(&ring::digest::SHA256, &client_cert)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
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
    document["provider_grants"] = json!([]);
    for id in [
        "hold-expire",
        "hold-revoke",
        "hold-cleanup",
        "hold-launch",
        "hold-panic",
        "hold-stop",
        "hold-observe",
        "hold-cancel",
    ] {
        document["provider_grants"].as_array_mut().unwrap().push(json!({
            "organization_id":"org-a", "certificate_sha256":hash, "hub_id":"hub-a", "port_id":1,
            "provider_id":id, "protocol":"openvpn", "layer":"l3", "policy_revision":2,"policy_expires_at":now+600,
            "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}], "dns":[{"suffix":"internal.example","servers":["10.2.0.53"]}]
        }));
    }
    let bytes = serde_json::to_vec(&document).unwrap();
    let policy_path = dir.path().join("policy");
    let sig_path = dir.path().join("sig");
    std::fs::write(&policy_path, &bytes).unwrap();
    std::fs::write(&sig_path, signer.sign(&bytes).as_ref()).unwrap();
    let (source, verified) = kvp_server::PolicySource::open(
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
    let mut server = kvp_server::Server::new(endpoint, verified).unwrap();
    server
        .enable_control(kvp_server::ControlConfig {
            organization_id: "org-a".into(),
            token: "b".repeat(32),
            journal_path: dir.path().join("control"),
        })
        .unwrap();
    server.set_policy_source(source);

    let runtime = server.provider_runtime();
    let service = server
        .status_service(StatusConfig {
            organization_id: "org-a".into(),
            token: "a".repeat(32),
            port: 0,
        })
        .unwrap();
    let listener = service.bind().await.unwrap();
    let addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(service.serve(listener));
    let server_task = tokio::spawn(server.run(std::future::pending()));
    let runtime_path = "/internal/v1/provider-runtime?organization=org-a";
    assert_eq!(get(addr, runtime_path, &"a".repeat(32)).await.0, 401);
    assert_eq!(
        get(
            addr,
            "/internal/v1/provider-runtime?organization=org-b",
            &"b".repeat(32)
        )
        .await
        .0,
        403
    );
    assert_eq!(
        get(addr, runtime_path, &"b".repeat(32)).await.1["runs"],
        json!([])
    );
    let material = Arc::new(Material {
        cert: client_cert.clone(),
        key: client_key.clone(),
    });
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
    let (_, inventory) = get(
        addr,
        "/internal/v1/provider-authority?organization=org-a",
        &"b".repeat(32),
    )
    .await;
    let generation = inventory["inventory"]["ports"][0]["generation"]
        .as_str()
        .unwrap();
    let request = |id: &str, key: u64| HeldRequest {
        organization: "org-a".into(),
        hub_id: "hub-a".into(),
        port_id: 1,
        generation: generation.into(),
        policy_revision: 2,
        policy_sha256: inventory["inventory"]["policySha256"]
            .as_str()
            .unwrap()
            .into(),
        provider_id: id.into(),
        routes: serde_json::from_value(document["provider_grants"][0]["routes"].clone()).unwrap(),
        dns: serde_json::from_value(document["provider_grants"][0]["dns"].clone()).unwrap(),
        idempotency_key: format!("11111111-2222-4333-8444-{key:012}"),
        reason_hash: "a".repeat(64),
        correlation_id: "0123456789abcdef0123456789abcdef".into(),
    };
    // All invalid requests must fail before invoking a backend factory.
    for field in [
        "token",
        "generation",
        "digest",
        "revision",
        "routes",
        "provider",
        "budget",
    ] {
        let mut bad = request("hold-expire", 1);
        match field {
            "generation" => bad.generation = "00".repeat(16),
            "digest" => bad.policy_sha256 = "00".repeat(32),
            "revision" => bad.policy_revision = 1,
            "routes" => bad.routes.clear(),
            "provider" => bad.provider_id = "absent".into(),
            _ => {}
        }
        let rt = runtime.clone();
        let field = field.to_owned();
        let result = tokio::task::spawn_blocking(move || {
            let token = "b".repeat(32);
            rt.supervise_held::<Double>(
                if field == "token" { "wrong" } else { &token },
                bad,
                if field == "budget" {
                    Duration::from_secs(31)
                } else {
                    Duration::from_secs(1)
                },
                || panic!("unauthorized factory invoked"),
                || false,
            )
        })
        .await
        .unwrap();
        assert!(result.is_err());
    }
    let stops = Arc::new(AtomicUsize::new(0));
    let rt = runtime.clone();
    let req = request("hold-cancel", 10);
    let cancelled = tokio::task::spawn_blocking(move || {
        rt.supervise_held::<Double>(
            &"b".repeat(32),
            req,
            Duration::from_secs(1),
            || panic!("cancelled factory invoked"),
            || true,
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(cancelled.phase, RuntimePhase::Stopped);
    assert_eq!(cancelled.stop_reason, Some(StopReason::Requested));
    assert!(cancelled.backend_pid.is_none());
    let rt = runtime.clone();
    let req = request("hold-expire", 2);
    let parent = dir.path().to_owned();
    let count = stops.clone();
    let identity = material.clone();
    let expired = tokio::task::spawn_blocking(move || {
        rt.supervise_held(
            &"b".repeat(32),
            req,
            Duration::from_millis(600),
            || backend(native, &parent, count, false, false, &identity),
            || false,
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(expired.phase, RuntimePhase::Stopped);
    assert_eq!(expired.stop_reason, Some(StopReason::LeaseExpired));
    assert_eq!(expired.activation, "unavailable");
    // The durable one-shot provider fence rejects fresh keys as well as replay.
    let rt = runtime.clone();
    let req = request("hold-expire", 3);
    assert!(
        tokio::task::spawn_blocking(move || rt.supervise_held::<Double>(
            &"b".repeat(32),
            req,
            Duration::from_secs(1),
            || panic!("provider reused"),
            || false
        ))
        .await
        .unwrap()
        .is_err()
    );

    if !native {
        // Faults are injected only in the explicit backend double.
        for (id, key, fail_stop, fail_observe, phase, reason) in [
            (
                "hold-cleanup",
                4,
                true,
                false,
                RuntimePhase::Quarantine,
                StopReason::CleanupUnconfirmed,
            ),
            (
                "hold-observe",
                5,
                false,
                true,
                RuntimePhase::Stopped,
                StopReason::BackendFailed,
            ),
            (
                "hold-stop",
                6,
                false,
                false,
                RuntimePhase::Stopped,
                StopReason::Requested,
            ),
        ] {
            let rt = runtime.clone();
            let req = request(id, key);
            let parent = dir.path().to_owned();
            let count = stops.clone();
            let identity = material.clone();
            let result = tokio::task::spawn_blocking(move || {
                let mut polls = 0;
                rt.supervise_held(
                    &"b".repeat(32),
                    req,
                    Duration::from_millis(100),
                    || backend(false, &parent, count, fail_stop, fail_observe, &identity),
                    || {
                        polls += 1;
                        id == "hold-stop" && polls > 1
                    },
                )
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result.phase, phase);
            assert_eq!(result.stop_reason, Some(reason));
        }
        let rt = runtime.clone();
        let req = request("hold-launch", 7);
        let result = tokio::task::spawn_blocking(move || {
            rt.supervise_held::<Double>(
                &"b".repeat(32),
                req,
                Duration::from_secs(1),
                || Err(io::Error::other("injected partial launch")),
                || false,
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.phase, RuntimePhase::Quarantine);
        let rt = runtime.clone();
        let req = request("hold-panic", 8);
        assert!(
            tokio::task::spawn_blocking(move || rt.supervise_held::<Double>(
                &"b".repeat(32),
                req,
                Duration::from_secs(1),
                || panic!("injected panic"),
                || false
            ))
            .await
            .is_err()
        );
    }
    // Start the actual adapter (or explicit double), observe correlated HOLD over
    // real HTTP, then apply a real signed policy revocation while it is held.
    let rt = runtime.clone();
    let req = request("hold-revoke", 9);
    let parent = dir.path().to_owned();
    let count = stops.clone();
    let identity = material.clone();
    let handle = tokio::task::spawn_blocking(move || {
        rt.supervise_held(
            &"b".repeat(32),
            req,
            Duration::from_secs(4),
            || backend(native, &parent, count, false, false, &identity),
            || false,
        )
    });
    let held = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let (_, status) = get(addr, runtime_path, &"b".repeat(32)).await;
            if let Some(run) = status["runs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["providerId"] == "hold-revoke" && r["phase"] == "held")
            {
                break run.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(held["generation"], generation);
    assert_eq!(held["policySha256"], inventory["inventory"]["policySha256"]);
    assert_eq!(held["correlationId"], "0123456789abcdef0123456789abcdef");
    assert_eq!(held["activation"], "unavailable");
    let pid = held["backendPid"].as_u64().unwrap();
    if drift {
        // Objet étranger créé par l'injecteur dans ce seul namespace jetable.
        // L'adaptateur doit l'observer et le conserver, jamais le supprimer.
        assert!(std::process::Command::new("/usr/sbin/ip")
            .args([
                "route",
                "add",
                "blackhole",
                "198.18.0.77/32",
                "table",
                "4242"
            ])
            .status()
            .unwrap()
            .success());
        let quarantined = handle.await.unwrap().unwrap();
        assert_eq!(quarantined.phase, RuntimePhase::Quarantine);
        assert_eq!(
            quarantined.stop_reason,
            Some(StopReason::CleanupUnconfirmed)
        );
        assert_eq!(quarantined.activation, "unavailable");
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        let routes = std::process::Command::new("/usr/sbin/ip")
            .args(["-j", "route", "show", "table", "4242"])
            .output()
            .unwrap();
        assert!(routes.status.success());
        let routes: Value = serde_json::from_slice(&routes.stdout).unwrap();
        assert!(routes
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["type"] == "blackhole"
                && matches!(r["dst"].as_str(), Some("198.18.0.77" | "198.18.0.77/32"))));
        let (_, status) = get(addr, runtime_path, &"b".repeat(32)).await;
        assert!(status["runs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["providerId"] == "hold-revoke"
                && r["phase"] == "quarantine"
                && r["stopReason"] == "cleanup_unconfirmed"
                && r["backendPid"].is_null()));
        client.close();
        status_task.abort();
        server_task.abort();
        let _ = status_task.await;
        let _ = server_task.await;
        return;
    }
    document["revision"] = 3.into();
    document["provider_grants"] = json!([]);
    document["revoked_subjects"] = json!([hash]);
    document["router"]["client_networks"] = json!([]);
    let next = serde_json::to_vec(&document).unwrap();
    std::fs::write(&sig_path, signer.sign(&next).as_ref()).unwrap();
    std::fs::write(&policy_path, &next).unwrap();
    let revoked = handle.await.unwrap().unwrap();
    assert_eq!(revoked.phase, RuntimePhase::Stopped);
    assert_eq!(revoked.stop_reason, Some(StopReason::AuthorityLost));
    if native {
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
    let (_, final_status) = get(addr, runtime_path, &"b".repeat(32)).await;
    assert!(final_status["runs"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["activation"] == "unavailable" && r["backendPid"].is_null()));
    if !native {
        assert!(stops.load(Ordering::SeqCst) >= 5);
    }
    client.close();
    status_task.abort();
    server_task.abort();
    let _ = status_task.await;
    let _ = server_task.await;
}
