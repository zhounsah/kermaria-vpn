//! Loopback KVP4 transport test with an in-memory account broker fixture.
//! This exercises the transport and signed subject authorization directly.
//! The commercial engine's broker and session recheck are outside this harness.
use std::{net::SocketAddr, sync::Arc, time::Duration};

use kvp_policy::{SubjectMode, VerifiedPolicy};
use kvp_transport_quic::directory_tls::{Admission, Endpoint, ALPN};
use rcgen::{CertificateParams, KeyPair};
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SUBJECT: &str = "local:0123456789abcdef0123456789abcdef";
const PASSWORD: &str = "fixture-password";

type Client = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

fn policy() -> VerifiedPolicy {
    let document = serde_json::to_vec(&serde_json::json!({
        "version":2, "lab_only":false, "organization_id":"org-a", "revision":1,
        "issued_at":10, "expires_at":4102444800_u64, "max_sessions":4, "queue_capacity":4,
        "bindings":[], "rules":[], "revoked_subjects":[],
        "subject_bindings":[{"organization_id":"org-a", "hub_id":"hub-a", "subject_sid":SUBJECT,
            "port_id":7, "vlan_id":2, "source_mac":[2,0,0,0,0,1], "allowed_modes":["l2"]}]
    }))
    .unwrap();
    verify_fixture(&document, 20)
}

fn verify_fixture(document: &[u8], now: u64) -> VerifiedPolicy {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[45; 32]).unwrap();
    VerifiedPolicy::verify_active_candidate_readonly(
        document,
        signer.sign(document).as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        now,
        |_| Ok(()),
    )
    .unwrap()
}

async fn client(
    addr: SocketAddr,
    cert: rustls::pki_types::CertificateDer<'static>,
    hub: &str,
    password: &str,
) -> Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(ALPN));
    let org = "org-a";
    let username = "local\\alice";
    let mut wire = b"KVP4\0\x04".to_vec();
    wire.extend_from_slice(&[2, org.len() as u8, hub.len() as u8]);
    wire.extend_from_slice(&(username.len() as u16).to_be_bytes());
    wire.extend_from_slice(&(password.len() as u16).to_be_bytes());
    wire.extend_from_slice(&[1; 16]);
    wire.extend_from_slice(org.as_bytes());
    wire.extend_from_slice(hub.as_bytes());
    wire.extend_from_slice(username.as_bytes());
    wire.extend_from_slice(password.as_bytes());
    tls.write_all(&wire).await.unwrap();
    tls
}

// A deliberately isolated account fixture. The engine's Windows broker is not invoked.
fn authenticate(username: &str, password: &[u8]) -> Option<&'static str> {
    (username == "local\\alice" && password == PASSWORD.as_bytes()).then_some(SUBJECT)
}

async fn handle(endpoint: Endpoint, verified: VerifiedPolicy, now: u64) -> bool {
    let request = endpoint
        .accept(&["127.0.0.1".parse().unwrap()])
        .await
        .unwrap();
    assert!(request.client_certificate.is_none());
    let Some(subject) = authenticate(&request.username, request.password.as_bytes()) else {
        return false;
    };
    let Ok(binding) = verified.authorize_subject(
        &request.organization_id,
        &request.hub_id,
        subject,
        SubjectMode::L2,
        now,
    ) else {
        return false;
    };
    let admission = Admission {
        session_id: [2; 16],
        policy_revision: verified.policy().revision,
        expires_at: verified.policy().expires_at,
        port: binding.port_id,
        vlan: binding.vlan_id,
        source_mac: binding.source_mac,
        subject_hash: kvp_policy::subject_hash("org-a", subject).unwrap(),
        organization_id: "org-a",
        hub_id: "hub-a",
        layer: 2,
    };
    let session = request.admit(&admission).await.unwrap();
    let (mut sender, mut receiver) = session.split();
    let frame = receiver.receive_frame().await.unwrap();
    sender.send_frame(&frame).await.unwrap();
    true
}

#[tokio::test]
async fn local_password_without_client_certificate_admission_traffic_and_refusals() {
    exercise_tls(policy(), 20).await;
}

#[tokio::test]
#[ignore = "requires a policy exported by CommercialAuth.Tests --export-first-vlan-fixture"]
async fn first_vlan_from_commercial_console_compiler_admits_and_transports_frames() {
    let path = std::env::var_os("KVP_FIRST_VLAN_FIXTURE").expect("KVP_FIRST_VLAN_FIXTURE is required");
    let policy = verify_fixture(&std::fs::read(path).unwrap(), 900);
    let segment = &policy.policy().ethernet_segments[0];
    assert_eq!(policy.policy().revision, 2);
    assert_eq!(segment.hub_id, "hub-a");
    assert_eq!(segment.vlan_id, 7);
    assert!(segment.bridge.is_none());
    let _engine = kvp_server::Server::new_commercial(policy.clone()).unwrap();
    exercise_tls(policy, 900).await;
}

async fn exercise_tls(verified: VerifiedPolicy, now: u64) {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let identity = kvp_transport_quic::server_identity::from_pkcs8(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let endpoint = Endpoint::bind(addr, identity, None).await.unwrap();
    let binding = verified.authorize_subject("org-a", "hub-a", SUBJECT, SubjectMode::L2, now).unwrap();
    let expected_port = binding.port_id;
    let expected_vlan = binding.vlan_id;

    let task = tokio::spawn(handle(endpoint.clone(), verified.clone(), now));
    let mut tls = client(addr, cert.der().clone(), "hub-a", PASSWORD).await;
    let mut admission = vec![0; 101 + "org-a".len() + "hub-a".len()];
    tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut admission))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&admission[..9], b"KVA4\0\x04\x02\x05\x05");
    assert_eq!(&admission[9..25], &[1; 16]);
    assert_eq!(&admission[57..61], &expected_port.to_be_bytes());
    assert_eq!(&admission[61..63], &expected_vlan.to_be_bytes());
    let frame = vec![0x5a; 60];
    tls.write_all(&(frame.len() as u16).to_be_bytes())
        .await
        .unwrap();
    tls.write_all(&frame).await.unwrap();
    let mut echo = vec![0; 62];
    tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo[..2], &60_u16.to_be_bytes());
    assert_eq!(&echo[2..], frame);
    assert!(task.await.unwrap());

    for (hub, password) in [("hub-a", "wrong-password"), ("other", PASSWORD)] {
        let task = tokio::spawn(handle(endpoint.clone(), verified.clone(), now));
        let mut tls = client(addr, cert.der().clone(), hub, password).await;
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut byte))
            .await
            .unwrap();
        assert!(
            matches!(read, Ok(0) | Err(_)),
            "unexpected admission for refused credentials or hub"
        );
        assert!(!task.await.unwrap());
    }
}
