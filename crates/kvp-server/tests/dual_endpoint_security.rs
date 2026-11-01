#![cfg(unix)]
//! LAB_ONLY : trois processus sur loopback, trames Ethernet simulées.
use kvp_server::{Binding, Policy, Rule, VerifiedPolicy};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use std::{path::Path, time::Duration};

fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path.to_string_lossy().into_owned()
}
struct Fixture {
    _dir: tempfile::TempDir,
    paths: Vec<String>,
    policy: Policy,
    signing: Ed25519KeyPair,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&ca_key).unwrap();
        let issue = |name: &str, usage: ExtendedKeyUsagePurpose| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            (cert.der().to_vec(), key.serialize_der())
        };
        let (server, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let (a, a_key) = issue("client-a", ExtendedKeyUsagePurpose::ClientAuth);
        let (b, b_key) = issue("client-b", ExtendedKeyUsagePurpose::ClientAuth);
        let (c, c_key) = issue("client-c", ExtendedKeyUsagePurpose::ClientAuth);
        let signing = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signing = Ed25519KeyPair::from_pkcs8(signing.as_ref()).unwrap();
        let policy = Policy {
            version: 2,
            lab_only: true,
            organization_id: "org-a".into(),
            revision: 1,
            issued_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 1,
            expires_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600,
            revoked_subjects: vec![],
            router: None,
            max_sessions: 2,
            queue_capacity: 4,
            bindings: vec![
                Binding {
                    certificate_der: a.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 1,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 1],
                },
                Binding {
                    certificate_der: b.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 2,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 2],
                },
                Binding {
                    certificate_der: c.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 3,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 3],
                },
            ],
            rules: vec![
                Rule {
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    from_port: 1,
                    to_port: 2,
                },
                Rule {
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    from_port: 2,
                    to_port: 1,
                },
            ],
        };
        write(dir.path(), "journal-key", &[7u8; 32]);
        let json = serde_json::to_vec(&policy).unwrap();
        let sig = signing.sign(&json);
        let paths = vec![
            write(dir.path(), "server.der", &server),
            write(dir.path(), "server-key.der", &server_key),
            write(dir.path(), "ca.der", ca.der().as_ref()),
            write(dir.path(), "policy.json", &json),
            write(dir.path(), "signature.bin", sig.as_ref()),
            write(dir.path(), "public.bin", signing.public_key().as_ref()),
            write(dir.path(), "a.der", &a),
            write(dir.path(), "a-key.der", &a_key),
            write(dir.path(), "b.der", &b),
            write(dir.path(), "b-key.der", &b_key),
            write(dir.path(), "c.der", &c),
            write(dir.path(), "c-key.der", &c_key),
        ];
        Self {
            _dir: dir,
            paths,
            policy,
            signing,
        }
    }
}

fn verified(f: &Fixture) -> VerifiedPolicy {
    let key = std::fs::read(&f.paths[5]).unwrap();
    let mut store = kvp_policy::RevisionStore::open(
        &f._dir.path().join("test-revisions"),
        "org-a",
        &key,
        &[7; 32],
    )
    .unwrap();
    VerifiedPolicy::verify_and_commit(
        &std::fs::read(&f.paths[3]).unwrap(),
        &std::fs::read(&f.paths[4]).unwrap(),
        &key,
        "org-a",
        f.policy.issued_at + 1,
        &mut store,
    )
    .unwrap()
}
fn endpoint(f: &Fixture, address: &str) -> quinn::Endpoint {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    kvp_transport_quic::server_endpoint_policy_lab(
        address.parse().unwrap(),
        vec![CertificateDer::from(std::fs::read(&f.paths[0]).unwrap())],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
            std::fs::read(&f.paths[1]).unwrap(),
        )),
        CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()),
    )
    .unwrap()
}
async fn connect(
    f: &Fixture,
    addr: std::net::SocketAddr,
    index: usize,
    org: &str,
) -> Result<kvp_transport_quic::Session, kvp_transport_quic::Error> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    kvp_transport_quic::connect(
        addr,
        "localhost",
        CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()),
        vec![CertificateDer::from(
            std::fs::read(&f.paths[index]).unwrap(),
        )],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
            std::fs::read(&f.paths[index + 1]).unwrap(),
        )),
        org,
        "lab",
    )
    .await
}
fn ethernet(source: u8, destination: u8) -> Vec<u8> {
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, destination]);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, source]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame
}

#[tokio::test]
async fn both_listeners_share_acl_claims_and_close_on_shutdown() {
    let f = Fixture::new();
    let policy = verified(&f);
    let first = endpoint(&f, "127.0.0.1:0");
    let second = endpoint(&f, "127.0.0.2:0");
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    assert_ne!(a.ip(), b.ip());
    let same_ip_other_port = endpoint(&f, "127.0.0.1:0");
    assert_ne!(a.port(), same_ip_other_port.local_addr().unwrap().port());
    assert!(kvp_server::Server::new_multi_lab(
        vec![first.clone(), same_ip_other_port],
        policy.clone()
    )
    .is_err());
    assert!(kvp_server::Server::new_multi_lab(vec![], policy.clone()).is_err());
    assert!(
        kvp_server::Server::new_multi_lab(vec![first.clone(), first.clone()], policy.clone())
            .is_err()
    );
    assert!(kvp_server::Server::new_multi_lab(
        vec![first.clone(), second.clone(), first.clone()],
        policy.clone()
    )
    .is_err());
    let wildcard = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    assert!(kvp_server::Server::new_multi_lab(vec![wildcard], policy.clone()).is_err());
    let server =
        kvp_server::Server::new_multi_lab(vec![first.clone(), second.clone()], policy).unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let mut c1 = connect(&f, a, 6, "org-a").await.unwrap();
    c1.await_admission().await.unwrap();
    let mut c2 = connect(&f, b, 8, "org-a").await.unwrap();
    c2.await_admission().await.unwrap();
    let mut duplicate = connect(&f, b, 6, "org-a").await.unwrap();
    assert!(
        duplicate.await_admission().await.is_err(),
        "same port cannot be claimed through another listener"
    );
    assert!(
        connect(&f, b, 6, "org-b").await.is_err(),
        "certificate cannot change organization"
    );
    let one = ethernet(1, 2);
    c1.send_frame(&one).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), c2.receive_frame())
            .await
            .unwrap()
            .unwrap(),
        one
    );
    let two = ethernet(2, 1);
    c2.send_frame(&two).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), c1.receive_frame())
            .await
            .unwrap()
            .unwrap(),
        two
    );
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), c1.receive_frame())
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), c2.receive_frame())
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), connect(&f, a, 6, "org-a"))
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), connect(&f, b, 8, "org-a"))
            .await
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn policy_reload_revokes_and_restarts_both_accept_loops() {
    let f = Fixture::new();
    let (source, policy) = kvp_server::PolicySource::open(
        f.paths[3].clone().into(),
        f.paths[4].clone().into(),
        std::fs::read(&f.paths[5]).unwrap(),
        "org-a".into(),
        f._dir.path().join("reload-revisions"),
        &[7; 32],
    )
    .unwrap();
    let first = endpoint(&f, "127.0.0.1:0");
    let second = endpoint(&f, "127.0.0.2:0");
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    let mut server = kvp_server::Server::new_multi_lab(vec![first, second], policy).unwrap();
    server.set_policy_source(source);
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let mut c1 = connect(&f, a, 6, "org-a").await.unwrap();
    c1.await_admission().await.unwrap();
    let mut c2 = connect(&f, b, 8, "org-a").await.unwrap();
    c2.await_admission().await.unwrap();
    let mut next = f.policy.clone();
    next.revision += 1;
    let bytes = serde_json::to_vec(&next).unwrap();
    std::fs::write(&f.paths[4], f.signing.sign(&bytes).as_ref()).unwrap();
    std::fs::write(&f.paths[3], bytes).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), c1.receive_frame())
            .await
            .unwrap()
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), c2.receive_frame())
            .await
            .unwrap()
            .is_err()
    );
    let mut n1 = connect(&f, a, 6, "org-a").await.unwrap();
    n1.await_admission().await.unwrap();
    let mut n2 = connect(&f, b, 8, "org-a").await.unwrap();
    n2.await_admission().await.unwrap();
    let frame = ethernet(1, 2);
    n1.send_frame(&frame).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), n2.receive_frame())
            .await
            .unwrap()
            .unwrap(),
        frame
    );
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}
