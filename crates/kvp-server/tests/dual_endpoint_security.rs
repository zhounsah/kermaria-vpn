//! LAB_ONLY : vrai QUIC/mTLS sur loopback, trames Ethernet synthétiques.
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
            ethernet_segments: Vec::new(),
            local_account_freshness: Vec::new(),
            ip_access_rules: None,
            peer_unicast_quotas: Vec::new(),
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
                    max_unicast_frames_per_second: None,
                },
                Binding {
                    certificate_der: b.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 2,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 2],
                    max_unicast_frames_per_second: None,
                },
                Binding {
                    certificate_der: c.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 3,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 3],
                    max_unicast_frames_per_second: None,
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
        // Windows exige des journaux préprovisionnés avant leur ouverture exclusive.
        write(dir.path(), "test-revisions", &[]);
        write(dir.path(), "reload-revisions", &[]);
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

struct V3Peer {
    _endpoint: quinn::Endpoint,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl V3Peer {
    async fn new(f: &Fixture, addr: std::net::SocketAddr, index: usize) -> Self {
        use quinn::crypto::rustls::QuicClientConfig;
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(std::fs::read(&f.paths[2]).unwrap().into())
            .unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(
                    std::fs::read(&f.paths[index]).unwrap(),
                )],
                PrivatePkcs8KeyDer::from(std::fs::read(&f.paths[index + 1]).unwrap()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![kvp_transport_quic::ALPN_V3.to_vec()];
        tls.enable_early_data = false;
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
            QuicClientConfig::try_from(tls).unwrap(),
        )));
        let connection = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let (send, recv) = connection.open_bi().await.unwrap();
        Self {
            _endpoint: endpoint,
            send,
            recv,
        }
    }

    async fn request(&mut self, organization: &str, nonce: [u8; 16]) {
        let mut request = b"KVP3\x00\x03".to_vec();
        request.extend_from_slice(&[organization.len() as u8, 3]);
        request.extend_from_slice(&nonce);
        request.extend_from_slice(organization.as_bytes());
        request.extend_from_slice(b"lab");
        self.send.write_all(&request).await.unwrap();
    }

    async fn admitted(&mut self, f: &Fixture, index: usize, nonce: [u8; 16]) {
        let mut response = [0; 110];
        tokio::time::timeout(Duration::from_secs(2), self.recv.read_exact(&mut response))
            .await
            .expect("un en-tête KVP3 incomplet ne doit pas bloquer un autre pair")
            .unwrap();
        let binding = &f.policy.bindings[(index - 6) / 2];
        assert_eq!(&response[..8], b"KVA3\x03\x01\x00\x00");
        assert_eq!(&response[8..24], &nonce);
        assert_eq!(&response[24..30], &binding.source_mac);
        assert_eq!(&response[30..32], &binding.vlan_id.to_be_bytes());
        assert_eq!(&response[32..36], &binding.port_id.to_be_bytes());
        assert_eq!(&response[36..44], &f.policy.revision.to_be_bytes());
        assert_eq!(&response[44..52], &f.policy.expires_at.to_be_bytes());
        assert_ne!(&response[52..68], &[0; 16]);
        assert_eq!(
            &response[68..100],
            ring::digest::digest(&ring::digest::SHA256, &binding.certificate_der).as_ref()
        );
        assert_eq!(&response[100..], b"\x05\x03org-alab");
    }

    async fn refused(&mut self) {
        assert!(
            tokio::time::timeout(Duration::from_secs(2), self.recv.read_exact(&mut [0]))
                .await
                .expect("le refus doit être explicite et borné")
                .is_err()
        );
    }

    async fn send_frame(&mut self, frame: &[u8]) {
        self.send
            .write_all(&(frame.len() as u16).to_be_bytes())
            .await
            .unwrap();
        self.send.write_all(frame).await.unwrap();
    }

    async fn receive_frame(&mut self, expected: &[u8]) {
        let mut actual = vec![0; expected.len() + 2];
        tokio::time::timeout(Duration::from_secs(2), self.recv.read_exact(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&actual[..2], &(expected.len() as u16).to_be_bytes());
        assert_eq!(&actual[2..], expected);
    }
}

#[tokio::test]
async fn incomplete_v3_peer_does_not_block_two_signed_clients_on_same_listener() {
    let f = Fixture::new();
    let endpoint = endpoint(&f, "127.0.0.1:0");
    let addr = endpoint.local_addr().unwrap();
    let server = kvp_server::Server::new(endpoint, verified(&f)).unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));

    // Le pair C authentifié par mTLS ne fournit que le premier octet KVP3.
    // Son port ne doit pas être réservé avant validation du message complet.
    let mut stalled = V3Peer::new(&f, addr, 10).await;
    stalled.send.write_all(b"K").await.unwrap();
    let mut a = tokio::time::timeout(Duration::from_secs(2), async {
        let mut peer = V3Peer::new(&f, addr, 6).await;
        peer.request("org-a", [1; 16]).await;
        peer.admitted(&f, 6, [1; 16]).await;
        peer
    })
    .await
    .expect("l'admission mTLS/KVP3 complète doit progresser avant le timeout du pair incomplet");
    let mut b = V3Peer::new(&f, addr, 8).await;
    b.request("org-a", [2; 16]).await;
    b.admitted(&f, 8, [2; 16]).await;
    a.send_frame(&ethernet(1, 2)).await;
    b.receive_frame(&ethernet(1, 2)).await;
    b.send_frame(&ethernet(2, 1)).await;
    a.receive_frame(&ethernet(2, 1)).await;

    // Le parallélisme ne contourne ni le périmètre, ni l'unicité, ni max_sessions=2.
    for (index, org) in [(6, "org-b"), (6, "org-a"), (10, "org-a")] {
        let mut denied = V3Peer::new(&f, addr, index).await;
        denied.request(org, [3; 16]).await;
        denied.refused().await;
    }
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap();
    a.refused().await;
    b.refused().await;
    stalled.refused().await;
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
    let mut old_pending = V3Peer::new(&f, a, 10).await;
    old_pending.send.write_all(b"K").await.unwrap();
    let mut next = f.policy.clone();
    next.revision += 1;
    next.revoked_subjects.push(kvp_policy::fingerprint(
        &f.policy.bindings[2].certificate_der,
    ));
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
    old_pending.refused().await;
    let mut revoked = V3Peer::new(&f, a, 10).await;
    revoked.request("org-a", [4; 16]).await;
    revoked.refused().await;
    let mut new_pending = V3Peer::new(&f, a, 6).await;
    new_pending.send.write_all(b"K").await.unwrap();
    let mut n1 = tokio::time::timeout(Duration::from_secs(2), connect(&f, a, 6, "org-a"))
        .await
        .expect("le pool parallèle doit être restauré après rechargement")
        .unwrap();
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
    new_pending.refused().await;
}
