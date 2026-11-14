//! LAB_ONLY : vrai TLS/TCP mTLS sur loopback, trames Ethernet synthétiques.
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
        let (d, d_key) = issue("client-d", ExtendedKeyUsagePurpose::ClientAuth);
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
            max_sessions: 4,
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
                Binding {
                    certificate_der: d.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "other".into(),
                    port_id: 4,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 4],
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
            write(dir.path(), "d.der", &d),
            write(dir.path(), "d-key.der", &d_key),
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

async fn peer(
    f: &Fixture,
    addr: std::net::SocketAddr,
    index: usize,
    hub: &str,
) -> kvp_transport_quic::transport::Session {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let mut session = kvp_transport_quic::tls_tcp::connect(
        "127.0.0.1:0".parse().unwrap(),
        addr,
        "localhost",
        CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()),
        vec![CertificateDer::from(
            std::fs::read(&f.paths[index]).unwrap(),
        )],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
            std::fs::read(&f.paths[index + 1]).unwrap(),
        )),
        "org-a",
        hub,
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), session.await_admission())
        .await
        .expect("admission timed out")
        .expect("policy refused client");
    session
}
fn ethernet(source: u8, destination: u8, marker: u8) -> Vec<u8> {
    let mut frame = vec![marker; 60];
    frame[..6].copy_from_slice(&[2, 0, 0, 0, 0, destination]);
    frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, source]);
    frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    frame
}
async fn receive(r: &mut kvp_transport_quic::transport::Receiver, expected: &[u8]) {
    let actual = tokio::time::timeout(Duration::from_secs(3), r.receive_frame())
        .await
        .expect("frame timed out")
        .expect("session closed");
    assert_eq!(actual, expected);
}
async fn no_frame(r: &mut kvp_transport_quic::transport::Receiver) {
    assert!(
        tokio::time::timeout(Duration::from_millis(350), r.receive_frame())
            .await
            .is_err(),
        "isolation failure: unexpected frame or session closure"
    );
}

async fn start_server(
    f: &Fixture,
    policy: VerifiedPolicy,
) -> (kvp_server::Server, std::net::SocketAddr) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    // ListenerConfig forbids port zero; reserve a loopback port briefly and bind it
    // immediately through the actual listener manager.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let config = serde_json::json!({"schema_version":1, "revision":1, "listeners":[{
        "id":"tls-test", "enabled":true, "type":"tls_tcp", "bind":"127.0.0.1",
        "port":addr.port(), "certificate_ref":"configured"
    }]});
    let config_path = f._dir.path().join("listeners.json");
    std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
    let identity = kvp_server::listeners::Identity {
        certificate: kvp_transport_quic::server_identity::from_pkcs8(
            vec![CertificateDer::from(std::fs::read(&f.paths[0]).unwrap())],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
                std::fs::read(&f.paths[1]).unwrap(),
            )),
        )
        .unwrap(),
        ca: CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()),
        crl: None,
        delta_crl: None,
        active: false,
        lab_active_alpn: false,
    };
    let server = kvp_server::Server::with_listener_config(config_path, identity, policy, None)
        .await
        .unwrap();
    (server, addr)
}

#[tokio::test]
async fn tls_tcp_signed_fabric_forwards_and_isolates() {
    let f = Fixture::new();
    let policy = verified(&f);
    let (server, addr) = start_server(&f, policy).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let (mut a_tx, mut a_rx) = peer(&f, addr, 6, "lab").await.split();
    let (mut b_tx, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    let (mut c_tx, mut c_rx) = peer(&f, addr, 10, "lab").await.split();
    let (mut d_tx, mut d_rx) = peer(&f, addr, 12, "other").await.split();

    let ab = ethernet(1, 2, 0xa1);
    a_tx.send_frame(&ab).await.unwrap();
    receive(&mut b_rx, &ab).await;
    let ba = ethernet(2, 1, 0xb2);
    b_tx.send_frame(&ba).await.unwrap();
    receive(&mut a_rx, &ba).await;

    // Same hub, no 1->3 ACL: establish C's MAC, then send to it.
    c_tx.send_frame(&ethernet(3, 1, 0xc3)).await.unwrap();
    a_tx.send_frame(&ethernet(1, 3, 0xa3)).await.unwrap();
    no_frame(&mut c_rx).await;
    no_frame(&mut a_rx).await;
    // Other hub: both peers have valid TLS identities, but L2 must not cross hubs.
    d_tx.send_frame(&ethernet(4, 1, 0xd4)).await.unwrap();
    let unknown_local = ethernet(1, 4, 0xa4);
    a_tx.send_frame(&unknown_local).await.unwrap();
    // MAC 4 is unknown in lab: flooding is restricted to permitted lab ports.
    receive(&mut b_rx, &unknown_local).await;
    no_frame(&mut d_rx).await;
    no_frame(&mut a_rx).await;
    // Positive control after negative tests: neither side was silently disconnected.
    a_tx.send_frame(&ab).await.unwrap();
    receive(&mut b_rx, &ab).await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += (u32::from(pair[0]) << 8) | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn arp_reply(mac: [u8; 6], ip: [u8; 4], gateway: [u8; 6], gateway_ip: [u8; 4]) -> Vec<u8> {
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&gateway);
    frame[6..12].copy_from_slice(&mac);
    frame[12..22].copy_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 2]);
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&ip);
    frame[32..38].copy_from_slice(&gateway);
    frame[38..42].copy_from_slice(&gateway_ip);
    frame
}
fn ipv4_echo(
    mac: [u8; 6],
    gateway: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    reply: bool,
    ttl: u8,
) -> Vec<u8> {
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&gateway);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&28u16.to_be_bytes());
    frame[22] = ttl;
    frame[23] = 1;
    frame[26..30].copy_from_slice(&src);
    frame[30..34].copy_from_slice(&dst);
    let sum = checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&sum.to_be_bytes());
    frame[34] = if reply { 0 } else { 8 };
    frame[38..40].copy_from_slice(&1u16.to_be_bytes());
    let sum = checksum(&frame[34..42]);
    frame[36..38].copy_from_slice(&sum.to_be_bytes());
    frame
}
async fn next_frame(r: &mut kvp_transport_quic::transport::Receiver) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(3), r.receive_frame())
        .await
        .expect("frame timed out")
        .expect("session closed")
}
fn assert_routed(
    frame: &[u8],
    source_mac: [u8; 6],
    dest_mac: [u8; 6],
    src: [u8; 4],
    dst: [u8; 4],
    icmp_type: u8,
) {
    assert_eq!(&frame[..6], &dest_mac);
    assert_eq!(&frame[6..12], &source_mac);
    assert_eq!(&frame[12..14], &0x0800u16.to_be_bytes());
    assert_eq!(frame[22], 63);
    assert_eq!(&frame[26..30], &src);
    assert_eq!(&frame[30..34], &dst);
    assert_eq!(checksum(&frame[14..34]), 0);
    assert_eq!(frame[34], icmp_type);
    assert_eq!(checksum(&frame[34..42]), 0);
}

#[tokio::test]
async fn tls_tcp_signed_fabric_routes_ipv4_bidirectionally_and_rejects_expired_ttl() {
    use kvp_policy::{RouterConfig, RouterInterface, RouterNeighbor, RouterPermit};
    use std::net::Ipv4Addr;
    let f = Fixture::new();
    let mut policy = f.policy.clone();
    policy.bindings[1].hub_id = "remote".into();
    // Only the two participating clients are needed; avoid unrelated hubs in this case.
    policy.bindings.truncate(2);
    policy.rules = [
        ("lab", 1, 100),
        ("lab", 100, 1),
        ("remote", 2, 200),
        ("remote", 200, 2),
    ]
    .into_iter()
    .map(|(hub, from, to)| Rule {
        organization_id: "org-a".into(),
        hub_id: hub.into(),
        from_port: from,
        to_port: to,
    })
    .collect();
    let (a, b) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
    let (ra, rb) = ([2, 0, 0, 0, 1, 1], [2, 0, 0, 0, 1, 2]);
    let (ipa, ipb) = ([192, 0, 2, 2], [192, 0, 3, 2]);
    let (ga, gb) = ([192, 0, 2, 1], [192, 0, 3, 1]);
    let interface = |id: &str, hub: &str, port, gateway, network, mac, neighbor, neighbor_mac| {
        RouterInterface {
            id: id.into(),
            hub_id: hub.into(),
            port_id: port,
            vlan_id: 10,
            address: Ipv4Addr::from(gateway),
            network: Ipv4Addr::from(network),
            prefix: 24,
            mac,
            mtu: 1500,
            neighbors: vec![RouterNeighbor {
                address: Ipv4Addr::from(neighbor),
                mac: neighbor_mac,
            }],
        }
    };
    policy.router = Some(RouterConfig {
        client_networks: vec![],
        interfaces: vec![
            interface("a", "lab", 100, ga, [192, 0, 2, 0], ra, ipa, a),
            interface("b", "remote", 200, gb, [192, 0, 3, 0], rb, ipb, b),
        ],
        permits: vec![
            RouterPermit {
                from: "a".into(),
                to: "b".into(),
            },
            RouterPermit {
                from: "b".into(),
                to: "a".into(),
            },
        ],
    });
    let doc = serde_json::to_vec(&policy).unwrap();
    std::fs::write(&f.paths[3], &doc).unwrap();
    std::fs::write(&f.paths[4], f.signing.sign(&doc).as_ref()).unwrap();
    let verified = verified(&f);
    let (server, addr) = start_server(&f, verified).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let (mut a_tx, mut a_rx) = peer(&f, addr, 6, "lab").await.split();
    let (mut b_tx, mut b_rx) = peer(&f, addr, 8, "remote").await.split();

    a_tx.send_frame(&ipv4_echo(a, ra, ipa, ipb, false, 64))
        .await
        .unwrap();
    let arp = next_frame(&mut b_rx).await;
    assert_eq!(
        (&arp[12..14], arp[21], &arp[38..42]),
        (&[8, 6][..], 1, &ipb[..])
    );
    b_tx.send_frame(&arp_reply(b, ipb, rb, gb)).await.unwrap();
    let routed = next_frame(&mut b_rx).await;
    assert_routed(&routed, rb, b, ipa, ipb, 8);

    b_tx.send_frame(&ipv4_echo(b, rb, ipb, ipa, true, 64))
        .await
        .unwrap();
    let arp = next_frame(&mut a_rx).await;
    assert_eq!(
        (&arp[12..14], arp[21], &arp[38..42]),
        (&[8, 6][..], 1, &ipa[..])
    );
    a_tx.send_frame(&arp_reply(a, ipa, ra, ga)).await.unwrap();
    let routed = next_frame(&mut a_rx).await;
    assert_routed(&routed, ra, a, ipb, ipa, 0);

    // TTL exhaustion is rejected by the router with ICMP Time Exceeded; no
    // packet is forwarded to the other hub.
    a_tx.send_frame(&ipv4_echo(a, ra, ipa, ipb, false, 1))
        .await
        .unwrap();
    let error = next_frame(&mut a_rx).await;
    assert_eq!((error[34], error[35]), (11, 0));
    assert_eq!(checksum(&error[14..34]), 0);
    assert_eq!(checksum(&error[34..70]), 0);
    no_frame(&mut b_rx).await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}
