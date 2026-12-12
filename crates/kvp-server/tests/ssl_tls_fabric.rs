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

#[path = "support/ipv6_frames.rs"]
mod ipv6_frames;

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
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "KVP fabric test root");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::CrlSign,
        ];
        let ca = params.self_signed(&ca_key).unwrap();
        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2040, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&ca, &ca_key)
        .unwrap();
        write(dir.path(), "ca.crl", crl.der().as_ref());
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
        let (unbound, unbound_key) = issue("unbound", ExtendedKeyUsagePurpose::ClientAuth);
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
            write(dir.path(), "unbound.der", &unbound),
            write(dir.path(), "unbound-key.der", &unbound_key),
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
    start_server_mode(f, policy, false).await
}
async fn start_server_mode(
    f: &Fixture,
    policy: VerifiedPolicy,
    wss: bool,
) -> (kvp_server::Server, std::net::SocketAddr) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    // ListenerConfig forbids port zero; reserve a loopback port briefly and bind it
    // immediately through the actual listener manager.
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let config = serde_json::json!({"schema_version":1, "revision":1, "listeners":[{
        "id":"tls-test", "enabled":true, "type":if wss {"wss_data"} else {"tls_tcp"}, "bind":"127.0.0.1",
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
        crl: if wss {
            Some(rustls::pki_types::CertificateRevocationListDer::from(
                std::fs::read(f._dir.path().join("ca.crl")).unwrap(),
            ))
        } else {
            None
        },
        delta_crl: None,
        active: false,
        lab_active_alpn: wss,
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

#[tokio::test]
#[ignore = "timed TLS soak; KVP_TLS_SOAK_SECONDS controls the run length"]
async fn tls_fabric_keeps_bidirectional_sessions_during_sustained_traffic() {
    let seconds = std::env::var("KVP_TLS_SOAK_SECONDS").map_or(60, |value| {
        value.parse::<u64>().expect("invalid soak duration")
    });
    assert!(
        (1..=1800).contains(&seconds),
        "soak must fit the fixture policy lifetime"
    );
    let f = Fixture::new();
    let (server, addr) = start_server(&f, verified(&f)).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let (mut a_tx, mut a_rx) = peer(&f, addr, 6, "lab").await.split();
    let (mut b_tx, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    let start = std::time::Instant::now();
    let mut pairs = 0u64;
    let mut bytes_per_direction = 0u64;
    let sizes = [60, 512, 1514];
    // Keep sustained traffic within the fixture's ordinary port quota.
    let mut pacing = tokio::time::interval(Duration::from_millis(5));
    pacing.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while start.elapsed() < Duration::from_secs(seconds) {
        pacing.tick().await;
        let size = sizes[(pairs % 3) as usize];
        let mut ab = ethernet(1, 2, 0xa1);
        let mut ba = ethernet(2, 1, 0xb2);
        for frame in [&mut ab, &mut ba] {
            frame.resize(size, frame[14]);
            frame[14..22].copy_from_slice(&pairs.to_be_bytes());
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            a_tx.send_frame(&ab).await.unwrap();
            b_tx.send_frame(&ba).await.unwrap();
        })
        .await
        .expect("send stalled");
        receive(&mut b_rx, &ab).await;
        receive(&mut a_rx, &ba).await;
        pairs += 1;
        bytes_per_direction += size as u64;
    }
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
    assert!(pairs >= 3, "did not exercise all frame sizes");
    println!("{pairs} frames and {bytes_per_direction} verified bytes per direction in {seconds} seconds");
}

#[tokio::test]
async fn p1_tls_fabric_preserves_bidirectional_mib_payloads_at_queue_boundary() {
    use kvp_transport_quic::transport::{Receiver, Sender};
    use ring::digest::{Context, SHA256};
    use std::{fmt::Write as _, time::Instant};

    fn frames(source: u8, destination: u8, marker: u8, volume: usize) -> Vec<Vec<u8>> {
        const PAYLOAD: usize = 1500;
        (0..volume.div_ceil(PAYLOAD))
            .map(|sequence| {
                let payload = (volume - sequence * PAYLOAD).min(PAYLOAD);
                let mut frame = ethernet(source, destination, marker);
                frame.resize(14 + payload, marker);
                frame[14..22].copy_from_slice(&(sequence as u64).to_be_bytes());
                frame
            })
            .collect()
    }

    async fn send(sender: &mut Sender, frames: &[Vec<u8>]) {
        for frame in frames {
            sender.send_frame(frame).await.expect("TLS frame send");
        }
    }

    async fn receive_batch(
        receiver: &mut Receiver,
        frames: &[Vec<u8>],
        expected_hash: &mut Context,
        received_hash: &mut Context,
    ) -> Instant {
        for expected in frames {
            let actual = receiver.receive_frame().await.expect("TLS frame receive");
            assert_eq!(actual, *expected, "lost, reordered or altered frame");
            expected_hash.update(&expected[14..]);
            received_hash.update(&actual[14..]);
        }
        Instant::now()
    }

    fn report(direction: &str, volume: usize, duration: Duration, expected: Context, actual: Context) {
        let actual = actual.finish();
        assert_eq!(expected.finish().as_ref(), actual.as_ref());
        let hash = actual.as_ref().iter().fold(String::new(), |mut output, byte| {
            write!(&mut output, "{byte:02x}").unwrap();
            output
        });
        let rate = volume as f64 * 8.0 / duration.as_secs_f64() / 1_000_000.0;
        println!(
            "{direction} payload_bytes={volume} receiver_ms={:.3} mbit_s={rate:.2} sha256={hash}",
            duration.as_secs_f64() * 1_000.0
        );
    }

    let f = Fixture::new();
    let (server, addr) = start_server(&f, verified(&f)).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let (mut a_tx, mut a_rx) = peer(&f, addr, 6, "lab").await.split();
    let (mut b_tx, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    const MIB: usize = 1024 * 1024;
    for (volume, batch, interval) in [
        (MIB, 1, None),
        (MIB, f.policy.queue_capacity, None),
        (4 * MIB, f.policy.queue_capacity, Some(Duration::from_millis(5))),
    ] {
        // A cell starts with a fresh one-second ingress quota window. The
        // sustained cell stays below the existing 1,000 frame/s limit.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let ab = frames(1, 2, 0xa1, volume);
        let ba = frames(2, 1, 0xb2, volume);
        let (mut expected_ab, mut actual_ab) = (Context::new(&SHA256), Context::new(&SHA256));
        let (mut expected_ba, mut actual_ba) = (Context::new(&SHA256), Context::new(&SHA256));
        let started = Instant::now();
        let (finished_ab, finished_ba) = tokio::time::timeout(Duration::from_secs(30), async {
            let mut last = (started, started);
            let mut pacing = interval.map(tokio::time::interval);
            if let Some(pacing) = &mut pacing {
                pacing.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            }
            for (ab, ba) in ab.chunks(batch).zip(ba.chunks(batch)) {
                if let Some(pacing) = &mut pacing {
                    pacing.tick().await;
                }
                let ((), (), finish_ab, finish_ba) = tokio::join!(
                    send(&mut a_tx, ab),
                    send(&mut b_tx, ba),
                    receive_batch(&mut b_rx, ab, &mut expected_ab, &mut actual_ab),
                    receive_batch(&mut a_rx, ba, &mut expected_ba, &mut actual_ba),
                );
                last = (finish_ab, finish_ba);
            }
            last
        })
        .await
        .unwrap_or_else(|_| panic!("fixture timed out for payload_bytes={volume} batch={batch}"));
        println!(
            "tls_loopback batch={batch} interval_ms={}",
            interval.map_or(0, |value| value.as_millis())
        );
        report("a_to_b", volume, finished_ab - started, expected_ab, actual_ab);
        report("b_to_a", volume, finished_ba - started, expected_ba, actual_ba);
    }
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn signed_ip_acl_is_enforced_on_real_tls_fabric() {
    use kvp_policy::ip_access::{Action, IpAccessRule, Protocol};
    let mut f = Fixture::new();
    // Broad allow plus a later, more specific deny exercises denial precedence.
    f.policy.ip_access_rules = Some(vec![
        IpAccessRule { hub_id: "lab".into(), action: Action::Allow, protocol: Protocol::Udp,
            source: "10.0.0.0/24".into(), destination: "10.1.0.0/24".into(), port: None },
        IpAccessRule { hub_id: "lab".into(), action: Action::Deny, protocol: Protocol::Udp,
            source: "10.0.0.0/24".into(), destination: "10.1.0.0/24".into(), port: Some(53) },
    ]);
    publish(&f, &f.policy, true);
    let document = std::fs::read(&f.paths[3]).unwrap();
    let policy = verified(&f);
    assert_eq!(policy.document(), document);
    assert_eq!(policy.policy().ip_access_rules, f.policy.ip_access_rules);
    let (server, addr) = start_server(&f, policy).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async { let _ = shutdown.await; }));
    let (mut a, mut a_rx) = peer(&f, addr, 6, "lab").await.split();
    let (mut b, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    // Non-IP traffic remains under existing Ethernet ACLs and also learns B's MAC.
    let non_ip = ethernet(2, 1, 0xb1);
    b.send_frame(&non_ip).await.unwrap();
    receive(&mut a_rx, &non_ip).await;
    let mut udp = ethernet(1, 2, 0);
    udp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    udp[14] = 0x45;
    udp[16..18].copy_from_slice(&28u16.to_be_bytes());
    udp[23] = 17;
    udp[26..30].copy_from_slice(&[10, 0, 0, 1]);
    udp[30..34].copy_from_slice(&[10, 1, 0, 2]);
    udp[36..38].copy_from_slice(&443u16.to_be_bytes());
    udp[38..40].copy_from_slice(&8u16.to_be_bytes());
    let sum = checksum(&udp[14..34]); udp[24..26].copy_from_slice(&sum.to_be_bytes());
    a.send_frame(&udp).await.unwrap();
    receive(&mut b_rx, &udp).await;
    let mut denied = udp.clone();
    denied[36..38].copy_from_slice(&53u16.to_be_bytes());
    a.send_frame(&denied).await.unwrap();
    no_frame(&mut b_rx).await;
    let mut unmatched = udp.clone(); unmatched[30] = 11;
    unmatched[24..26].fill(0); let sum = checksum(&unmatched[14..34]); unmatched[24..26].copy_from_slice(&sum.to_be_bytes());
    a.send_frame(&unmatched).await.unwrap();
    no_frame(&mut b_rx).await;
    let mut fragment = udp.clone(); fragment[20] = 0x20;
    fragment[24..26].fill(0); let sum = checksum(&fragment[14..34]); fragment[24..26].copy_from_slice(&sum.to_be_bytes());
    a.send_frame(&fragment).await.unwrap();
    no_frame(&mut b_rx).await;
    // Positive control ensures the lack of data above was not a broken session.
    a.send_frame(&udp).await.unwrap();
    receive(&mut b_rx, &udp).await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task).await.unwrap().unwrap();
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += (u32::from(pair[0]) << 8) | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
#[tokio::test]
async fn ipv6_p4_tls_delivers_only_allowed_l2_control_traffic() {
    use ipv6_frames::{dhcpv6, ipv6_frame, neighbor_solicitation, router_advertisement};
    use kvp_policy::ip_access::{Action, IpAccessRule, Protocol};

    let mut f = Fixture::new();
    f.policy.ip_access_rules = Some(vec![
        IpAccessRule { hub_id: "lab".into(), action: Action::Allow, protocol: Protocol::Icmp,
            source: "fe80::1/128".into(), destination: "ff02::/16".into(), port: None },
        IpAccessRule { hub_id: "lab".into(), action: Action::Allow, protocol: Protocol::Udp,
            source: "fe80::1/128".into(), destination: "ff02::/16".into(), port: Some(547) },
        IpAccessRule { hub_id: "lab".into(), action: Action::Deny, protocol: Protocol::Udp,
            source: "fe80::/10".into(), destination: "fe80::/10".into(), port: Some(546) },
    ]);
    publish(&f, &f.policy, true);
    let (server, address) = start_server(&f, verified(&f)).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async { let _ = shutdown.await; }));
    let (mut client, mut client_rx) = peer(&f, address, 6, "lab").await.split();
    let (_, mut same_hub) = peer(&f, address, 8, "lab").await.split();
    let (_, mut other_hub) = peer(&f, address, 12, "other").await.split();

    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let multicast = [0x33, 0x33, 0, 0, 0, 1];
    let nd = ipv6_frame(a, [0x33, 0x33, 0xff, 0, 0, 2], "fe80::1", "ff02::1:ff00:2", 58,
        neighbor_solicitation());
    let solicit = ipv6_frame(a, [0x33, 0x33, 0, 1, 0, 2], "fe80::1", "ff02::1:2", 17,
        dhcpv6(546, 547, 1));
    client.send_frame(&nd).await.unwrap();
    receive(&mut same_hub, &nd).await;
    client.send_frame(&solicit).await.unwrap();
    receive(&mut same_hub, &solicit).await;
    no_frame(&mut other_hub).await;
    no_frame(&mut client_rx).await;

    let out_of_scope = ipv6_frame(a, multicast, "fe80::9", "ff02::1", 58, router_advertisement());
    let reply = ipv6_frame(a, b, "fe80::1", "fe80::2", 17, dhcpv6(547, 546, 7));
    let mut tagged = nd.clone();
    tagged.splice(12..12, [0x81, 0, 0, 77]);
    for rejected in [out_of_scope, reply, tagged] {
        client.send_frame(&rejected).await.unwrap();
        no_frame(&mut same_hub).await;
    }
    // Both authenticated peers stay usable after the denied frames.
    client.send_frame(&nd).await.unwrap();
    receive(&mut same_hub, &nd).await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task).await.unwrap().unwrap();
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
    use kvp_policy::ip_access::{Action, IpAccessRule, Protocol};
    use std::net::Ipv4Addr;
    let f = Fixture::new();
    let mut policy = f.policy.clone();
    policy.bindings[1].hub_id = "remote".into();
    // Only the two participating clients are needed; avoid unrelated hubs in this case.
    policy.bindings.truncate(2);
    policy.ip_access_rules = Some(vec![
        IpAccessRule { hub_id:"lab".into(), action:Action::Allow, protocol:Protocol::Any,
            source:"0.0.0.0/0".into(), destination:"0.0.0.0/0".into(), port:None },
        IpAccessRule { hub_id:"remote".into(), action:Action::Allow, protocol:Protocol::Icmp,
            source:"0.0.0.0/0".into(), destination:"0.0.0.0/0".into(), port:None },
        IpAccessRule { hub_id:"remote".into(), action:Action::Deny, protocol:Protocol::Tcp,
            source:"0.0.0.0/0".into(), destination:"0.0.0.0/0".into(), port:None },
    ]);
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
        subject_networks: vec![],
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
    // TCP is allowed into the source hub but denied at the destination hub
    // after router reinjection. ICMP continues to pass on the same route.
    let mut tcp = ipv4_echo(a, ra, ipa, ipb, false, 64);
    tcp[16..18].copy_from_slice(&40u16.to_be_bytes());
    tcp[23] = 6; tcp[24..26].fill(0);
    let sum = checksum(&tcp[14..34]); tcp[24..26].copy_from_slice(&sum.to_be_bytes());
    tcp[46] = 0x50;
    a_tx.send_frame(&tcp).await.unwrap();
    no_frame(&mut b_rx).await;
    a_tx.send_frame(&ipv4_echo(a, ra, ipa, ipb, false, 64)).await.unwrap();
    assert_routed(&next_frame(&mut b_rx).await, rb, b, ipa, ipb, 8);
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

// Real loopback WSS -> existing signed synthetic policy -> existing fabric.
struct WssPeer {
    ws: tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    buffered: Vec<u8>,
}
impl WssPeer {
    async fn connect(f: &Fixture, addr: std::net::SocketAddr, index: usize, hub: &str) -> Self {
        use futures_util::SinkExt;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()))
            .unwrap();
        let mut cfg =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![CertificateDer::from(
                        std::fs::read(&f.paths[index]).unwrap(),
                    )],
                    PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
                        std::fs::read(&f.paths[index + 1]).unwrap(),
                    )),
                )
                .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut req = format!("wss://localhost:{}/kermaria/data/v1", addr.port())
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            "kermaria-data-v1".parse().unwrap(),
        );
        let (ws, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
        let mut p = Self {
            ws,
            buffered: vec![],
        };
        let mut request = b"KVP3\0\x03".to_vec();
        request.extend_from_slice(&[5, hub.len() as u8]);
        request.extend_from_slice(&[7; 16]);
        request.extend_from_slice(b"org-a");
        request.extend_from_slice(hub.as_bytes());
        p.ws.send(tokio_tungstenite::tungstenite::Message::Binary(
            request.into(),
        ))
        .await
        .unwrap();
        let admission = tokio::time::timeout(Duration::from_secs(5), p.read(107 + hub.len()))
            .await
            .unwrap();
        assert_eq!(&admission[..8], b"KVA3\x03\x01\0\0");
        p
    }
    async fn read(&mut self, n: usize) -> Vec<u8> {
        use futures_util::StreamExt;
        while self.buffered.len() < n {
            match self.ws.next().await.unwrap().unwrap() {
                tokio_tungstenite::tungstenite::Message::Binary(b) => {
                    self.buffered.extend_from_slice(&b)
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        self.buffered.drain(..n).collect()
    }
    async fn send(&mut self, frame: &[u8]) {
        use futures_util::SinkExt;
        let mut b = (frame.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(frame);
        self.ws
            .send(tokio_tungstenite::tungstenite::Message::Binary(b.into()))
            .await
            .unwrap();
    }
    async fn frame(&mut self) -> Vec<u8> {
        let b = self.read(2).await;
        let n = u16::from_be_bytes(b.try_into().unwrap()) as usize;
        self.read(n).await
    }
}
#[tokio::test]
async fn wss_data_uses_existing_signed_fabric_bidirectionally_and_isolates_hubs() {
    let f = Fixture::new();
    let policy = verified(&f);
    let (server, addr) = start_server_mode(&f, policy, true).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let mut a = WssPeer::connect(&f, addr, 6, "lab").await;
    let mut b = WssPeer::connect(&f, addr, 8, "lab").await;
    let mut d = WssPeer::connect(&f, addr, 12, "other").await;
    let ab = ethernet(1, 2, 0xa1);
    a.send(&ab).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.frame())
            .await
            .unwrap(),
        ab
    );
    let ba = ethernet(2, 1, 0xb2);
    b.send(&ba).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), a.frame())
            .await
            .unwrap(),
        ba
    );
    d.send(&ethernet(4, 1, 0xd4)).await;
    assert!(tokio::time::timeout(Duration::from_millis(350), a.frame())
        .await
        .is_err());
    a.send(&ab).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), b.frame())
            .await
            .unwrap(),
        ab
    );
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

// KVP3 over real TLS/TCP loopback. All certificates and policy keys are ephemeral.
struct TlsV3(tokio_rustls::client::TlsStream<tokio::net::TcpStream>);
impl TlsV3 {
    async fn connect(f: &Fixture, addr: std::net::SocketAddr, index: usize) -> Self {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()))
            .unwrap();
        let mut cfg =
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![std::fs::read(&f.paths[index]).unwrap().into()],
                    PrivatePkcs8KeyDer::from(std::fs::read(&f.paths[index + 1]).unwrap()).into(),
                )
                .unwrap();
        cfg.alpn_protocols = vec![kvp_transport_quic::ALPN_V3.to_vec()];
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(
            tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(kvp_transport_quic::ALPN_V3)
        );
        Self(tls)
    }
    async fn request(&mut self, org: &str, hub: &str, nonce: [u8; 16]) {
        use tokio::io::AsyncWriteExt;
        let mut request = b"KVP3\0\x03".to_vec();
        request.extend_from_slice(&[org.len() as u8, hub.len() as u8]);
        request.extend_from_slice(&nonce);
        request.extend_from_slice(org.as_bytes());
        request.extend_from_slice(hub.as_bytes());
        self.0.write_all(&request).await.unwrap();
    }
    async fn admitted(
        &mut self,
        f: &Fixture,
        index: usize,
        nonce: [u8; 16],
        revision: u64,
    ) -> [u8; 110] {
        use tokio::io::AsyncReadExt;
        let mut response = [0; 110];
        tokio::time::timeout(Duration::from_secs(3), self.0.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        let binding = &f.policy.bindings[(index - 6) / 2];
        assert_eq!(&response[..8], b"KVA3\x03\x01\0\0");
        assert_eq!(&response[8..24], &nonce);
        assert_eq!(&response[24..30], &binding.source_mac);
        assert_eq!(&response[30..32], &binding.vlan_id.to_be_bytes());
        assert_eq!(&response[32..36], &binding.port_id.to_be_bytes());
        assert_eq!(&response[36..44], &revision.to_be_bytes());
        assert_ne!(&response[52..68], &[0; 16]);
        assert_eq!(
            &response[68..100],
            ring::digest::digest(&ring::digest::SHA256, &binding.certificate_der).as_ref()
        );
        assert_eq!(&response[100..], b"\x05\x03org-alab");
        response
    }
    async fn closed(&mut self) {
        use tokio::io::AsyncReadExt;
        let mut b = [0];
        let result = tokio::time::timeout(Duration::from_secs(5), self.0.read(&mut b))
            .await
            .expect("peer remained open");
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "unexpected data before close: {result:?}"
        );
    }
    async fn send(&mut self, frame: &[u8]) {
        use tokio::io::AsyncWriteExt;
        self.0
            .write_all(&(frame.len() as u16).to_be_bytes())
            .await
            .unwrap();
        self.0.write_all(frame).await.unwrap();
    }
    async fn receive(&mut self, frame: &[u8]) {
        use tokio::io::AsyncReadExt;
        let mut actual = vec![0; frame.len() + 2];
        tokio::time::timeout(Duration::from_secs(3), self.0.read_exact(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&actual[..2], &(frame.len() as u16).to_be_bytes());
        assert_eq!(&actual[2..], frame);
    }
}
fn publish(f: &Fixture, p: &Policy, valid_signature: bool) {
    let bytes = serde_json::to_vec(p).unwrap();
    let sig = if valid_signature {
        f.signing.sign(&bytes).as_ref().to_vec()
    } else {
        vec![0; 64]
    };
    std::fs::write(&f.paths[4], sig).unwrap();
    std::fs::write(&f.paths[3], bytes).unwrap();
}

// This observes the same engine state used by admission and forwarding, over
// the real authenticated loopback status endpoint. All files and keys are LAB fixtures.
async fn observed_policy(addr: std::net::SocketAddr, token: &str) -> serde_json::Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(format!(
        "GET /internal/v1/provider-planning-evidence?organization=org-a HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    ).as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply))
        .await.unwrap().unwrap();
    let reply = String::from_utf8(reply).unwrap();
    let (headers, body) = reply.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200"), "{headers}");
    serde_json::from_str(body).unwrap()
}

#[tokio::test]
async fn published_signed_policy_is_observed_and_changes_tls_traffic_rights() {
    let f = Fixture::new();
    let initial_document = std::fs::read(&f.paths[3]).unwrap();
    let (source, policy) = kvp_server::PolicySource::open(
        f.paths[3].clone().into(), f.paths[4].clone().into(),
        f.signing.public_key().as_ref().to_vec(), "org-a".into(),
        f._dir.path().join("reload-revisions"), &[7; 32],
    ).unwrap();
    let (mut server, addr) = start_server(&f, policy).await;
    server.set_policy_source(source);
    let control_token = "b".repeat(32);
    let journal = f._dir.path().join("fixture-control-journal");
    std::fs::File::create(&journal).unwrap();
    server.enable_control(kvp_server::ControlConfig {
        organization_id: "org-a".into(), token: control_token.clone(), journal_path: journal,
    }).unwrap();
    let status = server.status_service(kvp_server::StatusConfig {
        organization_id: "org-a".into(), token: "a".repeat(32), port: 0,
    }).unwrap();
    let status_listener = status.bind().await.unwrap();
    let status_addr = status_listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(status_listener));
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async { let _ = shutdown.await; }));

    let initial = observed_policy(status_addr, &control_token).await;
    assert_eq!(initial["source"], "engine");
    assert_eq!(initial["policyRevision"], "1");
    assert_eq!(initial["policySha256"], kvp_policy::fingerprint(&initial_document));
    let (mut a_tx, _) = peer(&f, addr, 6, "lab").await.split();
    let (_, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    let (mut c_tx, mut c_rx) = peer(&f, addr, 10, "lab").await.split();
    let ab = ethernet(1, 2, 0xa1);
    a_tx.send_frame(&ab).await.unwrap();
    receive(&mut b_rx, &ab).await;
    c_tx.send_frame(&ethernet(3, 1, 0xc1)).await.unwrap();
    a_tx.send_frame(&ethernet(1, 3, 0xa3)).await.unwrap();
    no_frame(&mut c_rx).await;

    // Publish a new signed policy with the opposite 1->2 and 1->3 rights.
    let mut next = f.policy.clone();
    next.revision = 2;
    next.rules.retain(|r| !(r.from_port == 1 && r.to_port == 2));
    next.rules.push(Rule { organization_id: "org-a".into(), hub_id: "lab".into(), from_port: 1, to_port: 3 });
    let next_document = serde_json::to_vec(&next).unwrap();
    let expected_hash = kvp_policy::fingerprint(&next_document);
    assert_ne!(expected_hash, kvp_policy::fingerprint(&initial_document));
    publish(&f, &next, true);
    assert_eq!(std::fs::read(&f.paths[3]).unwrap(), next_document);
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let observed = observed_policy(status_addr, &control_token).await;
            if observed["policyRevision"] == "2" {
                assert_eq!(observed["source"], "engine");
                assert_eq!(observed["policySha256"], expected_hash);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("published policy was not loaded");

    // Fresh KVP3 admission independently reports the loaded revision.
    let mut proof = TlsV3::connect(&f, addr, 6).await;
    proof.request("org-a", "lab", [31; 16]).await;
    proof.admitted(&f, 6, [31; 16], 2).await;
    drop(proof);
    let (mut a_tx, _) = peer(&f, addr, 6, "lab").await.split();
    let (mut b_tx, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    let (mut c_tx, mut c_rx) = peer(&f, addr, 10, "lab").await.split();
    b_tx.send_frame(&ethernet(2, 1, 0xb1)).await.unwrap();
    c_tx.send_frame(&ethernet(3, 1, 0xc2)).await.unwrap();
    a_tx.send_frame(&ab).await.unwrap();
    no_frame(&mut b_rx).await;
    let ac = ethernet(1, 3, 0xa4);
    a_tx.send_frame(&ac).await.unwrap();
    receive(&mut c_rx, &ac).await;

    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task).await.unwrap().unwrap();
    status_task.abort();
    let _ = status_task.await;
}
#[tokio::test]
async fn tls_v3_reload_rejects_bad_signature_and_replay_then_revokes() {
    let f = Fixture::new();
    let (source, policy) = kvp_server::PolicySource::open(
        f.paths[3].clone().into(),
        f.paths[4].clone().into(),
        f.signing.public_key().as_ref().to_vec(),
        "org-a".into(),
        f._dir.path().join("reload-revisions"),
        &[7; 32],
    )
    .unwrap();
    let (mut server, addr) = start_server(&f, policy).await;
    server.set_policy_source(source);
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let mut a = TlsV3::connect(&f, addr, 6).await;
    a.request("org-a", "lab", [1; 16]).await;
    a.admitted(&f, 6, [1; 16], 1).await;
    let mut b = TlsV3::connect(&f, addr, 8).await;
    b.request("org-a", "lab", [2; 16]).await;
    b.admitted(&f, 8, [2; 16], 1).await;
    let frame = ethernet(1, 2, 0xa1);
    a.send(&frame).await;
    b.receive(&frame).await;
    for (index, org, hub, nonce) in [
        (6, "other", "lab", [3; 16]),
        (6, "org-a", "other", [4; 16]),
        (10, "org-a", "lab", [0; 16]),
        (14, "org-a", "lab", [11; 16]),
    ] {
        let mut denied = TlsV3::connect(&f, addr, index).await;
        denied.request(org, hub, nonce).await;
        denied.closed().await;
    }
    let mut next = f.policy.clone();
    next.revision = 2;
    next.revoked_subjects.push(kvp_policy::fingerprint(
        &f.policy.bindings[0].certificate_der,
    ));
    publish(&f, &next, false);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    a.send(&frame).await;
    b.receive(&frame).await;
    publish(&f, &next, true);
    a.closed().await;
    b.closed().await;
    let mut revoked = TlsV3::connect(&f, addr, 6).await;
    revoked.request("org-a", "lab", [5; 16]).await;
    revoked.closed().await;
    let mut survivor = TlsV3::connect(&f, addr, 8).await;
    survivor.request("org-a", "lab", [6; 16]).await;
    survivor.admitted(&f, 8, [6; 16], 2).await;
    publish(&f, &f.policy, true);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let mut replayed = TlsV3::connect(&f, addr, 6).await;
    replayed.request("org-a", "lab", [7; 16]).await;
    replayed.closed().await;
    let mut c = TlsV3::connect(&f, addr, 10).await;
    c.request("org-a", "lab", [8; 16]).await;
    c.admitted(&f, 10, [8; 16], 2).await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn tls_v3_policy_expiry_closes_session_and_rejects_new_admission() {
    let mut f = Fixture::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    f.policy.expires_at = now + 3;
    publish(&f, &f.policy, true);
    let (server, addr) = start_server(&f, verified(&f)).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let mut a = TlsV3::connect(&f, addr, 6).await;
    a.request("org-a", "lab", [9; 16]).await;
    a.admitted(&f, 6, [9; 16], 1).await;
    a.closed().await;
    let mut denied = TlsV3::connect(&f, addr, 8).await;
    denied.request("org-a", "lab", [10; 16]).await;
    denied.closed().await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tls_v3_nonce_binding_and_fresh_session_on_distinct_connections() {
    let f = Fixture::new();
    let (server, addr) = start_server(&f, verified(&f)).await;
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let nonce = [0x35; 16];
    let fresh_nonce = [0x63; 16];
    let mut a = TlsV3::connect(&f, addr, 6).await;
    a.request("org-a", "lab", nonce).await;
    let a_response = a.admitted(&f, 6, nonce, 1).await;
    // A repeated nonzero nonce is accepted from another authenticated peer:
    // it is a client challenge, not a server-side single-use token.
    let mut b = TlsV3::connect(&f, addr, 8).await;
    b.request("org-a", "lab", nonce).await;
    let b_response = b.admitted(&f, 8, nonce, 1).await;
    assert_ne!(&a_response[52..68], &b_response[52..68]);
    assert_ne!(&a_response[68..100], &b_response[68..100]);
    let mut c = TlsV3::connect(&f, addr, 10).await;
    c.request("org-a", "lab", fresh_nonce).await;
    let c_response = c.admitted(&f, 10, fresh_nonce, 1).await;
    assert_ne!(&a_response[8..24], &c_response[8..24]);
    assert_ne!(&a_response[52..68], &c_response[52..68]);
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tls_v3_restoring_current_signature_after_refusal_keeps_sessions() {
    let f = Fixture::new();
    let (source, policy) = kvp_server::PolicySource::open(
        f.paths[3].clone().into(),
        f.paths[4].clone().into(),
        f.signing.public_key().as_ref().to_vec(),
        "org-a".into(),
        f._dir.path().join("reload-revisions"),
        &[7; 32],
    )
    .unwrap();
    let (mut server, addr) = start_server(&f, policy).await;
    server.set_policy_source(source);
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = shutdown.await;
    }));
    let mut a = TlsV3::connect(&f, addr, 6).await;
    a.request("org-a", "lab", [21; 16]).await;
    a.admitted(&f, 6, [21; 16], 1).await;
    let mut b = TlsV3::connect(&f, addr, 8).await;
    b.request("org-a", "lab", [22; 16]).await;
    b.admitted(&f, 8, [22; 16], 1).await;
    let frame = ethernet(1, 2, 0xf1);
    a.send(&frame).await;
    b.receive(&frame).await;
    let original_signature = std::fs::read(&f.paths[4]).unwrap();
    std::fs::write(&f.paths[4], [0u8; 64]).unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    a.send(&frame).await;
    b.receive(&frame).await;
    std::fs::write(&f.paths[4], original_signature).unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    a.send(&frame).await;
    b.receive(&frame).await;
    let mut next = f.policy.clone();
    next.revision = 2;
    next.revoked_subjects.push(kvp_policy::fingerprint(
        &f.policy.bindings[0].certificate_der,
    ));
    publish(&f, &next, true);
    a.closed().await;
    b.closed().await;
    let mut revoked = TlsV3::connect(&f, addr, 6).await;
    revoked.request("org-a", "lab", [23; 16]).await;
    revoked.closed().await;
    let mut allowed = TlsV3::connect(&f, addr, 8).await;
    allowed.request("org-a", "lab", [24; 16]).await;
    allowed.admitted(&f, 8, [24; 16], 2).await;
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap();
}
