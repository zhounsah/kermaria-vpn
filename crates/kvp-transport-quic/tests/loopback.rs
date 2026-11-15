use kvp_transport_quic::{accept, connect, server_endpoint, Error, Grant};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

struct Material {
    ca: CertificateDer<'static>,
    server: CertificateDer<'static>,
    server_key: Vec<u8>,
    client: CertificateDer<'static>,
    client_key: Vec<u8>,
}

fn material() -> Material {
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = params.self_signed(&ca_key).unwrap();
    fn issue(
        ca: &Certificate,
        ca_key: &KeyPair,
        name: &str,
        usage: ExtendedKeyUsagePurpose,
    ) -> (CertificateDer<'static>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
        p.extended_key_usages = vec![usage];
        let cert = p.signed_by(&key, ca, ca_key).unwrap();
        (cert.der().clone(), key.serialize_der())
    }
    let (server, server_key) = issue(
        &ca,
        &ca_key,
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (client, client_key) = issue(&ca, &ca_key, "client", ExtendedKeyUsagePurpose::ClientAuth);
    Material {
        ca: ca.der().clone(),
        server,
        server_key,
        client,
        client_key,
    }
}

fn key(bytes: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(bytes.to_vec()).into()
}

#[tokio::test]
async fn authenticated_bidirectional_frames() {
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab-hub".into(),
    }];
    let server = async {
        let (organization, hub, mut session) = accept(&endpoint, &grants).await.unwrap();
        assert_eq!(organization, "lab-org");
        assert_eq!(hub, "lab-hub");
        assert_eq!(session.receive_frame().await.unwrap(), vec![42; 64]);
        session.send_frame(&[43; 64]).await.unwrap();
        // Avoid closing while the peer is still receiving.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let client = async {
        let mut session = connect(
            addr,
            "localhost",
            m.ca,
            vec![m.client],
            key(&m.client_key),
            "lab-org",
            "lab-hub",
        )
        .await
        .unwrap();
        assert!(matches!(
            session.send_frame(&[0; 13]).await,
            Err(Error::FrameSize)
        ));
        session.send_frame(&[42; 64]).await.unwrap();
        assert_eq!(session.receive_frame().await.unwrap(), vec![43; 64]);
    };
    tokio::join!(server, client);
}

#[tokio::test]
async fn hub_must_be_authorized_by_server() {
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "allowed".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = connect(
        endpoint.local_addr().unwrap(),
        "localhost",
        m.ca,
        vec![m.client],
        key(&m.client_key),
        "lab-org",
        "other",
    );
    let (s, c) = tokio::join!(server, client);
    assert!(matches!(s, Err(Error::Unauthorized)));
    assert!(c.is_err());
}

#[tokio::test]
async fn same_certificate_and_hub_do_not_authorize_another_organization() {
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "org-a".into(),
        hub_id: "shared-name".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = connect(
        endpoint.local_addr().unwrap(),
        "localhost",
        m.ca,
        vec![m.client],
        key(&m.client_key),
        "org-b",
        "shared-name",
    );
    let (s, c) = tokio::join!(server, client);
    assert!(matches!(s, Err(Error::Unauthorized)));
    assert!(c.is_err());
}

#[tokio::test]
async fn wrong_server_ca_is_rejected() {
    let m = material();
    let wrong = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = connect(
        endpoint.local_addr().unwrap(),
        "localhost",
        wrong.ca,
        vec![m.client],
        key(&m.client_key),
        "lab-org",
        "lab",
    );
    let (s, c) = tokio::join!(server, client);
    assert!(s.is_err());
    assert!(c.is_err());
}

#[tokio::test]
async fn wrong_server_name_is_rejected() {
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = connect(
        endpoint.local_addr().unwrap(),
        "wrong.invalid",
        m.ca,
        vec![m.client],
        key(&m.client_key),
        "lab-org",
        "lab",
    );
    let (s, c) = tokio::join!(server, client);
    assert!(s.is_err());
    assert!(c.is_err());
}

#[tokio::test]
async fn unknown_client_ca_is_rejected() {
    let m = material();
    let wrong = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: wrong.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = connect(
        endpoint.local_addr().unwrap(),
        "localhost",
        m.ca,
        vec![wrong.client],
        key(&wrong.client_key),
        "lab-org",
        "lab",
    );
    let (s, c) = tokio::join!(server, client);
    assert!(s.is_err());
    assert!(c.is_err());
}

#[tokio::test]
async fn incompatible_version_is_rejected() {
    use std::sync::Arc;
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = async {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(m.ca).unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![m.client], key(&m.client_key))
            .unwrap();
        tls.alpn_protocols = vec![b"kermaria-lab/2".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        let conn = ep
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"KVP2\x00\x01\x03\x03orglab").await.unwrap();
        let mut reply = [0u8; 1];
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            recv.read_exact(&mut reply),
        )
        .await;
    };
    let (result, ()) = tokio::join!(server, client);
    assert!(matches!(result, Err(Error::Protocol)));
}

#[tokio::test]
async fn v3_only_client_never_falls_back_to_v2_endpoint() {
    use std::sync::Arc;
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = vec![Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = accept(&endpoint, &grants);
    let client = async {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(m.ca).unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![m.client], key(&m.client_key))
            .unwrap();
        tls.alpn_protocols = vec![b"kermaria-lab/3".to_vec()];
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        )));
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ep.connect(endpoint.local_addr().unwrap(), "localhost")
                .unwrap(),
        )
        .await
        .unwrap()
        .is_err()
    };
    let (result, denied) = tokio::join!(server, client);
    assert!(result.is_err() && denied);
}

#[tokio::test]
async fn non_loopback_is_rejected_before_binding() {
    let m = material();
    let result = server_endpoint(
        "0.0.0.0:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca,
    );
    assert!(matches!(result, Err(Error::NotLoopback)));
}

#[cfg(feature = "lab-tools")]
#[test]
fn separate_processes_exchange_frames_on_loopback() {
    use std::{
        fs,
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    let m = material();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.der");
    let server = dir.path().join("server.der");
    let server_key = dir.path().join("server-key.der");
    let client = dir.path().join("client.der");
    let client_key = dir.path().join("client-key.der");
    fs::write(&ca, m.ca.as_ref()).unwrap();
    fs::write(&server, m.server.as_ref()).unwrap();
    fs::write(&server_key, m.server_key).unwrap();
    fs::write(&client, m.client.as_ref()).unwrap();
    fs::write(&client_key, m.client_key).unwrap();
    let binary = env!("CARGO_BIN_EXE_kvp-quic-lab");
    let mut server_process = Command::new(binary)
        .arg("server")
        .arg("127.0.0.1:0")
        .arg(&ca)
        .arg(&server)
        .arg(&server_key)
        .arg(&client)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut address = String::new();
    BufReader::new(server_process.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let client_status = Command::new(binary)
        .arg("client")
        .arg(address.trim())
        .arg(&ca)
        .arg(&client)
        .arg(&client_key)
        .arg("ignored")
        .status()
        .unwrap();
    assert!(client_status.success());
    assert!(server_process.wait().unwrap().success());
}

#[tokio::test]
async fn experimental_datagram_bidirectional_fragmented() {
    use std::time::Duration;
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = [Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = async {
        let (_, _, session) = accept(&endpoint, &grants).await.unwrap();
        let mut datagrams = session.into_datagram_lab().await.unwrap();
        assert_eq!(
            datagrams
                .receive_frame(Duration::from_secs(3))
                .await
                .unwrap(),
            vec![42; 1518]
        );
        datagrams.send_frame(&[43; 1518]).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let client = async {
        let session = connect(
            endpoint.local_addr().unwrap(),
            "localhost",
            m.ca,
            vec![m.client],
            key(&m.client_key),
            "lab-org",
            "lab",
        )
        .await
        .unwrap();
        let mut datagrams = session.into_datagram_lab().await.unwrap();
        datagrams.send_frame(&[42; 1518]).unwrap();
        assert_eq!(
            datagrams
                .receive_frame(Duration::from_secs(3))
                .await
                .unwrap(),
            vec![43; 1518]
        );
    };
    tokio::join!(server, client);
}

// Banc de référence loopback : exécuter explicitement avec --ignored --nocapture.
// Ce n'est ni une mesure de débit saturé, ni un essai inter-VM.
#[tokio::test]
#[ignore]
async fn benchmark_loopback_stop_and_wait() {
    use std::time::{Duration, Instant};
    let rounds: usize = std::env::var("KVP_BENCH_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(500);
    assert!((10..=100_000).contains(&rounds));
    for size in [64, 512, 1200, 1518] {
        for mode in ["stream", "datagram"] {
            let m = material();
            let endpoint = server_endpoint(
                "127.0.0.1:0".parse().unwrap(),
                vec![m.server],
                key(&m.server_key),
                m.ca.clone(),
            )
            .unwrap();
            let grants = [Grant {
                certificate: m.client.clone(),
                organization_id: "bench-org".into(),
                hub_id: "bench".into(),
            }];
            let server = async {
                let (_, _, session) = accept(&endpoint, &grants).await.unwrap();
                if mode == "stream" {
                    let mut session = session;
                    for _ in 0..rounds {
                        let frame = match session.receive_frame().await {
                            Ok(f) => f,
                            Err(_) => break,
                        };
                        if session.send_frame(&frame).await.is_err() {
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                } else {
                    let mut session = session.into_datagram_lab().await.unwrap();
                    while let Ok(frame) = session.receive_frame(Duration::from_secs(2)).await {
                        if session.send_frame(&frame).is_err() {
                            break;
                        }
                    }
                }
            };
            let client = async {
                let session = connect(
                    endpoint.local_addr().unwrap(),
                    "localhost",
                    m.ca,
                    vec![m.client],
                    key(&m.client_key),
                    "bench-org",
                    "bench",
                )
                .await
                .unwrap();
                let mut samples = Vec::with_capacity(rounds);
                let mut lost = 0usize;
                let started;
                if mode == "stream" {
                    let mut session = session;
                    started = Instant::now();
                    for id in 0..rounds {
                        let mut frame = vec![0x5a; size];
                        frame[..8].copy_from_slice(&(id as u64).to_be_bytes());
                        let t = Instant::now();
                        if session.send_frame(&frame).await.is_err()
                            || session.receive_frame().await.ok().as_ref() != Some(&frame)
                        {
                            lost += rounds - id;
                            break;
                        }
                        samples.push(t.elapsed().as_micros());
                    }
                } else {
                    let mut session = session.into_datagram_lab().await.unwrap();
                    started = Instant::now();
                    for id in 0..rounds {
                        let mut frame = vec![0x5a; size];
                        frame[..8].copy_from_slice(&(id as u64).to_be_bytes());
                        let t = Instant::now();
                        if session.send_frame(&frame).is_err() {
                            lost += 1;
                            continue;
                        }
                        let until = tokio::time::Instant::now() + Duration::from_millis(300);
                        loop {
                            let remaining =
                                until.saturating_duration_since(tokio::time::Instant::now());
                            if remaining.is_zero() {
                                lost += 1;
                                break;
                            }
                            match session.receive_frame(remaining).await {
                                Ok(reply) if reply == frame => {
                                    samples.push(t.elapsed().as_micros());
                                    break;
                                }
                                Ok(_) => continue,
                                Err(_) => {
                                    lost += 1;
                                    break;
                                }
                            }
                        }
                    }
                }
                let elapsed = started.elapsed();
                samples.sort_unstable();
                let pct = |p: usize| {
                    samples
                        .get(samples.len().saturating_sub(1) * p / 100)
                        .copied()
                        .unwrap_or(0)
                };
                println!("{{\"lab_only\":true,\"mode\":\"{mode}\",\"frame_bytes\":{size},\"rounds\":{rounds},\"success\":{},\"lost_or_failed\":{lost},\"rtt_us_p50\":{},\"rtt_us_p95\":{},\"rtt_us_p99\":{},\"elapsed_ms\":{},\"useful_mbps_roundtrip\":{:.4}}}", samples.len(), pct(50), pct(95), pct(99), elapsed.as_millis(), (samples.len() * size * 2 * 8) as f64 / elapsed.as_secs_f64() / 1_000_000.0);
            };
            tokio::join!(server, client);
        }
    }
}

#[tokio::test]
async fn datagram_mode_rejects_stream_peer_without_fallback() {
    let m = material();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![m.server],
        key(&m.server_key),
        m.ca.clone(),
    )
    .unwrap();
    let grants = [Grant {
        certificate: m.client.clone(),
        organization_id: "lab-org".into(),
        hub_id: "lab".into(),
    }];
    let server = async {
        let (_, _, session) = accept(&endpoint, &grants).await.unwrap();
        assert!(matches!(
            session.into_datagram_lab().await,
            Err(Error::Protocol)
        ));
    };
    let client = async {
        let mut session = connect(
            endpoint.local_addr().unwrap(),
            "localhost",
            m.ca,
            vec![m.client],
            key(&m.client_key),
            "lab-org",
            "lab",
        )
        .await
        .unwrap();
        session.send_frame(&[42; 64]).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(session.receive_frame().await.is_err());
    };
    tokio::join!(server, client);
}
