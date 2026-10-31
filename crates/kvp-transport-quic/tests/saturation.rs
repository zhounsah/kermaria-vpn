use kvp_transport_quic::{accept, connect, server_endpoint, Grant};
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

// Saturation locale volontaire : envoyer sans attendre d'acquittement applicatif.
#[tokio::test]
#[ignore]
async fn benchmark_burst() {
    use std::time::{Duration, Instant};
    let frames = 10_000usize;
    let size = 1518usize;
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
            let start = Instant::now();
            let mut received = 0usize;
            if mode == "stream" {
                let mut session = session;
                while received < frames {
                    if session.receive_frame().await.is_err() {
                        break;
                    }
                    received += 1;
                }
            } else {
                let mut session = session.into_datagram_lab().await.unwrap();
                while session
                    .receive_frame(Duration::from_millis(1000))
                    .await
                    .is_ok()
                {
                    received += 1;
                    if received == frames {
                        break;
                    }
                }
            }
            println!("{{\"lab_only\":true,\"mode\":\"{mode}\",\"burst_sent\":{frames},\"burst_received\":{received},\"receive_elapsed_ms_including_idle\":{}}}", start.elapsed().as_millis());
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
            let frame = vec![0x5a; size];
            let start;
            let mut accepted = 0;
            if mode == "stream" {
                let mut session = session;
                start = Instant::now();
                for _ in 0..frames {
                    if session.send_frame(&frame).await.is_ok() {
                        accepted += 1;
                    } else {
                        break;
                    }
                }
                println!("{{\"mode\":\"{mode}\",\"send_calls_accepted\":{accepted},\"send_elapsed_ms\":{}}}", start.elapsed().as_millis());
                tokio::time::sleep(Duration::from_secs(2)).await;
            } else {
                let mut session = session.into_datagram_lab().await.unwrap();
                start = Instant::now();
                for _ in 0..frames {
                    if session.send_frame(&frame).is_ok() {
                        accepted += 1;
                    }
                }
                println!("{{\"mode\":\"{mode}\",\"send_calls_accepted\":{accepted},\"send_elapsed_ms\":{}}}", start.elapsed().as_millis());
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        tokio::join!(server, client);
    }
}

#[tokio::test]
async fn explicit_reconnection_after_forced_close() {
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
        for _ in 0..2 {
            let (_, _, mut session) = accept(&endpoint, &grants).await.unwrap();
            assert_eq!(session.receive_frame().await.unwrap(), vec![42; 64]);
            session.close();
        }
    };
    let client = async {
        for _ in 0..2 {
            let mut session = connect(
                endpoint.local_addr().unwrap(),
                "localhost",
                m.ca.clone(),
                vec![m.client.clone()],
                key(&m.client_key),
                "bench-org",
                "bench",
            )
            .await
            .unwrap();
            session.send_frame(&[42; 64]).await.unwrap();
            assert!(tokio::time::timeout(
                std::time::Duration::from_secs(5),
                session.receive_frame()
            )
            .await
            .unwrap()
            .is_err());
        }
    };
    tokio::join!(server, client);
}
