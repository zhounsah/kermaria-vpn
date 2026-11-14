#![cfg(windows)]
use kvp_server::listeners::{Identity, ListenerConfig, ListenerController};
use kvp_transport_quic::{Error, Grant};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use std::{process::Command, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

#[tokio::test]
#[ignore = "requires Python cryptography for ephemeral fixture generation"]
async fn factory_passes_delta_to_windows_tls_and_preserves_configuration() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../kvp-transport-quic/tests/generate_tls_delta_pipe.py"
    );
    let output = Command::new("python").arg(script).output().unwrap();
    assert!(output.status.success());
    let mut bytes = output.stdout.as_slice();
    let mut take = || {
        let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let value = bytes[4..4 + len].to_vec();
        bytes = &bytes[4 + len..];
        value
    };
    let root = CertificateDer::from(take());
    let server = CertificateDer::from(take());
    let sk = take();
    let leaf = CertificateDer::from(take());
    let ck = take();
    let base = CertificateRevocationListDer::from(take());
    let good = CertificateRevocationListDer::from(take());
    let revoked = CertificateRevocationListDer::from(take());
    let expired = CertificateRevocationListDer::from(take());
    let key = |v: &[u8]| -> PrivateKeyDer<'static> { PrivatePkcs8KeyDer::from(v.to_vec()).into() };
    for (scenario, delta, accept) in [
        ("valid", Some(good), true),
        ("absent", None, false),
        ("revoked", Some(revoked), false),
        ("expired", Some(expired), false),
        (
            "malformed",
            Some(CertificateRevocationListDer::from(vec![1, 2, 3])),
            false,
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let path = temp.path().join("listeners.json");
        let doc = serde_json::to_vec(&ListenerConfig::ssl_tls(&[addr])).unwrap();
        std::fs::write(&path, &doc).unwrap();
        let identity = Identity {
            certificate: kvp_transport_quic::server_identity::from_pkcs8(
                vec![server.clone()],
                key(&sk),
            )
            .unwrap(),
            ca: root.clone(),
            crl: Some(base.clone()),
            delta_crl: delta,
            active: false,
            lab_active_alpn: true,
        };
        let controller = ListenerController::open(path.clone(), identity)
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            doc,
            "existing listener configuration changed"
        );
        if scenario == "valid" {
            let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut wss = ListenerConfig::ssl_tls(&[occupied.local_addr().unwrap()]);
            wss.revision = 2;
            wss.listeners[0].transport = "wss_data".into();
            assert!(controller.apply(wss).await.is_err());
            assert_eq!(controller.runtime().config.revision, 1);
            assert_eq!(controller.runtime().live[0].spec.transport, "tls_tcp");
            assert_eq!(std::fs::read(&path).unwrap(), doc);
            let mut mixed = ListenerConfig::ssl_tls(&[addr]);
            mixed.revision = 2;
            let mut quic = mixed.listeners[0].clone();
            quic.id = "quic-test".into();
            quic.transport = "quic_udp".into();
            mixed.listeners.push(quic);
            assert!(controller
                .apply(mixed.clone())
                .await
                .err()
                .unwrap()
                .contains("QUIC"));
            assert_eq!(controller.runtime().config.revision, 1);
            assert_eq!(std::fs::read(&path).unwrap(), doc);
            let mixed_path = temp.path().join("mixed.json");
            std::fs::write(&mixed_path, serde_json::to_vec(&mixed).unwrap()).unwrap();
            let identity = Identity {
                certificate: kvp_transport_quic::server_identity::from_pkcs8(
                    vec![server.clone()],
                    key(&sk),
                )
                .unwrap(),
                ca: root.clone(),
                crl: Some(base.clone()),
                delta_crl: Some(CertificateRevocationListDer::from(vec![1, 2, 3])),
                active: false,
                lab_active_alpn: true,
            };
            assert!(ListenerController::open(mixed_path, identity)
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("QUIC"));
        }
        let listener = controller.runtime().live[0].clone();
        let grants = [Grant {
            certificate: leaf.clone(),
            organization_id: "org-a".into(),
            hub_id: "hub-a".into(),
        }];
        let server_future = async { listener.accept(&grants, None, false).await };
        let client_future = async {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root.clone()).unwrap();
            let mut cfg =
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .with_root_certificates(roots)
                    .with_client_auth_cert(vec![leaf.clone()], key(&ck))
                    .unwrap();
            cfg.alpn_protocols = vec![b"kermaria/3".to_vec()];
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::try_from("localhost").unwrap(), tcp)
                .await
                .unwrap();
            let mut request = b"KVP3\0\x03\x05\x05".to_vec();
            request.extend_from_slice(&[7; 16]);
            request.extend_from_slice(b"org-ahub-a");
            let _ = tls.write_all(&request).await;
            let _ = tls.flush().await;
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(server_future, client_future)
        })
        .await
        .unwrap();
        println!(
            "factory {scenario}: {}",
            if result.is_ok() {
                "accepted"
            } else {
                "refused"
            }
        );
        if accept {
            assert!(result.is_ok())
        } else {
            assert!(matches!(result, Err(Error::Unauthorized)))
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let path = temp.path().join("invalid.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&ListenerConfig::ssl_tls(&[addr])).unwrap(),
    )
    .unwrap();
    let identity = Identity {
        certificate: kvp_transport_quic::server_identity::from_pkcs8(
            vec![server.clone()],
            key(&sk),
        )
        .unwrap(),
        ca: root.clone(),
        crl: None,
        delta_crl: Some(CertificateRevocationListDer::from(vec![1, 2, 3])),
        active: false,
        lab_active_alpn: true,
    };
    assert!(ListenerController::open(path, identity).await.is_err());

    for (base_present, windows_lab) in [(false, true), (true, false)] {
        let path = temp
            .path()
            .join(format!("wss-{base_present}-{windows_lab}.json"));
        let mut config = ListenerConfig::ssl_tls(&[addr]);
        config.listeners[0].transport = "wss_data".into();
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        let identity = Identity {
            certificate: kvp_transport_quic::server_identity::from_pkcs8(
                vec![server.clone()],
                key(&sk),
            )
            .unwrap(),
            ca: root.clone(),
            crl: base_present.then(|| base.clone()),
            delta_crl: None,
            active: false,
            lab_active_alpn: windows_lab,
        };
        assert!(ListenerController::open(path, identity).await.is_err());
        println!("WSS prerequisites refused: base={base_present}, windows_lab={windows_lab}");
    }

    let temp = tempfile::tempdir().unwrap();
    let reservation = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let mut config = ListenerConfig::ssl_tls(&[addr]);
    let mut quic = config.listeners[0].clone();
    quic.id = "quic-test".into();
    quic.transport = "quic_udp".into();
    config.listeners.push(quic);
    let path = temp.path().join("quic.json");
    let doc = serde_json::to_vec(&config).unwrap();
    std::fs::write(&path, &doc).unwrap();
    let identity = Identity {
        certificate: kvp_transport_quic::server_identity::from_pkcs8(vec![server], key(&sk))
            .unwrap(),
        ca: root,
        crl: None,
        delta_crl: None,
        active: false,
        lab_active_alpn: false,
    };
    let controller = ListenerController::open(path.clone(), identity)
        .await
        .unwrap();
    assert!(matches!(
        controller.runtime().live[0].socket,
        kvp_server::listeners::Socket::Tls(_)
    ));
    assert!(matches!(
        controller.runtime().live[1].socket,
        kvp_server::listeners::Socket::Quic(_)
    ));
    assert_eq!(std::fs::read(path).unwrap(), doc);
}

#[test]
fn delta_file_loading_is_bounded_and_requires_base() {
    use kvp_server::listeners::load_delta_crl;
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("delta.der");
    std::fs::write(&file, [1, 2, 3]).unwrap();
    assert!(load_delta_crl(None, false).unwrap().is_none());
    assert!(load_delta_crl(Some(&file), false).is_err());
    assert!(load_delta_crl(Some(&temp.path().join("missing.der")), true).is_err());
    assert_eq!(
        load_delta_crl(Some(&file), true).unwrap().unwrap().as_ref(),
        &[1, 2, 3]
    );
    let link = temp.path().join("link.der");
    match std::os::windows::fs::symlink_file(&file, &link) {
        Ok(()) => assert!(load_delta_crl(Some(&link), true).is_err()),
        Err(error) => println!("symlink test unavailable: {error}"),
    }
    std::fs::write(&file, []).unwrap();
    assert!(load_delta_crl(Some(&file), true).is_err());
    std::fs::write(&file, vec![0; 1_048_577]).unwrap();
    assert!(load_delta_crl(Some(&file), true).is_err());
}
