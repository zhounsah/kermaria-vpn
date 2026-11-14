#![cfg(windows)]
use kvp_transport_quic::{tls_tcp, Error, Grant};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use std::{process::Command, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;

#[tokio::test]
#[ignore = "requires Python cryptography for ephemeral key generation"]
async fn tls_windows_checks_fresh_delta_before_admission() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/generate_tls_delta_pipe.py"
    );
    let data = Command::new("python").arg(script).output().unwrap();
    assert!(data.status.success(), "fixture generation failed");
    let mut bytes = data.stdout.as_slice();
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
    for (scenario, delta, should_accept) in [
        ("valid", Some(good), true),
        ("missing", None, false),
        ("revoked", Some(revoked), false),
        ("expired", Some(expired), false),
    ] {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        let cert = kvp_transport_quic::server_identity::from_pkcs8(vec![server.clone()], key(&sk))
            .unwrap();
        let ep = if scenario == "missing" {
            tls_tcp::Endpoint::bind_certified_windows_lab(addr, cert, root.clone(), base.clone())
                .await
                .unwrap()
        } else {
            tls_tcp::Endpoint::bind_certified_with_crls(
                addr,
                cert,
                root.clone(),
                base.clone(),
                delta,
                false,
            )
            .await
            .unwrap()
        };
        let grants = [Grant {
            certificate: leaf.clone(),
            organization_id: "org-a".into(),
            hub_id: "hub-a".into(),
        }];
        let server_future = async { ep.accept(&grants, None).await };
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
            if scenario != "missing" {
                let mut request = b"KVP3\0\x03\x05\x05".to_vec();
                request.extend_from_slice(&[7; 16]);
                request.extend_from_slice(b"org-ahub-a");
                let _ = tls.write_all(&request).await;
                let _ = tls.flush().await;
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(server_future, client_future)
        })
        .await
        .unwrap();
        println!(
            "{scenario}: {}",
            if result.is_ok() {
                "accepted"
            } else {
                "refused"
            }
        );
        if should_accept {
            assert!(result.is_ok(), "{scenario}");
        } else {
            assert!(
                matches!(result, Err(Error::Unauthorized)),
                "{scenario} did not reach CryptoAPI refusal"
            );
        }
    }
}
