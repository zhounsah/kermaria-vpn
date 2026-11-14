//! Real TLS sockets, generated test PKI and synthetic Ethernet. No OS adapter proof.
use kvp_transport_quic::{
    tls_tcp, transport::TransportKind, AdmissionBindingV3, AdmissionRequest, Grant,
};
use rcgen::{
    date_time_ymd, BasicConstraints, Certificate, CertificateParams,
    CertificateRevocationListParams, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair,
    KeyUsagePurpose, RevokedCertParams, SerialNumber,
};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Material {
    ca: Certificate,
    ca_key: KeyPair,
    server: CertificateDer<'static>,
    server_key: Vec<u8>,
    client: CertificateDer<'static>,
    client_key: Vec<u8>,
}
fn key(bytes: &[u8]) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(bytes.to_vec()).into()
}
impl Material {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        // Distinct issuer and subject DNs prevent Windows treating the leaf as self-issued.
        p.distinguished_name.push(rcgen::DnType::CommonName, "KVP test root");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = p.self_signed(&ca_key).unwrap();
        let issue = |name: &str, usage, serial| {
            let k = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![name.to_owned()]).unwrap();
            p.extended_key_usages = vec![usage];
            p.serial_number = Some(SerialNumber::from(serial));
            (
                p.signed_by(&k, &ca, &ca_key).unwrap().der().clone(),
                k.serialize_der(),
            )
        };
        let (server, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth, 10u64);
        let (client, client_key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth, 1u64);
        Self {
            ca,
            ca_key,
            server,
            server_key,
            client,
            client_key,
        }
    }
    fn crl(&self, revoked: bool, expired: bool) -> CertificateRevocationListDer<'static> {
        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2020, 1, 1),
            next_update: date_time_ymd(if expired { 2021 } else { 2040 }, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: if revoked {
                vec![RevokedCertParams {
                    serial_number: SerialNumber::from(1u64),
                    revocation_time: date_time_ymd(2020, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                }]
            } else {
                vec![]
            },
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.ca, &self.ca_key)
        .unwrap();
        CertificateRevocationListDer::from(crl.der().to_vec())
    }
    async fn endpoint(&self, revoked: bool, expired_crl: bool) -> tls_tcp::Endpoint {
        // Bind port zero is deliberately forbidden by the public listener contract.
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        drop(reservation);
        tls_tcp::Endpoint::bind_certified_windows_lab(
            addr,
            kvp_transport_quic::server_identity::from_pkcs8(
                vec![self.server.clone()],
                key(&self.server_key),
            )
            .unwrap(),
            self.ca.der().clone(),
            self.crl(revoked, expired_crl),
        )
        .await
        .unwrap()
    }
    fn grant(&self) -> Vec<Grant> {
        vec![Grant {
            certificate: self.client.clone(),
            organization_id: "org-a".into(),
            hub_id: "hub-a".into(),
        }]
    }
}
type Client = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
async fn client(
    m: &Material,
    addr: SocketAddr,
    scenario: &str,
) -> Result<Client, Box<dyn std::error::Error>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(m.ca.der().clone())?;
    let versions = if scenario == "tls12" {
        vec![&rustls::version::TLS12]
    } else {
        vec![&rustls::version::TLS13]
    };
    let builder = rustls::ClientConfig::builder_with_protocol_versions(&versions)
        .with_root_certificates(roots);
    let mut config = if scenario == "missing" {
        builder.with_no_client_auth()
    } else {
        let (cert, private) = if scenario == "foreign" {
            let other = Material::new();
            (other.client, other.client_key)
        } else if matches!(scenario, "expired" | "wrong_eku") {
            let private = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec!["client".into()]).unwrap();
            p.extended_key_usages = vec![if scenario == "wrong_eku" {
                ExtendedKeyUsagePurpose::ServerAuth
            } else {
                ExtendedKeyUsagePurpose::ClientAuth
            }];
            if scenario == "expired" {
                p.not_after = date_time_ymd(2020, 1, 1);
            }
            (
                p.signed_by(&private, &m.ca, &m.ca_key)?.der().clone(),
                private.serialize_der(),
            )
        } else {
            (m.client.clone(), m.client_key.clone())
        };
        builder.with_client_auth_cert(vec![cert], key(&private))?
    };
    config.alpn_protocols = vec![if scenario == "legacy_alpn" {
        b"kermaria-lab/3".to_vec()
    } else {
        b"kermaria/3".to_vec()
    }];
    config.resumption = rustls::client::Resumption::disabled();
    let name = if scenario == "wrong_name" {
        "other.example"
    } else {
        "localhost"
    };
    let socket = tokio::net::TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name)?, socket)
        .await?;
    assert_eq!(
        tls.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"kermaria/3".as_slice())
    );
    let hub = if scenario == "wrong_hub" {
        "hub-b"
    } else {
        "hub-a"
    };
    let mut request = b"KVP3\0\x03\x05\x05".to_vec();
    request.extend_from_slice(&[if scenario == "zero_nonce" { 0 } else { 7 }; 16]);
    request.extend_from_slice(b"org-a");
    request.extend_from_slice(hub.as_bytes());
    tls.write_all(&request).await?;
    tls.flush().await?;
    Ok(tls)
}

#[tokio::test]
async fn windows_alpn_tls13_bidirectional_frames_metrics_and_full_reauthentication() {
    let m = Material::new();
    let endpoint = m.endpoint(false, false).await;
    let addr = endpoint.listener.local_addr().unwrap();
    let grants = m.grant();
    // Three fresh TCP/TLS sessions. TLS tickets/0-RTT are deliberately disabled.
    for _ in 0..3 {
        let server = async {
            let mut authenticated = endpoint.accept(&grants, None).await.unwrap();
            assert_eq!(authenticated.session.kind(), TransportKind::TlsTcp);
            assert_eq!(authenticated.certificate, m.client);
            assert!(matches!(
                authenticated.admission,
                AdmissionRequest::V3 { nonce: [7, ..] }
            ));
            authenticated
                .session
                .send_admission_v3(&AdmissionBindingV3 {
                    nonce: [7; 16],
                    mac: [2, 0, 0, 0, 0, 1],
                    vlan: 10,
                    port: 1,
                    revision: 1,
                    expires_at: 4_000_000_000,
                    session_id: [3; 16],
                    certificate_sha256: [4; 32],
                    organization_id: "org-a",
                    hub_id: "hub-a",
                })
                .await
                .unwrap();
            let metrics = authenticated.session.metrics();
            let close = authenticated.session.close_handle();
            let (mut tx, mut rx) = authenticated.session.split();
            let start = std::time::Instant::now();
            for _ in 0..1024 {
                let frame = rx.receive_frame().await.unwrap();
                assert_eq!(frame, vec![42; 1024]);
                tx.send_frame(&frame).await.unwrap();
            }
            assert_eq!(metrics.snapshot(), [1024, 1024, 1_048_576, 1_048_576]);
            println!(
                "tls_tcp synthetic echo: 1 MiB each direction in {:?}; loopback only",
                start.elapsed()
            );
            close.close();
            assert!(
                tokio::time::timeout(Duration::from_secs(1), rx.receive_frame())
                    .await
                    .unwrap()
                    .is_err()
            );
        };
        let peer = async {
            let mut tls = client(&m, addr, "valid").await.unwrap();
            let mut admission = [0; 112];
            tls.read_exact(&mut admission).await.unwrap();
            assert_eq!(&admission[..8], b"KVA3\x03\x01\0\0");
            assert_eq!(&admission[8..24], &[7; 16]);
            for _ in 0..1024 {
                tls.write_all(&1024u16.to_be_bytes()).await.unwrap();
                tls.write_all(&[42; 1024]).await.unwrap();
                tls.flush().await.unwrap();
                assert_eq!(tls.read_u16().await.unwrap(), 1024);
                let mut frame = [0; 1024];
                tls.read_exact(&mut frame).await.unwrap();
                assert_eq!(frame, [42; 1024]);
            }
        };
        tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(server, peer);
        })
        .await
        .unwrap();
    }
}

async fn rejects(scenario: &str) {
    let m = Material::new();
    let endpoint = m
        .endpoint(scenario == "revoked", scenario == "expired_crl")
        .await;
    let grants = m.grant();
    let peer = async {
        if let Ok(mut tls) = client(&m, endpoint.listener.local_addr().unwrap(), scenario).await {
            let mut first = [0; 1];
            assert!(
                tls.read_exact(&mut first).await.is_err(),
                "unexpected admission for {scenario}"
            );
        }
    };
    let server = async {
        assert!(
            endpoint.accept(&grants, None).await.is_err(),
            "unexpected authenticated session for {scenario}"
        );
    };
    tokio::time::timeout(Duration::from_secs(7), async {
        tokio::join!(server, peer);
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn revoked_client_is_rejected() {
    rejects("revoked").await;
}
#[tokio::test]
async fn expired_client_is_rejected() {
    rejects("expired").await;
}
#[tokio::test]
async fn untrusted_chain_is_rejected() {
    rejects("foreign").await;
}
#[tokio::test]
async fn missing_client_certificate_is_rejected() {
    rejects("missing").await;
}
#[tokio::test]
async fn wrong_client_eku_is_rejected() {
    rejects("wrong_eku").await;
}
#[tokio::test]
async fn expired_crl_fails_closed() {
    rejects("expired_crl").await;
}
#[tokio::test]
async fn wrong_server_name_is_rejected() {
    rejects("wrong_name").await;
}
#[tokio::test]
async fn tls12_is_rejected() {
    rejects("tls12").await;
}
#[tokio::test]
async fn legacy_alpn_is_rejected_by_windows_listener() {
    rejects("legacy_alpn").await;
}
#[tokio::test]
async fn unauthorized_hub_is_rejected() {
    rejects("wrong_hub").await;
}
#[tokio::test]
async fn zero_admission_nonce_is_rejected() {
    rejects("zero_nonce").await;
}

#[tokio::test]
async fn windows_lab_mode_does_not_authorize_active_candidate_addresses() {
    let m = Material::new();
    assert!(tls_tcp::Endpoint::bind_certified_windows_lab(
        "10.0.0.1:443".parse().unwrap(),
        kvp_transport_quic::server_identity::from_pkcs8(vec![m.server.clone()], key(&m.server_key))
            .unwrap(),
        m.ca.der().clone(),
        m.crl(false, false)
    )
    .await
    .is_err());
}

#[cfg(not(windows))]
#[tokio::test]
async fn explicit_delta_is_refused_outside_windows() {
    let m = Material::new();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = reservation.local_addr().unwrap();
    drop(reservation);
    let cert = kvp_transport_quic::server_identity::from_pkcs8(
        vec![m.server.clone()], key(&m.server_key),
    ).unwrap();
    let result = tls_tcp::Endpoint::bind_certified_with_crls(
        addr, cert, m.ca.der().clone(), m.crl(false, false),
        Some(m.crl(false, false)), false,
    ).await;
    assert!(matches!(result, Err(kvp_transport_quic::Error::TlsConfiguration)));
}
