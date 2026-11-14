//! Real TLS sockets, generated test PKI and synthetic Ethernet. No OS adapter proof.
use futures_util::{SinkExt, StreamExt};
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
use tokio::io::AsyncWriteExt;
use tokio_tungstenite::{
    tungstenite::{client::IntoClientRequest, Message},
    WebSocketStream,
};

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
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "KVP test root");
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
        tls_tcp::Endpoint::bind_wss_certified_with_crls(
            addr,
            kvp_transport_quic::server_identity::from_pkcs8(
                vec![self.server.clone()],
                key(&self.server_key),
            )
            .unwrap(),
            self.ca.der().clone(),
            self.crl(revoked, expired_crl),
            None,
            false,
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
type Ws = WebSocketStream<Client>;
async fn tls(
    m: &Material,
    addr: SocketAddr,
    scenario: &str,
) -> Result<Client, Box<dyn std::error::Error>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(m.ca.der().clone())?;
    let builder = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots);
    let mut config = if scenario == "missing_cert" {
        builder.with_no_client_auth()
    } else {
        builder.with_client_auth_cert(vec![m.client.clone()], key(&m.client_key))?
    };
    config.alpn_protocols = vec![if scenario == "bad_alpn" {
        b"kermaria/3".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost")?, tcp)
        .await?)
}
async fn client(
    m: &Material,
    addr: SocketAddr,
    scenario: &str,
) -> Result<Ws, Box<dyn std::error::Error>> {
    let tls = tls(m, addr, scenario).await?;
    let path = if scenario == "bad_path" {
        "/api/v1/agent/ws"
    } else if scenario == "query" {
        "/kermaria/data/v1?x=1"
    } else {
        "/kermaria/data/v1"
    };
    let mut req = format!("wss://localhost:{}{path}", addr.port()).into_client_request()?;
    req.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        if scenario == "bad_subprotocol" {
            "management"
        } else {
            "kermaria-data-v1"
        }
        .parse()?,
    );
    if scenario == "duplicate_subprotocol" {
        req.headers_mut()
            .append("Sec-WebSocket-Protocol", "kermaria-data-v1".parse()?);
    }
    if scenario == "bad_key" {
        req.headers_mut()
            .insert("Sec-WebSocket-Key", "abcd".parse()?);
    }
    if scenario == "oversize_headers" {
        req.headers_mut().insert("X-Pad", "a".repeat(9000).parse()?);
    }
    for (case, header, value) in [
        ("origin", "Origin", "https://localhost"),
        ("cookie", "Cookie", "session=x"),
        ("authorization", "Authorization", "Bearer x"),
    ] {
        if scenario == case {
            req.headers_mut().insert(header, value.parse()?);
        }
    }
    let (ws, response) = tokio_tungstenite::client_async(req, tls).await?;
    assert_eq!(
        response.headers()["Sec-WebSocket-Protocol"],
        "kermaria-data-v1"
    );
    Ok(ws)
}
fn request() -> Vec<u8> {
    let mut req = b"KVP3\0\x03\x05\x05".to_vec();
    req.extend_from_slice(&[7; 16]);
    req.extend_from_slice(b"org-ahub-a");
    req
}
async fn read_bytes(ws: &mut Ws, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < n {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => out.extend_from_slice(&b),
            Message::Ping(_) | Message::Pong(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(out.len(), n);
    out
}
#[tokio::test]
async fn wss_binary_messages_preserve_kvp3_bytes_and_bidirectional_frames() {
    let m = Material::new();
    let endpoint = m.endpoint(false, false).await;
    let addr = endpoint.listener.local_addr().unwrap();
    let grants = m.grant();
    let server = async {
        let mut a = endpoint.accept(&grants, None).await.unwrap();
        assert_eq!(a.session.kind(), TransportKind::WssData);
        assert!(matches!(
            a.admission,
            AdmissionRequest::V3 { nonce: [7, ..] }
        ));
        a.session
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
        let metrics = a.session.metrics();
        let close = a.session.close_handle();
        let (mut tx, mut rx) = a.session.split();
        assert_eq!(rx.receive_frame().await.unwrap(), vec![42; 60]);
        assert_eq!(rx.receive_frame().await.unwrap(), vec![43; 60]);
        tx.send_frame(&[44; 60]).await.unwrap();
        assert_eq!(metrics.snapshot(), [1, 2, 60, 120]);
        assert!(rx.receive_frame().await.is_err());
        close.close();
        assert!(rx.receive_frame().await.is_err());
    };
    let peer = async {
        let mut ws = client(&m, addr, "valid").await.unwrap();
        let req = request();
        use tokio_tungstenite::tungstenite::protocol::{
            frame::coding::{Data, OpCode},
            frame::Frame,
        };
        ws.send(Message::Frame(Frame::message(
            req[..3].to_vec(),
            OpCode::Data(Data::Binary),
            false,
        )))
        .await
        .unwrap();
        ws.send(Message::Frame(Frame::message(
            req[3..].to_vec(),
            OpCode::Data(Data::Continue),
            true,
        )))
        .await
        .unwrap();
        assert_eq!(&read_bytes(&mut ws, 112).await[..8], b"KVA3\x03\x01\0\0");
        let mut frames = 60u16.to_be_bytes().to_vec();
        frames.extend_from_slice(&[42; 60]);
        frames.extend_from_slice(&60u16.to_be_bytes());
        frames.extend_from_slice(&[43; 60]);
        ws.send(Message::Binary(frames.into())).await.unwrap();
        let returned = read_bytes(&mut ws, 62).await;
        assert_eq!(&returned[..2], &60u16.to_be_bytes());
        assert_eq!(&returned[2..], &[44; 60]);
        ws.close(None).await.unwrap();
        assert!(matches!(ws.next().await, Some(Ok(Message::Close(_)))));
    };
    tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(server, peer) })
        .await
        .unwrap();
}
async fn rejected(scenario: &str) {
    let m = Material::new();
    let endpoint = m
        .endpoint(scenario == "revoked", scenario == "expired_crl")
        .await;
    let addr = endpoint.listener.local_addr().unwrap();
    let mut grants = m.grant();
    if scenario == "grant" {
        grants.clear();
    }
    let server = async {
        assert!(
            endpoint.accept(&grants, None).await.is_err(),
            "admitted {scenario}"
        );
    };
    let peer = async {
        if let Ok(mut ws) = client(&m, addr, scenario).await {
            use tokio_tungstenite::tungstenite::protocol::{
                frame::coding::{Data, OpCode},
                frame::Frame,
            };
            if scenario == "unmasked" {
                let mut raw = vec![0x82, request().len() as u8];
                raw.extend_from_slice(&request());
                let _ = ws.get_mut().write_all(&raw).await;
            } else if scenario == "fragmented_oversize" {
                let _ = ws
                    .send(Message::Frame(Frame::message(
                        vec![1; 33000],
                        OpCode::Data(Data::Binary),
                        false,
                    )))
                    .await;
                let _ = ws
                    .send(Message::Frame(Frame::message(
                        vec![1; 33000],
                        OpCode::Data(Data::Continue),
                        true,
                    )))
                    .await;
            } else if scenario == "fragmented_text" {
                let _ = ws
                    .send(Message::Frame(Frame::message(
                        b"not".to_vec(),
                        OpCode::Data(Data::Text),
                        false,
                    )))
                    .await;
                let _ = ws
                    .send(Message::Frame(Frame::message(
                        b"binary".to_vec(),
                        OpCode::Data(Data::Continue),
                        true,
                    )))
                    .await;
            } else {
                let msg = if scenario == "text" {
                    Message::Text("not binary".into())
                } else if scenario == "oversize_message" {
                    Message::Binary(vec![1; 65537].into())
                } else {
                    Message::Binary(request().into())
                };
                let _ = ws.send(msg).await;
            }
            assert!(
                matches!(
                    ws.next().await,
                    None | Some(Err(_)) | Some(Ok(Message::Close(_)))
                ),
                "unexpected data admission"
            );
        }
    };
    tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(server, peer) })
        .await
        .unwrap();
}
#[tokio::test]
async fn wss_bad_path_and_query_refused() {
    rejected("bad_path").await;
    rejected("query").await;
}
#[tokio::test]
async fn wss_bad_subprotocol_and_duplicate_refused() {
    rejected("bad_subprotocol").await;
    rejected("duplicate_subprotocol").await;
}
#[tokio::test]
async fn wss_invalid_and_oversize_headers_refused() {
    for scenario in [
        "bad_key",
        "oversize_headers",
        "origin",
        "cookie",
        "authorization",
    ] {
        rejected(scenario).await;
    }
}
#[tokio::test]
async fn wss_text_and_oversize_messages_refused() {
    for scenario in [
        "text",
        "oversize_message",
        "unmasked",
        "fragmented_oversize",
        "fragmented_text",
    ] {
        rejected(scenario).await;
    }
}
#[tokio::test]
async fn wss_mtls_and_crl_required() {
    rejected("missing_cert").await;
    rejected("revoked").await;
    rejected("expired_crl").await;
}
#[tokio::test]
async fn wss_grant_and_alpn_required() {
    rejected("grant").await;
    rejected("bad_alpn").await;
}
