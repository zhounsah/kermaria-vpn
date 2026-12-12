//! Certificate-only commercial TLS transport. TLS authenticates the peer; the
//! caller must still authorize its exact certificate and requested mode against
//! a current signed policy before calling `admit`.
use crate::{tls_tcp::TlsSession, transport, Error};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use std::{net::{IpAddr, SocketAddr}, sync::Arc};
use crate::tls_listeners::{AdmissionAcceptors, TlsListeners};

pub const ALPN: &[u8] = b"kermaria/5";

pub struct Request {
    /// Addresses asserted by the trusted TCP proxy, for metadata only.
    pub proxy_metadata: Option<crate::proxy_protocol_v2::Metadata>,
    pub organization_id: String,
    pub hub_id: String,
    pub layer: u8,
    pub nonce: [u8; 16],
    pub client_certificate: CertificateDer<'static>,
    pub client_authority_sha256: Arc<str>,
    pub listener_port: u16,
    session: TlsSession,
}

pub struct Admission<'a> {
    pub session_id: [u8; 16],
    pub policy_revision: u64,
    pub expires_at: u64,
    pub port: u32,
    pub vlan: u16,
    pub source_mac: [u8; 6],
    pub certificate_sha256: [u8; 32],
    pub organization_id: &'a str,
    pub hub_id: &'a str,
    pub layer: u8,
}

impl Request {
    pub fn transport(&self) -> &'static str {
        if self.session.wss_data { "wss_data" } else { "tls_tcp" }
    }
    pub fn client_common_name(&self) -> Option<String> {
        use yasna::{models::TaggedDerValue, tags::{TAG_PRINTABLESTRING, TAG_SEQUENCE, TAG_UTF8STRING}, ASN1Error, ASN1ErrorKind};
        let certificate = webpki::EndEntityCert::try_from(&self.client_certificate).ok()?;
        let subject = certificate.subject();
        if subject.len() > 4096 { return None; }
        let encoded = yasna::construct_der(|writer| writer.write_tagged_der(
            &TaggedDerValue::from_tag_and_bytes(TAG_SEQUENCE, subject.to_vec())));
        yasna::parse_der(&encoded, |reader| {
            let mut common_name = None;
            reader.read_sequence_of(|rdn| rdn.read_set_of(|attribute| attribute.read_sequence(|fields| {
                let oid = fields.next().read_oid()?;
                let value = fields.next().read_tagged_der()?;
                if oid.components().as_slice() == [2, 5, 4, 3] {
                    if common_name.is_some() { return Err(ASN1Error::new(ASN1ErrorKind::Invalid)); }
                    let bytes = yasna::construct_der(|writer| writer.write_tagged_der(&value));
                    common_name = Some(yasna::parse_der(&bytes, |value_reader| match value.tag() {
                        TAG_UTF8STRING => value_reader.read_utf8string(),
                        TAG_PRINTABLESTRING => value_reader.read_printable_string(),
                        _ => Err(ASN1Error::new(ASN1ErrorKind::Invalid)),
                    })?);
                }
                Ok(())
            })))?;
            Ok(common_name)
        }).ok().flatten()
    }

    pub fn close_handle(&self) -> transport::CloseHandle {
        transport::CloseHandle::Tls(self.session.closed.clone())
    }
    pub async fn admit(mut self, binding: &Admission<'_>) -> Result<transport::Session, Error> {
        use ring::digest::{digest, SHA256};
        if self.organization_id != binding.organization_id || self.hub_id != binding.hub_id
            || self.layer != binding.layer || binding.session_id == [0; 16]
            || binding.policy_revision == 0 || binding.expires_at == 0 || binding.port == 0
            || !(1..=4094).contains(&binding.vlan) || binding.source_mac == [0; 6]
            || binding.source_mac[0] & 1 != 0
            || digest(&SHA256, self.client_certificate.as_ref()).as_ref() != binding.certificate_sha256
        { return Err(Error::Unauthorized); }
        let mut bytes = Vec::with_capacity(101 + self.organization_id.len() + self.hub_id.len());
        bytes.extend_from_slice(b"KVA5");
        bytes.extend_from_slice(&5u16.to_be_bytes());
        bytes.push(self.layer);
        bytes.push(self.organization_id.len() as u8);
        bytes.push(self.hub_id.len() as u8);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&binding.session_id);
        bytes.extend_from_slice(&binding.policy_revision.to_be_bytes());
        bytes.extend_from_slice(&binding.expires_at.to_be_bytes());
        bytes.extend_from_slice(&binding.port.to_be_bytes());
        bytes.extend_from_slice(&binding.vlan.to_be_bytes());
        bytes.extend_from_slice(&binding.source_mac);
        bytes.extend_from_slice(&binding.certificate_sha256);
        bytes.extend_from_slice(self.organization_id.as_bytes());
        bytes.extend_from_slice(self.hub_id.as_bytes());
        self.session.write_all(&bytes).await?;
        Ok(transport::Session::tls(self.session))
    }
}

#[derive(Clone)]
pub struct Endpoint { listener: Arc<TlsListeners>, acceptor: AdmissionAcceptors, proxy_protocol_v2: bool, client_authority_sha256: Arc<str> }
impl Endpoint {
    /// Client CA and a time-valid CRL are mandatory; no anonymous or password fallback.
    pub async fn bind(address: SocketAddr, certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>, crl: CertificateRevocationListDer<'static>) -> Result<Self, Error> {
        Self::bind_listeners(&[address], certificate, ca, crl).await
    }
    pub async fn bind_listeners(addresses: &[SocketAddr], certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>, crl: CertificateRevocationListDer<'static>) -> Result<Self, Error> {
        Self::bind_data_listeners(addresses, &[], certificate, ca, crl).await
    }

    pub async fn bind_data_listeners(addresses: &[SocketAddr], wss_addresses: &[SocketAddr],
        certificate: Arc<rustls::sign::CertifiedKey>, ca: CertificateDer<'static>,
        crl: CertificateRevocationListDer<'static>) -> Result<Self, Error> {
        let client_authority_sha256: Arc<str> = ring::digest::digest(&ring::digest::SHA256, ca.as_ref())
            .as_ref().iter().map(|byte| format!("{byte:02x}")).collect::<String>().into();
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(crate::roots(ca)?))
            .with_crls([crl]).enforce_revocation_expiration().build().map_err(|_| Error::TlsConfiguration)?;
        let mut config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certificate)));
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let listener = TlsListeners::bind(addresses, wss_addresses).await?;
        Ok(Self { listener: Arc::new(listener), acceptor: AdmissionAcceptors::new(config, ALPN), proxy_protocol_v2: false, client_authority_sha256 })
    }
    pub fn with_proxy_protocol_v2(mut self, enabled: bool) -> Self { self.proxy_protocol_v2 = enabled; self }
    pub fn local_addr(&self) -> Result<SocketAddr, Error> { self.listener.local_addr() }
    pub fn local_addrs(&self) -> Result<Vec<SocketAddr>, Error> { self.listener.local_addrs() }
    pub fn listening_sockets(&self) -> Arc<TlsListeners> { self.listener.clone() }
    pub fn authority_sha256(&self) -> &str { &self.client_authority_sha256 }
    pub async fn accept(&self, allowed_peers: &[IpAddr]) -> Result<Request, Error> {
        if self.proxy_protocol_v2 && allowed_peers.is_empty() { return Err(Error::Unauthorized); }
        let (mut tcp, peer, wss_data) = self.listener.accept().await?;
        if !allowed_peers.is_empty() && !allowed_peers.contains(&peer.ip()) { return Err(Error::Unauthorized); }
        let proxy_metadata = if self.proxy_protocol_v2 { Some(crate::proxy_protocol_v2::read(&mut tcp).await?) } else { None };
        tcp.set_nodelay(true).map_err(|_| Error::Transport)?;
        let listener_port = tcp.local_addr().map_err(|_| Error::Transport)?.port();
        let (mut session, client_certificate) = self.acceptor.accept(tcp, wss_data).await?;
        let client_certificate = client_certificate.ok_or(Error::Unauthorized)?;
        let mut header = [0; 9];
        session.read_exact(&mut header).await?;
        let org_len = header[7] as usize; let hub_len = header[8] as usize; let layer = header[6];
        if &header[..4] != b"KVP5" || u16::from_be_bytes([header[4], header[5]]) != 5
            || !matches!(layer, 2 | 3) || !(1..=64).contains(&org_len) || !(1..=64).contains(&hub_len)
        { return Err(Error::Protocol); }
        let mut nonce = [0; 16]; session.read_exact(&mut nonce).await?;
        if nonce == [0; 16] { return Err(Error::Protocol); }
        let mut org = vec![0; org_len]; let mut hub = vec![0; hub_len];
        session.read_exact(&mut org).await?; session.read_exact(&mut hub).await?;
        let organization_id = String::from_utf8(org).map_err(|_| Error::Protocol)?;
        let hub_id = String::from_utf8(hub).map_err(|_| Error::Protocol)?;
        crate::validate_id(&organization_id)?; crate::validate_id(&hub_id)?;
        Ok(Request { organization_id, hub_id, layer, nonce, client_certificate, proxy_metadata, listener_port, session,
            client_authority_sha256: self.client_authority_sha256.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
        ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SerialNumber};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn certificate_tls_loopback_binds_request_nonce_mode_and_certificate() {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        let ca = params.self_signed(&ca_key).unwrap();
        let issue = |name: &str, usage| {
            let key = KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
            p.extended_key_usages = vec![usage];
            (p.signed_by(&key, &ca, &ca_key).unwrap().der().clone(), key.serialize_der())
        };
        let (server_cert, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
        let crl = CertificateRevocationListParams { this_update: date_time_ymd(2020, 1, 1), next_update: date_time_ymd(2040, 1, 1),
            crl_number: SerialNumber::from(1), issuing_distribution_point: None, revoked_certs: vec![], key_identifier_method: KeyIdMethod::Sha256 }
            .signed_by(&ca, &ca_key).unwrap();
        let key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key))).unwrap();
        let identity = Arc::new(rustls::sign::CertifiedKey::new(vec![server_cert], key));
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let extra = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        let wss = extra.local_addr().unwrap();
        drop((reservation, extra));
        let endpoint = Endpoint::bind_data_listeners(&[address, wss], &[wss], identity, ca.der().clone(),
            CertificateRevocationListDer::from(crl.der().to_vec())).await.unwrap();
        assert!(matches!(endpoint.clone().with_proxy_protocol_v2(true).accept(&[]).await, Err(Error::Unauthorized)));
        let rejected_endpoint = endpoint.clone().with_proxy_protocol_v2(true);
        let rejected = tokio::spawn(async move { rejected_endpoint.accept(&["127.0.0.2".parse().unwrap()]).await });
        let _tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        assert!(matches!(rejected.await.unwrap(), Err(Error::Unauthorized)));
        let mut roots = rustls::RootCertStore::empty(); roots.add(ca.der().clone()).unwrap();
        let mut anonymous = rustls::ClientConfig::builder().with_root_certificates(roots.clone()).with_no_client_auth();
        anonymous.alpn_protocols = vec![ALPN.to_vec()];
        let mut client = rustls::ClientConfig::builder().with_root_certificates(roots)
            .with_client_auth_cert(vec![client_cert.clone()], PrivatePkcs8KeyDer::from(client_key).into()).unwrap();
        client.alpn_protocols = vec![ALPN.to_vec()];
        let mut websocket = client.clone();
        websocket.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));
        let hash: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, client_cert.as_ref()).as_ref().try_into().unwrap();
        let server_endpoint = endpoint.clone().with_proxy_protocol_v2(true);
        let metrics = Arc::new(transport::Metrics::default());
        let server_metrics = metrics.clone();
        let server = tokio::spawn(async move {
            let request = server_endpoint.accept(&["127.0.0.1".parse().unwrap()]).await.unwrap();
            assert_eq!(request.proxy_metadata.unwrap().source, "127.0.0.2:1234".parse().unwrap());
            assert_eq!(request.layer, 2); assert_eq!(request.nonce, [7; 16]);
            assert_eq!(request.client_certificate, client_cert);
            let binding = Admission { session_id: [8; 16], policy_revision: 3, expires_at: 100, port: 4, vlan: 5,
                source_mac: [2, 0, 0, 0, 0, 1], certificate_sha256: hash, organization_id: "org", hub_id: "hub", layer: 2 };
            let mut session = request.admit(&binding).await.unwrap();
            session.set_metrics(server_metrics);
            let (mut sender, mut receiver) = session.split();
            assert_eq!(receiver.receive_frame().await.unwrap(), vec![3; 14]);
            sender.send_frame(&[4; 14]).await.unwrap();
        });
        let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        tcp.write_all(b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x02\x7f\0\0\x01\x04\xd2\x01\xbb").await.unwrap();
        let mut stream = client.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
        let mut request = b"KVP5\0\x05\x02\x03\x03".to_vec(); request.extend_from_slice(&[7; 16]); request.extend_from_slice(b"orghub");
        stream.write_all(&request).await.unwrap();
        let mut reply = [0; 107]; stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], b"KVA5"); assert_eq!(reply[6], 2); assert_eq!(&reply[9..25], &[7; 16]);
        assert_eq!(&reply[69..101], &hash); assert_eq!(&reply[101..], b"orghub");
        stream.write_all(&[0, 14]).await.unwrap(); stream.write_all(&[3; 14]).await.unwrap();
        let mut framed = [0; 16]; stream.read_exact(&mut framed).await.unwrap();
        assert_eq!(&framed[..2], &[0, 14]); assert_eq!(&framed[2..], &[4; 14]);
        server.await.unwrap();
        assert_eq!(metrics.snapshot(), [1, 1, 14, 14]);
        // Exercise the actual TLS stream for each binding mismatch and two
        // fresh connections. A successful TLS handshake alone is not admission.
        for (case, accepted) in [(0, true), (1, false), (2, false), (3, false), (4, false), (5, true)] {
            let endpoint = endpoint.clone();
            let server = tokio::spawn(async move {
                let request = endpoint.accept(&[]).await.unwrap();
                let mut binding = Admission { session_id: [8; 16], policy_revision: 3, expires_at: 100,
                    port: 4, vlan: 5, source_mac: [2, 0, 0, 0, 0, 1], certificate_sha256: hash,
                    organization_id: "org", hub_id: "hub", layer: 2 };
                match case {
                    1 => binding.organization_id = "other",
                    2 => binding.hub_id = "other",
                    3 => binding.layer = 3,
                    4 => binding.certificate_sha256 = [1; 32],
                    _ => (),
                }
                assert_eq!(request.admit(&binding).await.is_ok(), accepted);
            });
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut stream = client.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
            let mut request = b"KVP5\0\x05\x02\x03\x03".to_vec();
            request.extend_from_slice(&[case + 10; 16]);
            request.extend_from_slice(b"orghub");
            stream.write_all(&request).await.unwrap();
            let mut reply = [0; 107];
            let received = stream.read_exact(&mut reply).await.is_ok();
            assert_eq!(received, accepted);
            if accepted { assert_eq!(&reply[..4], b"KVA5"); }
            server.await.unwrap();
        }
        // The extra WSS socket requires the same mTLS proof. Exercise both
        // a rejected anonymous peer and a certificate-bound L3 admission.
        let wss_endpoint = endpoint.clone();
        let peer = tokio::spawn(async move {
            assert!(wss_endpoint.accept(&[]).await.is_err());
            let request = wss_endpoint.accept(&[]).await.unwrap();
            assert_eq!(request.listener_port, wss.port());
            assert_eq!(request.transport(), "wss_data");
            let binding = Admission { session_id: [11; 16], policy_revision: 4, expires_at: 100,
                port: 4, vlan: 5, source_mac: [2,0,0,0,0,1], certificate_sha256: hash,
                organization_id: "org", hub_id: "hub", layer: 3 };
            let admitted = request.admit(&binding).await.unwrap();
            assert_eq!(admitted.kind(), transport::TransportKind::WssData);
            let (mut out, mut input) = admitted.split();
            let frame = input.receive_frame().await.unwrap();
            out.send_frame(&frame).await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            use futures_util::{SinkExt, StreamExt};
            use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
            let mut denied = anonymous.clone();
            denied.alpn_protocols = vec![b"http/1.1".to_vec()];
            let open = |config| async move {
                tokio_rustls::TlsConnector::from(Arc::new(config))
                    .connect(ServerName::try_from("localhost").unwrap(), tokio::net::TcpStream::connect(wss).await.unwrap()).await
            };
            if let Ok(mut rejected) = open(denied).await {
                assert!(rejected.read_exact(&mut [0u8; 1]).await.is_err());
            }
            let tls = open(websocket).await.unwrap();
            let mut req = format!("wss://localhost:{}/kermaria/data/v1", wss.port()).into_client_request().unwrap();
            req.headers_mut().insert("Sec-WebSocket-Protocol", "kermaria-data-v1".parse().unwrap());
            let (mut socket, _) = tokio_tungstenite::client_async(req, tls).await.unwrap();
            let mut wire = b"KVP5\0\x05\x03\x03\x03".to_vec();
            wire.extend_from_slice(&[42;16]);
            wire.extend_from_slice(b"orghub");
            socket.send(Message::Binary(wire.into())).await.unwrap();
            let Some(Ok(Message::Binary(reply))) = socket.next().await else { panic!("no WSS admission") };
            assert_eq!(&reply[..4], b"KVA5");
            assert_eq!(reply[6], 3);
            assert_eq!(&reply[9..25], &[42;16]);
            assert_eq!(&reply[69..101], &hash);
            let mut frame = vec![0x46;62];
            frame[..2].copy_from_slice(&60u16.to_be_bytes());
            socket.send(Message::Binary(frame.clone().into())).await.unwrap();
            let mut echoed = Vec::new();
            while echoed.len() < frame.len() {
                let Some(Ok(Message::Binary(bytes))) = socket.next().await else { panic!("no WSS echo") };
                echoed.extend_from_slice(&bytes);
            }
            assert_eq!(echoed, frame);
            peer.await.unwrap();
        }).await.unwrap();

        let server = tokio::spawn(async move { endpoint.accept(&[]).await.is_err() });
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let result = tokio_rustls::TlsConnector::from(Arc::new(anonymous))
            .connect(ServerName::try_from("localhost").unwrap(), tcp).await;
        drop(result);
        assert!(tokio::time::timeout(std::time::Duration::from_secs(5), server).await.unwrap().unwrap());
    }
}
