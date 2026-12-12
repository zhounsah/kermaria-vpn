//! Explicit commercial TLS 1.3 directory-authentication transport. Policy and
//! the directory broker, not this module, decide whether a session is admitted.
use crate::{tls_tcp::TlsSession, transport, Error};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use crate::tls_listeners::{AdmissionAcceptors, TlsListeners};

pub const ALPN: &[u8] = b"kermaria/4";

pub struct Password(Vec<u8>);
impl Password {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Password {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

pub struct DirectoryRequest {
    /// Addresses asserted by the trusted TCP proxy, for metadata only.
    pub proxy_metadata: Option<crate::proxy_protocol_v2::Metadata>,
    pub organization_id: String,
    pub hub_id: String,
    pub username: String,
    pub password: Password,
    pub layer: u8,
    /// Opt-in to a signed L3 grant immediately after the KVA4 response.
    pub request_network_grant: bool,
    pub nonce: [u8; 16],
    pub client_certificate: Option<CertificateDer<'static>>,
    pub listener_port: u16,
    session: TlsSession,
}

pub const MAX_NETWORK_GRANT_ENVELOPE: usize = 8192;

pub struct Admission<'a> {
    pub session_id: [u8; 16],
    pub policy_revision: u64,
    pub expires_at: u64,
    pub port: u32,
    pub vlan: u16,
    pub source_mac: [u8; 6],
    pub subject_hash: [u8; 32],
    pub organization_id: &'a str,
    pub hub_id: &'a str,
    pub layer: u8,
}

impl DirectoryRequest {
    pub fn transport(&self) -> &'static str {
        if self.session.wss_data { "wss_data" } else { "tls_tcp" }
    }
    pub fn close_handle(&self) -> transport::CloseHandle {
        transport::CloseHandle::Tls(self.session.closed.clone())
    }
    /// Call only after the broker and verified signed policy have both allowed
    /// the exact subject, hub and requested layer. An error closes the session.
    pub async fn admit(self, binding: &Admission<'_>) -> Result<transport::Session, Error> {
        self.admit_with_network_grant(binding, None).await
    }

    /// The caller obtains the envelope from the configured grant authority
    /// after establishing the same generation and active policy as `binding`.
    pub async fn admit_with_network_grant(mut self, binding: &Admission<'_>, grant: Option<&[u8]>) -> Result<transport::Session, Error> {
        if self.organization_id != binding.organization_id
            || self.hub_id != binding.hub_id
            || self.layer != binding.layer
            || self.request_network_grant != grant.is_some()
            || grant.is_some_and(|body| body.is_empty() || body.len() > MAX_NETWORK_GRANT_ENVELOPE)
            || binding.session_id == [0; 16]
            || binding.subject_hash == [0; 32]
            || binding.policy_revision == 0
            || binding.expires_at == 0
            || binding.port == 0
            || !(1..=4094).contains(&binding.vlan)
            || binding.source_mac == [0; 6]
            || binding.source_mac[0] & 1 != 0
        {
            return Err(Error::Unauthorized);
        }
        let mut bytes = Vec::with_capacity(128 + self.organization_id.len() + self.hub_id.len());
        bytes.extend_from_slice(b"KVA4");
        bytes.extend_from_slice(&4u16.to_be_bytes());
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
        bytes.extend_from_slice(&binding.subject_hash);
        bytes.extend_from_slice(self.organization_id.as_bytes());
        bytes.extend_from_slice(self.hub_id.as_bytes());
        if let Some(grant) = grant {
            bytes.extend_from_slice(&(grant.len() as u32).to_be_bytes());
            bytes.extend_from_slice(grant);
        }
        self.session.write_all(&bytes).await?;
        Ok(transport::Session::tls(self.session))
    }
}

#[derive(Clone)]
pub struct Endpoint {
    listener: Arc<TlsListeners>,
    acceptor: AdmissionAcceptors,
    proxy_protocol_v2: bool,
}
impl Endpoint {
    /// Configuring PKI requires a client certificate and a fresh CRL, in
    /// addition to directory authentication. None selects directory-only mode.
    pub async fn bind(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        client_pki: Option<(
            CertificateDer<'static>,
            CertificateRevocationListDer<'static>,
        )>,
    ) -> Result<Self, Error> {
        Self::bind_with_optional_client_certificate(address, certificate, client_pki, false).await
    }

    /// Request and validate a certificate when offered, while allowing password-only
    /// accounts to complete TLS without a client certificate.
    pub async fn bind_with_optional_client_certificate(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        client_pki: Option<(CertificateDer<'static>, CertificateRevocationListDer<'static>)>,
        optional: bool,
    ) -> Result<Self, Error> {
        Self::bind_listeners(&[address], certificate, client_pki, optional).await
    }

    pub async fn bind_listeners(
        addresses: &[SocketAddr],
        certificate: Arc<rustls::sign::CertifiedKey>,
        client_pki: Option<(CertificateDer<'static>, CertificateRevocationListDer<'static>)>,
        optional: bool,
    ) -> Result<Self, Error> {
        Self::bind_data_listeners(addresses, &[], certificate, client_pki, optional).await
    }

    pub async fn bind_data_listeners(
        addresses: &[SocketAddr],
        wss_addresses: &[SocketAddr],
        certificate: Arc<rustls::sign::CertifiedKey>,
        client_pki: Option<(CertificateDer<'static>, CertificateRevocationListDer<'static>)>,
        optional: bool,
    ) -> Result<Self, Error> {
        if optional && client_pki.is_none() {
            return Err(Error::TlsConfiguration);
        }
        let builder =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
        let builder = if let Some((ca, crl)) = client_pki {
            let verifier =
                rustls::server::WebPkiClientVerifier::builder(Arc::new(crate::roots(ca)?))
                    .with_crls([crl])
                    .enforce_revocation_expiration();
            let verifier = if optional { verifier.allow_unauthenticated() } else { verifier }
                    .build()
                    .map_err(|_| Error::TlsConfiguration)?;
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let mut config =
            builder.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certificate)));
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let listener = TlsListeners::bind(addresses, wss_addresses).await?;
        Ok(Self {
            listener: Arc::new(listener),
            acceptor: AdmissionAcceptors::new(config, ALPN),
            proxy_protocol_v2: false,
        })
    }
    pub fn with_proxy_protocol_v2(mut self, enabled: bool) -> Self {
        self.proxy_protocol_v2 = enabled;
        self
    }
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.listener.local_addr()
    }
    pub fn local_addrs(&self) -> Result<Vec<SocketAddr>, Error> { self.listener.local_addrs() }
    pub fn listening_sockets(&self) -> Arc<TlsListeners> { self.listener.clone() }
    /// `allowed_peers` empty means any address, never an authentication bypass.
    pub async fn accept(&self, allowed_peers: &[IpAddr]) -> Result<DirectoryRequest, Error> {
        self.accept_with_organization(allowed_peers, None).await
    }
    /// Allow an omitted organization only for L2 and only with an explicit,
    /// validated server policy scope. Explicit legacy organizations are unchanged.
    pub async fn accept_with_organization(&self, allowed_peers: &[IpAddr], organization: Option<&str>) -> Result<DirectoryRequest, Error> {
        if self.proxy_protocol_v2 && allowed_peers.is_empty() { return Err(Error::Unauthorized); }
        let (mut tcp, peer, wss_data) = self.listener.accept().await?;
        if !allowed_peers.is_empty() && !allowed_peers.contains(&peer.ip()) {
            return Err(Error::Unauthorized);
        }
        let proxy_metadata = if self.proxy_protocol_v2 { Some(crate::proxy_protocol_v2::read(&mut tcp).await?) } else { None };
        tcp.set_nodelay(true).map_err(|_| Error::Transport)?;
        let listener_port = tcp.local_addr().map_err(|_| Error::Transport)?.port();
        let (mut session, client_certificate) = self.acceptor.accept(tcp, wss_data).await?;
        let mut header = [0u8; 13];
        session.read_exact(&mut header).await?;
        let org_len = header[7] as usize;
        let hub_len = header[8] as usize;
        let username_len = u16::from_be_bytes([header[9], header[10]]) as usize;
        let password_len = u16::from_be_bytes([header[11], header[12]]) as usize;
        let request_network_grant = header[6] == 0x83;
        let layer = if request_network_grant { 3 } else { header[6] };
        if &header[..4] != b"KVP4"
            || u16::from_be_bytes([header[4], header[5]]) != 4
            || !matches!(layer, 2 | 3)
            || org_len > 64
            || (org_len == 0 && (layer != 2 || organization.is_none()))
            || !(1..=64).contains(&hub_len)
            || !(1..=512).contains(&username_len)
            || !(1..=1024).contains(&password_len)
        {
            return Err(Error::Protocol);
        }
        let mut nonce = [0; 16];
        session.read_exact(&mut nonce).await?;
        if nonce == [0; 16] {
            return Err(Error::Protocol);
        }
        let mut org = vec![0; org_len];
        let mut hub = vec![0; hub_len];
        let mut username = vec![0; username_len];
        let mut password = Password(vec![0; password_len]);
        session.read_exact(&mut org).await?;
        session.read_exact(&mut hub).await?;
        session.read_exact(&mut username).await?;
        session.read_exact(&mut password.0).await?;
        let organization_id = if org_len == 0 {
            organization.ok_or(Error::Protocol)?.to_owned()
        } else {
            String::from_utf8(org).map_err(|_| Error::Protocol)?
        };
        let hub_id = String::from_utf8(hub).map_err(|_| Error::Protocol)?;
        let username = String::from_utf8(username).map_err(|_| Error::Protocol)?;
        crate::validate_id(&organization_id)?;
        crate::validate_id(&hub_id)?;
        if username.contains('\0')
            || std::str::from_utf8(password.as_bytes()).is_err()
            || password.as_bytes().contains(&0)
        {
            return Err(Error::Protocol);
        }
        Ok(DirectoryRequest {
            proxy_metadata,
            organization_id,
            hub_id,
            username,
            password,
            layer,
            request_network_grant,
            nonce,
            client_certificate,
            listener_port,
            session,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn directory_wire_scoped_organization_and_legacy() {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&key).unwrap();
        let signing = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))).unwrap();
        let identity = Arc::new(rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signing));
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reservation.local_addr().unwrap();
        let additional = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let additional_addr = additional.local_addr().unwrap();
        drop((reservation, additional));
        let endpoint = Endpoint::bind_listeners(&[addr], identity, None, false).await.unwrap();
        assert_eq!(endpoint.local_addrs().unwrap(), [addr]);
        assert!(matches!(endpoint.clone().with_proxy_protocol_v2(true).accept(&[]).await, Err(Error::Unauthorized)));
        let rejected_endpoint = endpoint.clone().with_proxy_protocol_v2(true);
        let rejected = tokio::spawn(async move { rejected_endpoint.accept(&["127.0.0.2".parse().unwrap()]).await });
        let _tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert!(matches!(rejected.await.unwrap(), Err(Error::Unauthorized)));
        for prefix in [b"".as_slice(), b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x02\x7f\0\0\x01\x04\xd2\x01\xbb\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x02\x7f\0\0\x01\x04\xd2\x01\xbb".as_slice()] {
            let endpoint = endpoint.clone().with_proxy_protocol_v2(true);
            let task = tokio::spawn(async move { endpoint.accept(&["127.0.0.1".parse().unwrap()]).await });
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            tcp.write_all(prefix).await.unwrap();
            tcp.shutdown().await.unwrap();
            assert!(task.await.unwrap().is_err());
        }
        let mut roots = rustls::RootCertStore::empty();
        endpoint.listening_sockets().add_bound(tokio::net::TcpListener::bind(additional_addr).await.unwrap());
        assert_eq!(endpoint.local_addrs().unwrap(), [addr, additional_addr]);
        roots.add(cert.der().clone()).unwrap();
        let mut config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        for (index, (org, wire_layer, scope, nonce, accepted, proxy, supply_grant)) in [
            ("", 2, Some("org-a"), [7; 16], true, false, false),
            ("", 2, None, [7; 16], false, false, false),
            ("", 3, Some("org-a"), [7; 16], false, false, false),
            ("", 2, Some("bad org"), [7; 16], false, false, false),
            ("", 2, Some("org-a"), [0; 16], false, false, false),
            ("org-b", 3, Some("org-a"), [7; 16], true, false, false),
            ("org-b", 3, Some("org-a"), [7; 16], true, true, false),
            ("org-b", 0x83, Some("org-a"), [7; 16], true, false, true),
            ("org-b", 0x83, Some("org-a"), [7; 16], true, false, false),
            ("org-b", 0x82, Some("org-a"), [7; 16], false, false, false),
            ("", 0x83, Some("org-a"), [7; 16], false, false, false),
        ].into_iter().enumerate() {
            let request_grant = wire_layer == 0x83;
            let layer = if request_grant { 3 } else { wire_layer };
            const ENVELOPE: &[u8] = b"{\"payload\":\"fixture\",\"signature\":\"fixture\"}";
            let endpoint = endpoint.clone().with_proxy_protocol_v2(proxy);
            let scope = scope.map(str::to_owned);
            let task = tokio::spawn(async move {
                let peers = if proxy { vec!["127.0.0.1".parse().unwrap()] } else { vec![] };
                let request = endpoint.accept_with_organization(&peers, scope.as_deref()).await;
                if !accepted { assert!(request.is_err()); return; }
                let request = request.unwrap();
                assert_eq!(request.proxy_metadata.map(|m| m.source), if proxy { Some("127.0.0.2:1234".parse().unwrap()) } else { None });
                let expected = if org.is_empty() { "org-a" } else { org };
                assert_eq!(request.organization_id, expected);
                assert_eq!(request.hub_id, "hub");
                assert_eq!(request.username, "user");
                assert_eq!(request.password.as_bytes(), b"password");
                assert_eq!(request.nonce, nonce);
                assert_eq!(request.request_network_grant, request_grant);
                let admission = Admission { session_id: [8;16], policy_revision: 1, expires_at: 1, port: 1, vlan: 1,
                    source_mac: [2,0,0,0,0,1], subject_hash: [9;32], organization_id: expected, hub_id: "hub", layer };
                let result = request.admit_with_network_grant(&admission, supply_grant.then_some(ENVELOPE)).await;
                if request_grant && !supply_grant {
                    assert!(matches!(result, Err(Error::Unauthorized)));
                } else {
                    assert!(result.is_ok());
                }
            });
            let address = if index % 2 == 0 { additional_addr } else { addr };
            let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            if proxy { tcp.write_all(b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\x7f\0\0\x02\x7f\0\0\x01\x04\xd2\x01\xbb").await.unwrap(); }
            let mut stream = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
            let mut wire = b"KVP4\0\x04".to_vec();
            wire.extend_from_slice(&[wire_layer, org.len() as u8, 3, 0, 4, 0, 8]);
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(org.as_bytes());
            wire.extend_from_slice(b"hubuserpassword");
            let _ = stream.write_all(&wire).await;
            if accepted && (!request_grant || supply_grant) {
                let mut header = [0u8; 101];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(&header[..4], b"KVA4");
                assert_eq!(header[6], layer);
                assert_eq!(&header[9..25], &nonce);
                let mut names = vec![0; header[7] as usize + header[8] as usize];
                stream.read_exact(&mut names).await.unwrap();
                assert_eq!(names, format!("{}hub", if org.is_empty() { "org-a" } else { org }).as_bytes());
                if request_grant {
                    let size = stream.read_u32().await.unwrap() as usize;
                    assert_eq!(size, ENVELOPE.len());
                    let mut envelope = vec![0; size];
                    stream.read_exact(&mut envelope).await.unwrap();
                    assert_eq!(envelope, ENVELOPE);
                }
            } else if accepted {
                let mut first = [0];
                assert!(matches!(stream.read(&mut first).await, Ok(0) | Err(_)));
            }
            task.await.unwrap();
        }
    }
}
