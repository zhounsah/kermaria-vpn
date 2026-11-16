//! Explicit commercial TLS 1.3 directory-authentication transport. Policy and
//! the directory broker, not this module, decide whether a session is admitted.
use crate::{tls_tcp::TlsSession, transport, Error};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::net::TcpListener;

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
    pub organization_id: String,
    pub hub_id: String,
    pub username: String,
    pub password: Password,
    pub layer: u8,
    pub nonce: [u8; 16],
    pub client_certificate: Option<CertificateDer<'static>>,
    session: TlsSession,
}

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
    pub fn close_handle(&self) -> transport::CloseHandle {
        transport::CloseHandle::Tls(self.session.closed.clone())
    }
    /// Call only after the broker and verified signed policy have both allowed
    /// the exact subject, hub and requested layer. An error closes the session.
    pub async fn admit(mut self, binding: &Admission<'_>) -> Result<transport::Session, Error> {
        if self.organization_id != binding.organization_id
            || self.hub_id != binding.hub_id
            || self.layer != binding.layer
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
        self.session.write_all(&bytes).await?;
        Ok(transport::Session::tls(self.session))
    }
}

#[derive(Clone)]
pub struct Endpoint {
    listener: Arc<TcpListener>,
    acceptor: tokio_rustls::TlsAcceptor,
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
        if address.port() == 0 {
            return Err(Error::TlsConfiguration);
        }
        let builder =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
        let builder = if let Some((ca, crl)) = client_pki {
            let verifier =
                rustls::server::WebPkiClientVerifier::builder(Arc::new(crate::roots(ca)?))
                    .with_crls([crl])
                    .enforce_revocation_expiration()
                    .build()
                    .map_err(|_| Error::TlsConfiguration)?;
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let mut config =
            builder.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certificate)));
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| Error::Bind(format!("tls_tcp {address}: {e}")))?;
        Ok(Self {
            listener: Arc::new(listener),
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        })
    }
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.listener.local_addr().map_err(|_| Error::Transport)
    }
    /// `allowed_peers` empty means any address, never an authentication bypass.
    pub async fn accept(&self, allowed_peers: &[IpAddr]) -> Result<DirectoryRequest, Error> {
        let (tcp, peer) = self.listener.accept().await.map_err(|_| Error::Transport)?;
        if !allowed_peers.is_empty() && !allowed_peers.contains(&peer.ip()) {
            return Err(Error::Unauthorized);
        }
        tcp.set_nodelay(true).map_err(|_| Error::Transport)?;
        let tls = tokio::time::timeout(crate::DEADLINE, self.acceptor.accept(tcp))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)?;
        let connection = tls.get_ref().1;
        if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
            || connection.alpn_protocol() != Some(ALPN)
        {
            return Err(Error::Protocol);
        }
        let client_certificate = connection
            .peer_certificates()
            .and_then(|v| v.first())
            .cloned();
        let mut session = TlsSession::new(tokio_rustls::TlsStream::Server(tls));
        let mut header = [0u8; 13];
        session.read_exact(&mut header).await?;
        let org_len = header[7] as usize;
        let hub_len = header[8] as usize;
        let username_len = u16::from_be_bytes([header[9], header[10]]) as usize;
        let password_len = u16::from_be_bytes([header[11], header[12]]) as usize;
        let layer = header[6];
        if &header[..4] != b"KVP4"
            || u16::from_be_bytes([header[4], header[5]]) != 4
            || !matches!(layer, 2 | 3)
            || !(1..=64).contains(&org_len)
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
        let organization_id = String::from_utf8(org).map_err(|_| Error::Protocol)?;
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
            organization_id,
            hub_id,
            username,
            password,
            layer,
            nonce,
            client_certificate,
            session,
        })
    }
}
