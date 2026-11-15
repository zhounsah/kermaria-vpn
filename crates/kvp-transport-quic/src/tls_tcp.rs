//! TLS 1.3/TCP, mTLS et enveloppes KVP2/KVP3 identiques à QUIC. Aucun accès NIC.
use crate::{transport, AdmissionRequest, Error, Grant};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
};
pub trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}
pub type Stream = Box<dyn Io>;
type RawStream = tokio_rustls::TlsStream<TcpStream>;
pub struct TlsSession {
    pub(crate) stream: Stream,
    pub(crate) closed: tokio::sync::watch::Sender<bool>,
    pub(crate) wss_data: bool,
}
impl TlsSession {
    pub(crate) fn new(stream: impl Io + 'static) -> Self {
        Self {
            stream: Box::new(stream),
            closed: tokio::sync::watch::channel(false).0,
            wss_data: false,
        }
    }
    pub(crate) async fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        tokio::time::timeout(crate::DEADLINE, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)
    }
    pub(crate) async fn read_exact(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        tokio::time::timeout(crate::DEADLINE, self.stream.read_exact(bytes))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)?;
        Ok(())
    }
}
#[derive(Clone)]
pub struct Endpoint {
    pub listener: Arc<TcpListener>,
    acceptor: tokio_rustls::TlsAcceptor,
    active: bool,
    wss_data: bool,
    #[cfg(windows)]
    crl_inputs: Option<Arc<WindowsCrlInputs>>,
}
#[cfg(windows)]
struct WindowsCrlInputs {
    root: CertificateDer<'static>,
    base: CertificateRevocationListDer<'static>,
    delta: Option<CertificateRevocationListDer<'static>>,
}
impl Endpoint {
    pub async fn bind(
        address: SocketAddr,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        ca: CertificateDer<'static>,
        crl: Option<CertificateRevocationListDer<'static>>,
        active: bool,
    ) -> Result<Self, Error> {
        Self::bind_certified(
            address,
            crate::server_identity::from_pkcs8(chain, key)?,
            ca,
            crl,
            active,
        )
        .await
    }
    pub async fn bind_certified(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>,
        crl: Option<CertificateRevocationListDer<'static>>,
        active: bool,
    ) -> Result<Self, Error> {
        Self::bind_protocol(address, certificate, ca, crl, None, active, false, false).await
    }

    /// Windows KVP3 in an isolated laboratory. This changes the wire ALPN,
    /// never the permitted addresses or the requirement for a fresh client CRL.
    pub async fn bind_certified_windows_lab(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>,
        crl: CertificateRevocationListDer<'static>,
    ) -> Result<Self, Error> {
        Self::bind_protocol(
            address,
            certificate,
            ca,
            Some(crl),
            None,
            false,
            true,
            false,
        )
        .await
    }

    /// Explicit base and delta for Windows active KVP3 or isolated Windows lab KVP3.
    pub async fn bind_certified_with_crls(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>,
        base: CertificateRevocationListDer<'static>,
        delta: Option<CertificateRevocationListDer<'static>>,
        active: bool,
    ) -> Result<Self, Error> {
        Self::bind_protocol(
            address,
            certificate,
            ca,
            Some(base),
            delta,
            active,
            !active,
            false,
        )
        .await
    }

    /// Opt-in data WebSocket over HTTP/1.1, with the same TLS/CRL and KVP3 gates.
    pub async fn bind_wss_certified_with_crls(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>,
        base: CertificateRevocationListDer<'static>,
        delta: Option<CertificateRevocationListDer<'static>>,
        active: bool,
    ) -> Result<Self, Error> {
        Self::bind_protocol(
            address,
            certificate,
            ca,
            Some(base),
            delta,
            active,
            !active,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn bind_protocol(
        address: SocketAddr,
        certificate: Arc<rustls::sign::CertifiedKey>,
        ca: CertificateDer<'static>,
        crl: Option<CertificateRevocationListDer<'static>>,
        delta: Option<CertificateRevocationListDer<'static>>,
        active: bool,
        windows_lab: bool,
        wss_data: bool,
    ) -> Result<Self, Error> {
        if address.port() == 0
            || !(address.ip().is_loopback()
                || crate::is_isolated_lab_ip(address.ip())
                || (active && crate::is_active_candidate_ip(address.ip())))
        {
            return Err(Error::LabAddressDenied);
        }
        #[cfg(windows)]
        let crl_inputs = crl.as_ref().map(|base| {
            Arc::new(WindowsCrlInputs {
                root: ca.clone(),
                base: base.clone(),
                delta: delta.clone(),
            })
        });
        // WebPKI verifies the base. CryptoAPI separately verifies and binds delta.
        #[cfg(not(windows))]
        if delta.is_some() {
            return Err(Error::TlsConfiguration);
        }
        let mut verifier =
            rustls::server::WebPkiClientVerifier::builder(Arc::new(crate::roots(ca)?));
        if (active || windows_lab) && crl.is_none() {
            return Err(Error::TlsConfiguration);
        }
        if let Some(crl) = crl {
            verifier = verifier.with_crls([crl]).enforce_revocation_expiration();
        }
        let verifier = verifier.build().map_err(|_| Error::TlsConfiguration)?;
        let mut tls =
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certificate)));
        tls.alpn_protocols = if wss_data {
            vec![b"http/1.1".to_vec()]
        } else if active || windows_lab {
            vec![crate::ALPN_ACTIVE_V3.to_vec()]
        } else {
            vec![crate::ALPN_V3.to_vec(), crate::ALPN.to_vec()]
        };
        tls.max_early_data_size = 0;
        tls.send_tls13_tickets = 0;
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        let listener = TcpListener::bind(address)
            .await
            .map_err(|error| Error::Bind(format!("tls_tcp {address}: {error}")))?;
        Ok(Self {
            listener: Arc::new(listener),
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
            active: active || windows_lab,
            wss_data,
            #[cfg(windows)]
            crl_inputs,
        })
    }
    pub async fn accept(
        &self,
        grants: &[Grant],
        peers: Option<&[std::net::IpAddr]>,
    ) -> Result<transport::AuthenticatedSession, Error> {
        let (tcp, remote) = self.listener.accept().await.map_err(|_| Error::Transport)?;
        if peers.is_some_and(|p| !p.contains(&remote.ip()))
            || (peers.is_none() && !remote.ip().is_loopback())
        {
            return Err(Error::LabAddressDenied);
        }
        tcp.set_nodelay(true).map_err(|_| Error::Transport)?;
        let tls = tokio::time::timeout(crate::DEADLINE, self.acceptor.accept(tcp))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)?;
        let connection = tls.get_ref().1;
        if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(Error::Protocol);
        }
        let alpn = connection.alpn_protocol().ok_or(Error::Protocol)?;
        let v3 = if self.wss_data {
            if alpn != b"http/1.1" {
                return Err(Error::Protocol);
            }
            true
        } else {
            alpn == if self.active {
                crate::ALPN_ACTIVE_V3
            } else {
                crate::ALPN_V3
            }
        };
        if !v3 && (self.active || alpn != crate::ALPN) {
            return Err(Error::Protocol);
        }
        let leaf = connection
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(Error::Unauthorized)?
            .clone();
        #[cfg(windows)]
        if self.active {
            self.verify_windows_peer(leaf.clone()).await?;
        }
        let mut session = if self.wss_data {
            TlsSession::new(crate::wss_data::upgrade(RawStream::Server(tls)).await?)
        } else {
            TlsSession::new(RawStream::Server(tls))
        };
        session.wss_data = self.wss_data;
        let mut h = [0; 8];
        session.read_exact(&mut h).await?;
        if &h[..4] != if v3 { b"KVP3" } else { b"KVP2" }
            || u16::from_be_bytes([h[4], h[5]]) != if v3 { 3 } else { 2 }
            || h[6] == 0
            || h[6] > 64
            || h[7] == 0
            || h[7] > 64
        {
            return Err(Error::Protocol);
        }
        let admission = if v3 {
            let mut nonce = [0; 16];
            session.read_exact(&mut nonce).await?;
            if nonce == [0; 16] {
                return Err(Error::Protocol);
            }
            AdmissionRequest::V3 { nonce }
        } else {
            AdmissionRequest::V2
        };
        let mut org = vec![0; h[6] as usize];
        let mut hub = vec![0; h[7] as usize];
        session.read_exact(&mut org).await?;
        session.read_exact(&mut hub).await?;
        let organization_id = String::from_utf8(org).map_err(|_| Error::Protocol)?;
        let hub_id = String::from_utf8(hub).map_err(|_| Error::Protocol)?;
        crate::validate_id(&organization_id)?;
        crate::validate_id(&hub_id)?;
        if !grants.iter().any(|g| {
            g.certificate == leaf && g.organization_id == organization_id && g.hub_id == hub_id
        }) {
            return Err(Error::Unauthorized);
        }
        if !v3 {
            session.write_all(&[1]).await?;
        }
        Ok(transport::AuthenticatedSession {
            organization_id,
            hub_id,
            certificate: leaf,
            admission,
            session: transport::Session::tls(session),
        })
    }

    #[cfg(windows)]
    async fn verify_windows_peer(&self, leaf: CertificateDer<'static>) -> Result<(), Error> {
        use std::{sync::OnceLock, time::Duration};
        // A timed-out native call cannot be cancelled. Its permit stays held until it
        // actually returns, bounding detached calls across all Endpoint instances.
        static PERMITS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
        let permits = PERMITS
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
            .clone();
        let inputs = self.crl_inputs.clone().ok_or(Error::Unauthorized)?;
        tokio::time::timeout(Duration::from_secs(3), async move {
            let permit = permits
                .acquire_owned()
                .await
                .map_err(|_| Error::Unauthorized)?;
            let job = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::windows_chain::probe_exclusive_crls(
                    leaf.as_ref(),
                    inputs.root.as_ref(),
                    inputs.base.as_ref(),
                    inputs.delta.as_ref().map(|d| d.as_ref()),
                )
                .accepted
            });
            if job.await.map_err(|_| Error::Unauthorized)? {
                Ok(())
            } else {
                Err(Error::Unauthorized)
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}
#[allow(clippy::too_many_arguments)]
pub async fn connect(
    local: SocketAddr,
    address: SocketAddr,
    name: &str,
    ca: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    organization: &str,
    hub: &str,
) -> Result<transport::Session, Error> {
    if local.port() != 0
        || !(address.ip().is_loopback() && local.ip().is_loopback()
            || crate::is_isolated_lab_ip(address.ip()) && crate::is_isolated_lab_ip(local.ip()))
    {
        return Err(Error::LabAddressDenied);
    }
    crate::validate_id(organization)?;
    crate::validate_id(hub)?;
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(crate::roots(ca)?)
            .with_client_auth_cert(chain, key)
            .map_err(|_| Error::TlsConfiguration)?;
    config.alpn_protocols = vec![crate::ALPN.to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|_| Error::Transport)?;
    socket.bind(local).map_err(|_| Error::Transport)?;
    let tcp = tokio::time::timeout(crate::DEADLINE, socket.connect(address))
        .await
        .map_err(|_| Error::Connectivity)?
        .map_err(|_| Error::Connectivity)?;
    tcp.set_nodelay(true).map_err(|_| Error::Transport)?;
    let name = ServerName::try_from(name.to_owned()).map_err(|_| Error::TlsConfiguration)?;
    let tls = tokio::time::timeout(
        crate::DEADLINE,
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|_| Error::Transport)?;
    if tls.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || tls.get_ref().1.alpn_protocol() != Some(crate::ALPN)
    {
        return Err(Error::Protocol);
    }
    let mut session = TlsSession::new(RawStream::Client(tls));
    let mut header = b"KVP2\0\x02".to_vec();
    header.extend_from_slice(&[organization.len() as u8, hub.len() as u8]);
    header.extend_from_slice(organization.as_bytes());
    header.extend_from_slice(hub.as_bytes());
    session.write_all(&header).await?;
    let mut accepted = [0];
    session.read_exact(&mut accepted).await?;
    if accepted != [1] {
        return Err(Error::Unauthorized);
    }
    Ok(transport::Session::tls(session))
}
