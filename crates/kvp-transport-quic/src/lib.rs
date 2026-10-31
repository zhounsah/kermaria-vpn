//! LAB_ONLY: liaison QUIC expérimentale sur loopback ou réseau d'essai isolé explicite.
//!
//! L'authentification mutuelle TLS et l'association certificat/organisation/hub sont
//! obligatoires. Ce module n'expose aucune interface vers une carte réseau.
pub mod datagram;

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Connection, Endpoint, RecvStream, SendStream,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    RootCertStore,
};
use thiserror::Error;

const ALPN: &[u8] = b"kermaria-lab/2";
const MAGIC: &[u8; 4] = b"KVP2";
const VERSION: u16 = 2;
const MAX_ID: usize = 64;
const MIN_FRAME: usize = 14;
const MAX_FRAME: usize = 1522;
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum Error {
    #[error("LAB_ONLY : seule la boucle locale est autorisée")]
    NotLoopback,
    #[error("LAB_ONLY : adresse hors du réseau d'essai isolé ou pair non autorisé")]
    LabAddressDenied,
    #[error("LAB_ONLY : MTU déclaré hors de 1280..=1500")]
    LabMtuInvalid,
    #[error("configuration TLS invalide")]
    TlsConfiguration,
    #[error("erreur du transport ou certificat refusé")]
    Transport,
    #[error("délai de connexion ou d'entrée dépassé")]
    Timeout,
    #[error("protocole ou version incompatible")]
    Protocol,
    #[error("association certificat/organisation/hub refusée")]
    Unauthorized,
    #[error("taille de trame invalide")]
    FrameSize,
    #[error("DATAGRAM indisponible ou MTU insuffisant")]
    DatagramUnavailable,
    #[error("quota de réassemblage DATAGRAM atteint")]
    DatagramQuota,
}

/// Une autorisation explicite lie un certificat à une organisation et un hub.
/// Le certificat doit aussi être valide et signé par l'autorité TLS configurée.
#[derive(Clone)]
pub struct Grant {
    pub certificate: CertificateDer<'static>,
    pub organization_id: String,
    pub hub_id: String,
}

/// Une seule session bidirectionnelle, conservant le endpoint client vivant.
pub struct Session {
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    _endpoint: Option<Endpoint>,
}

/// Poignée limitée à la fermeture de la connexion QUIC associée.
#[derive(Clone)]
pub struct SessionCloseHandle(Connection);
impl SessionCloseHandle {
    pub fn close(&self) {
        self.0.close(0u8.into(), b"administrative close");
    }
}

/// Identité et périmètre effectivement validés pendant la négociation TLS.
pub struct AuthenticatedSession {
    pub organization_id: String,
    pub hub_id: String,
    pub certificate: CertificateDer<'static>,
    pub session: Session,
}

/// Moitiés indépendantes : aucune lecture partielle n'est annulée par une écriture.
pub struct FrameSender {
    connection: Connection,
    send: SendStream,
    _endpoint: Option<Endpoint>,
}
pub struct FrameReceiver {
    connection: Connection,
    recv: RecvStream,
    _endpoint: Option<Endpoint>,
}

fn validate_id(id: &str) -> Result<(), Error> {
    if id.is_empty()
        || id.len() > MAX_ID
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::Protocol);
    }
    Ok(())
}

fn check_addr(addr: SocketAddr) -> Result<(), Error> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(Error::NotLoopback)
    }
}

/// 198.18.0.0/15 est réservé aux essais ; cette vérification ne prouve pas
/// l'isolation de l'OS. Le lanceur doit utiliser un namespace/VM sans NIC réelle.
pub fn is_isolated_lab_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19))
}

fn check_lab_addr(addr: SocketAddr) -> Result<(), Error> {
    if is_isolated_lab_ip(addr.ip()) && addr.port() != 0 {
        Ok(())
    } else {
        Err(Error::LabAddressDenied)
    }
}

fn roots(ca: CertificateDer<'static>) -> Result<RootCertStore, Error> {
    let mut roots = RootCertStore::empty();
    roots.add(ca).map_err(|_| Error::TlsConfiguration)?;
    Ok(roots)
}

/// Construit une écoute exclusivement locale. Aucun certificat n'est généré ici.
pub fn server_endpoint(
    addr: SocketAddr,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca: CertificateDer<'static>,
) -> Result<Endpoint, Error> {
    check_addr(addr)?;
    build_server_endpoint(addr, server_chain, server_key, client_ca, None)
}

/// Ouverture explicite sur 198.18.0.0/15, uniquement dans un réseau isolé.
pub fn server_endpoint_isolated_lab(
    addr: SocketAddr,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca: CertificateDer<'static>,
) -> Result<Endpoint, Error> {
    check_lab_addr(addr)?;
    build_server_endpoint(addr, server_chain, server_key, client_ca, None)
}

/// MTU de chemin déclaré par l'opérateur du banc isolé, non détecté automatiquement.
#[derive(Clone, Copy)]
pub struct LabPathMtu(u16);
impl LabPathMtu {
    pub fn new(mtu: u16) -> Result<Self, Error> {
        if !(1280..=1500).contains(&mtu) {
            return Err(Error::LabMtuInvalid);
        }
        Ok(Self(mtu))
    }
    fn udp_payload(self) -> u16 {
        self.0 - 48
    }
}

/// Écoute isolée avec plafond de chemin déclaré ; la découverte PMTU est désactivée.
pub fn server_endpoint_isolated_lab_fixed_mtu(
    addr: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: CertificateDer<'static>,
    mtu: LabPathMtu,
) -> Result<Endpoint, Error> {
    check_lab_addr(addr)?;
    build_server_endpoint(addr, chain, key, ca, Some(mtu))
}

fn configure_lab_mtu(transport: &mut quinn::TransportConfig, mtu: Option<LabPathMtu>) {
    if let Some(mtu) = mtu {
        transport.initial_mtu(mtu.udp_payload());
        transport.mtu_discovery_config(None);
    }
}

fn build_server_endpoint(
    addr: SocketAddr,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca: CertificateDer<'static>,
    lab_mtu: Option<LabPathMtu>,
) -> Result<Endpoint, Error> {
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(client_ca)?))
        .build()
        .map_err(|_| Error::TlsConfiguration)?;
    let mut tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(server_chain, server_key)
        .map_err(|_| Error::TlsConfiguration)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(tls).map_err(|_| Error::TlsConfiguration)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    configure_lab_mtu(&mut transport, lab_mtu);
    transport.max_concurrent_bidi_streams(1u8.into());
    transport.max_concurrent_uni_streams(0u8.into());
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    config.transport_config(Arc::new(transport));
    Endpoint::server(config, addr).map_err(|_| Error::Transport)
}

/// Valide la chaîne TLS, puis l'association certificat/organisation/hub.
pub async fn accept(
    endpoint: &Endpoint,
    grants: &[Grant],
) -> Result<(String, String, Session), Error> {
    let authenticated = accept_with_identity(endpoint, grants).await?;
    Ok((
        authenticated.organization_id,
        authenticated.hub_id,
        authenticated.session,
    ))
}

/// Retourne le certificat feuille authentifié afin de lier le port côté serveur.
pub async fn accept_with_identity(
    endpoint: &Endpoint,
    grants: &[Grant],
) -> Result<AuthenticatedSession, Error> {
    accept_with_identity_allowed(endpoint, grants, None).await
}

/// Refuse toute source non explicitement listée, même avec un certificat valide.
pub async fn accept_with_identity_isolated_lab(
    endpoint: &Endpoint,
    grants: &[Grant],
    allowed_peers: &[IpAddr],
) -> Result<AuthenticatedSession, Error> {
    if allowed_peers.is_empty()
        || allowed_peers.len() > 32
        || !allowed_peers.iter().all(|ip| is_isolated_lab_ip(*ip))
    {
        return Err(Error::LabAddressDenied);
    }
    accept_with_identity_allowed(endpoint, grants, Some(allowed_peers)).await
}

async fn accept_with_identity_allowed(
    endpoint: &Endpoint,
    grants: &[Grant],
    allowed_peers: Option<&[IpAddr]>,
) -> Result<AuthenticatedSession, Error> {
    let incoming = tokio::time::timeout(DEADLINE, endpoint.accept())
        .await
        .map_err(|_| Error::Timeout)?
        .ok_or(Error::Transport)?;
    let connection = tokio::time::timeout(DEADLINE, incoming)
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let remote = connection.remote_address();
    if let Some(peers) = allowed_peers {
        if !is_isolated_lab_ip(remote.ip()) || !peers.contains(&remote.ip()) {
            connection.close(1u8.into(), b"lab peer denied");
            return Err(Error::LabAddressDenied);
        }
    } else {
        check_addr(remote)?;
    }
    let peer = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or(Error::Unauthorized)?;
    let leaf = peer.first().ok_or(Error::Unauthorized)?;
    let (mut send, mut recv) = tokio::time::timeout(DEADLINE, connection.accept_bi())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut header = [0u8; 8];
    read_exact(&mut recv, &mut header).await?;
    if &header[..4] != MAGIC
        || u16::from_be_bytes([header[4], header[5]]) != VERSION
        || header[6] == 0
        || usize::from(header[6]) > MAX_ID
        || header[7] == 0
        || usize::from(header[7]) > MAX_ID
    {
        let _ = tokio::time::timeout(DEADLINE, send.write_all(&[0])).await;
        return Err(Error::Protocol);
    }
    let mut organization = vec![0u8; usize::from(header[6])];
    let mut hub = vec![0u8; usize::from(header[7])];
    read_exact(&mut recv, &mut organization).await?;
    read_exact(&mut recv, &mut hub).await?;
    let organization_id = String::from_utf8(organization).map_err(|_| Error::Protocol)?;
    let hub_id = String::from_utf8(hub).map_err(|_| Error::Protocol)?;
    validate_id(&organization_id)?;
    validate_id(&hub_id)?;
    if !grants.iter().any(|grant| {
        grant.certificate == *leaf
            && grant.organization_id == organization_id
            && grant.hub_id == hub_id
    }) {
        let _ = tokio::time::timeout(DEADLINE, send.write_all(&[0])).await;
        return Err(Error::Unauthorized);
    }
    tokio::time::timeout(DEADLINE, send.write_all(&[1]))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    Ok(AuthenticatedSession {
        organization_id,
        hub_id,
        certificate: leaf.clone(),
        session: Session {
            connection,
            send,
            recv,
            _endpoint: None,
        },
    })
}

/// Connexion de laboratoire avec authentification mutuelle et validation DNS.
pub async fn connect(
    addr: SocketAddr,
    server_name: &str,
    server_ca: CertificateDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    organization_id: &str,
    hub_id: &str,
) -> Result<Session, Error> {
    check_addr(addr)?;
    let local = if addr.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    }
    .parse()
    .map_err(|_| Error::Transport)?;
    connect_from(
        local,
        addr,
        server_name,
        server_ca,
        client_chain,
        client_key,
        organization_id,
        hub_id,
        None,
    )
    .await
}

/// Le TAP LAB_ONLY peut utiliser une paire d'adresses explicites 198.18.0.0/15.
pub struct IsolatedLabAddresses {
    pub local: SocketAddr,
    pub server: SocketAddr,
}

pub async fn connect_isolated_lab(
    addresses: IsolatedLabAddresses,
    server_name: &str,
    server_ca: CertificateDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    organization_id: &str,
    hub_id: &str,
) -> Result<Session, Error> {
    if !is_isolated_lab_ip(addresses.local.ip()) || addresses.local.port() != 0 {
        return Err(Error::LabAddressDenied);
    }
    check_lab_addr(addresses.server)?;
    connect_from(
        addresses.local,
        addresses.server,
        server_name,
        server_ca,
        client_chain,
        client_key,
        organization_id,
        hub_id,
        None,
    )
    .await
}

/// Connexion isolée avec le même MTU de chemin déclaré que l'écoute de laboratoire.
#[allow(clippy::too_many_arguments)]
pub async fn connect_isolated_lab_fixed_mtu(
    addresses: IsolatedLabAddresses,
    server_name: &str,
    server_ca: CertificateDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    organization_id: &str,
    hub_id: &str,
    mtu: LabPathMtu,
) -> Result<Session, Error> {
    if !is_isolated_lab_ip(addresses.local.ip()) || addresses.local.port() != 0 {
        return Err(Error::LabAddressDenied);
    }
    check_lab_addr(addresses.server)?;
    connect_from(
        addresses.local,
        addresses.server,
        server_name,
        server_ca,
        client_chain,
        client_key,
        organization_id,
        hub_id,
        Some(mtu),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_from(
    local: SocketAddr,
    addr: SocketAddr,
    server_name: &str,
    server_ca: CertificateDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
    organization_id: &str,
    hub_id: &str,
    lab_mtu: Option<LabPathMtu>,
) -> Result<Session, Error> {
    validate_id(organization_id)?;
    validate_id(hub_id)?;
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots(server_ca)?)
        .with_client_auth_cert(client_chain, client_key)
        .map_err(|_| Error::TlsConfiguration)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = false;
    let crypto = QuicClientConfig::try_from(tls).map_err(|_| Error::TlsConfiguration)?;
    let mut endpoint = Endpoint::client(local).map_err(|_| Error::Transport)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    configure_lab_mtu(&mut transport, lab_mtu);
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(config);
    let connecting = endpoint
        .connect(addr, server_name)
        .map_err(|_| Error::Transport)?;
    let connection = tokio::time::timeout(DEADLINE, connecting)
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let (mut send, mut recv) = tokio::time::timeout(DEADLINE, connection.open_bi())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut header = Vec::with_capacity(8 + organization_id.len() + hub_id.len());
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&VERSION.to_be_bytes());
    header.push(organization_id.len() as u8);
    header.push(hub_id.len() as u8);
    header.extend_from_slice(organization_id.as_bytes());
    header.extend_from_slice(hub_id.as_bytes());
    tokio::time::timeout(DEADLINE, send.write_all(&header))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let mut response = [0u8; 1];
    read_exact(&mut recv, &mut response).await?;
    if response != [1] {
        return Err(Error::Unauthorized);
    }
    Ok(Session {
        connection,
        send,
        recv,
        _endpoint: Some(endpoint),
    })
}

async fn read_exact(recv: &mut RecvStream, data: &mut [u8]) -> Result<(), Error> {
    tokio::time::timeout(DEADLINE, recv.read_exact(data))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    Ok(())
}

impl Session {
    pub fn close_handle(&self) -> SessionCloseHandle {
        SessionCloseHandle(self.connection.clone())
    }
    /// Contrôle applicatif distinct du handshake : appelé après réservation du port.
    pub async fn send_admission(&mut self, admitted: bool) -> Result<(), Error> {
        tokio::time::timeout(DEADLINE, self.send.write_all(&[u8::from(admitted)]))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)
    }

    /// Le client de service attend ce contrôle avant d'annoncer une session ouverte.
    pub async fn await_admission(&mut self) -> Result<(), Error> {
        let mut result = [0u8; 1];
        read_exact(&mut self.recv, &mut result).await?;
        if result == [1] {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    pub fn split(self) -> (FrameSender, FrameReceiver) {
        let Session {
            connection,
            send,
            recv,
            _endpoint,
        } = self;
        (
            FrameSender {
                connection: connection.clone(),
                send,
                _endpoint: _endpoint.clone(),
            },
            FrameReceiver {
                connection,
                recv,
                _endpoint,
            },
        )
    }
    /// Flux fiable ordonné : longueur 16 bits puis trame Ethernet entière.
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        send_frame_parts(&self.connection, &mut self.send, frame).await
    }

    pub async fn receive_frame(&mut self) -> Result<Vec<u8>, Error> {
        receive_frame_parts(&self.connection, &mut self.recv).await
    }

    pub fn close(&self) {
        self.connection.close(0u8.into(), b"closed");
    }

    /// Laisse à QUIC le temps d'émettre la fermeture avant l'arrêt du processus.
    pub async fn close_and_wait(&self) {
        self.close();
        if let Some(endpoint) = &self._endpoint {
            let _ = tokio::time::timeout(DEADLINE, endpoint.wait_idle()).await;
        }
    }
}

impl FrameSender {
    pub async fn send_frame(&mut self, frame: &[u8]) -> Result<(), Error> {
        send_frame_parts(&self.connection, &mut self.send, frame).await
    }
    pub fn close(&self) {
        self.connection.close(0u8.into(), b"closed");
    }
}

impl FrameReceiver {
    pub async fn receive_frame(&mut self) -> Result<Vec<u8>, Error> {
        receive_frame_parts(&self.connection, &mut self.recv).await
    }
    pub fn close(&self) {
        self.connection.close(0u8.into(), b"closed");
    }
}

async fn send_frame_parts(
    connection: &Connection,
    send: &mut SendStream,
    frame: &[u8],
) -> Result<(), Error> {
    if !(MIN_FRAME..=MAX_FRAME).contains(&frame.len()) {
        return Err(Error::FrameSize);
    }
    let len = (frame.len() as u16).to_be_bytes();
    let result = tokio::time::timeout(DEADLINE, async {
        send.write_all(&len).await.map_err(|_| Error::Transport)?;
        send.write_all(frame).await.map_err(|_| Error::Transport)
    })
    .await
    .map_err(|_| Error::Timeout)
    .and_then(|r| r);
    if result.is_err() {
        connection.close(1u8.into(), b"stream error");
    }
    result
}

async fn receive_frame_parts(
    connection: &Connection,
    recv: &mut RecvStream,
) -> Result<Vec<u8>, Error> {
    let mut len = [0u8; 2];
    if recv.read_exact(&mut len[..1]).await.is_err() {
        connection.close(1u8.into(), b"stream error");
        return Err(Error::Transport);
    }
    if let Err(error) = read_exact(recv, &mut len[1..]).await {
        connection.close(1u8.into(), b"stream error");
        return Err(error);
    }
    let len = usize::from(u16::from_be_bytes(len));
    if !(MIN_FRAME..=MAX_FRAME).contains(&len) {
        connection.close(1u8.into(), b"invalid frame");
        return Err(Error::FrameSize);
    }
    let mut frame = vec![0u8; len];
    if let Err(error) = read_exact(recv, &mut frame).await {
        connection.close(1u8.into(), b"stream error");
        return Err(error);
    }
    Ok(frame)
}

#[cfg(test)]
mod lab_address_tests {
    use super::*;

    #[test]
    fn only_explicit_benchmark_network_can_use_isolated_mode() {
        for address in ["198.18.0.1", "198.19.255.254"] {
            assert!(is_isolated_lab_ip(address.parse().unwrap()));
        }
        for address in ["127.0.0.1", "10.0.0.1", "198.20.0.1", "::1"] {
            assert!(!is_isolated_lab_ip(address.parse().unwrap()));
        }
        assert!(check_lab_addr("198.18.0.1:4443".parse().unwrap()).is_ok());
        assert!(check_lab_addr("198.18.0.1:0".parse().unwrap()).is_err());
        assert!(check_addr("198.18.0.1:4443".parse().unwrap()).is_err());
    }
}

#[cfg(test)]
mod lab_path_mtu_tests {
    use super::*;
    #[test]
    fn validates_declared_path_and_ipv6_overhead() {
        assert!(LabPathMtu::new(1279).is_err());
        assert!(LabPathMtu::new(1501).is_err());
        assert_eq!(LabPathMtu::new(1280).unwrap().udp_payload(), 1232);
        assert_eq!(LabPathMtu::new(1500).unwrap().udp_payload(), 1452);
    }
}
