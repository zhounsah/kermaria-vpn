//! LAB_ONLY: liaison QUIC expérimentale sur loopback ou réseau d'essai isolé explicite.
//!
//! L'authentification mutuelle TLS et l'association certificat/organisation/hub sont
//! obligatoires. Ce module n'expose aucune interface vers une carte réseau.
pub mod datagram;
pub mod directory_tls;
pub mod certificate_tls;
mod tls_listeners;
pub use tls_listeners::{MAX_TLS_LISTENERS, TlsListeners};
pub mod proxy_protocol_v2;
pub mod server_identity;
pub mod tls_tcp;
pub mod transport;
pub mod wss_data;
#[cfg(windows)]
pub mod windows_chain;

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
    pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer},
    RootCertStore,
};
use thiserror::Error;

const ALPN: &[u8] = b"kermaria-lab/2";
pub const ALPN_V3: &[u8] = b"kermaria-lab/3";
pub const ALPN_ACTIVE_V3: &[u8] = b"kermaria/3";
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
    #[error("chemin réseau indisponible avant authentification")]
    Connectivity,
    #[error("conflit ou échec de bind : {0}")]
    Bind(String),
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
    /// V3 requires the caller to send an authorized binding before frames.
    pub admission: AdmissionRequest,
    pub session: Session,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRequest {
    V2,
    V3 { nonce: [u8; 16] },
}

/// The server must derive these values from its verified policy and reserved
/// session. The transport alone does not establish their provenance.
pub struct AdmissionBindingV3<'a> {
    pub nonce: [u8; 16],
    pub mac: [u8; 6],
    pub vlan: u16,
    pub port: u32,
    pub revision: u64,
    pub expires_at: u64,
    pub session_id: [u8; 16],
    pub certificate_sha256: [u8; 32],
    pub organization_id: &'a str,
    pub hub_id: &'a str,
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

/// Valide le format CRL avant toute mutation du journal de politique.
/// La signature et le statut restent vérifiés pendant le handshake.
pub fn validate_client_crl_lab(
    ca: CertificateDer<'static>,
    crl: CertificateRevocationListDer<'static>,
) -> Result<(), Error> {
    if crl.as_ref().is_empty() {
        return Err(Error::TlsConfiguration);
    }
    rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(ca)?))
        .with_crls([crl])
        .enforce_revocation_expiration()
        .build()
        .map_err(|_| Error::TlsConfiguration)?;
    Ok(())
}

/// Construit une écoute exclusivement locale. Aucun certificat n'est généré ici.
pub fn validate_active_crl_with_client(
    ca: CertificateDer<'static>,
    crl: CertificateRevocationListDer<'static>,
    leaf: CertificateDer<'static>,
) -> Result<(), Error> {
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(ca)?))
        .with_crls([crl])
        .enforce_revocation_expiration()
        .build()
        .map_err(|_| Error::TlsConfiguration)?;
    verifier
        .verify_client_cert(&leaf, &[], rustls::pki_types::UnixTime::now())
        .map_err(|_| Error::TlsConfiguration)?;
    Ok(())
}

pub fn server_endpoint(
    addr: SocketAddr,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca: CertificateDer<'static>,
) -> Result<Endpoint, Error> {
    check_addr(addr)?;
    build_server_endpoint(
        addr,
        server_chain,
        server_key,
        client_ca,
        None,
        false,
        false,
        None,
    )
}

/// Ouverture explicite sur 198.18.0.0/15, uniquement dans un réseau isolé.
pub fn server_endpoint_isolated_lab(
    addr: SocketAddr,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_ca: CertificateDer<'static>,
) -> Result<Endpoint, Error> {
    check_lab_addr(addr)?;
    build_server_endpoint(
        addr,
        server_chain,
        server_key,
        client_ca,
        None,
        false,
        false,
        None,
    )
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
    build_server_endpoint(addr, chain, key, ca, Some(mtu), false, false, None)
}

/// Endpoint du serveur de politique : V2 historique et V3 sans repli client.
pub fn server_endpoint_policy_lab(
    addr: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: CertificateDer<'static>,
) -> Result<Endpoint, Error> {
    check_addr(addr)?;
    build_server_endpoint(addr, chain, key, ca, None, true, false, None)
}

/// Même négociation, exclusivement sur le réseau de laboratoire explicite.
pub fn server_endpoint_policy_isolated_lab(
    addr: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: CertificateDer<'static>,
) -> Result<Endpoint, Error> {
    check_lab_addr(addr)?;
    build_server_endpoint(addr, chain, key, ca, None, true, false, None)
}

/// Mode expérimental strict : une CRL DER est obligatoire pour le certificat client.
pub fn server_endpoint_policy_lab_with_client_crl(
    addr: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: CertificateDer<'static>,
    crl: CertificateRevocationListDer<'static>,
) -> Result<Endpoint, Error> {
    check_addr(addr)?;
    build_server_endpoint(addr, chain, key, ca, None, true, false, Some(crl))
}

/// Même vérification stricte sur les seules adresses du laboratoire isolé.
pub fn server_endpoint_policy_isolated_lab_with_client_crl(
    addr: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: CertificateDer<'static>,
    crl: CertificateRevocationListDer<'static>,
) -> Result<Endpoint, Error> {
    check_lab_addr(addr)?;
    build_server_endpoint(addr, chain, key, ca, None, true, false, Some(crl))
}

/// Candidate addresses are explicit unicast IPv4, excluding benchmark space.
pub fn is_active_candidate_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_unspecified()
                && !v.is_loopback()
                && !v.is_multicast()
                && !v.is_broadcast()
                && !v.is_link_local()
        }
        _ => false,
    }
}

/// ACTIVE_CANDIDATE only. Caller must supervise CRL changes and shut down on failure.
pub fn server_endpoint_active_candidate(
    addr: SocketAddr,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    ca: CertificateDer<'static>,
    crl: CertificateRevocationListDer<'static>,
) -> Result<Endpoint, Error> {
    if !is_active_candidate_ip(addr.ip()) || addr.port() == 0 {
        return Err(Error::LabAddressDenied);
    }
    validate_client_crl_lab(ca.clone(), crl.clone())?;
    build_server_endpoint(addr, chain, key, ca, None, true, true, Some(crl))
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
    policy_v3: bool,
    active: bool,
    client_crl: Option<CertificateRevocationListDer<'static>>,
) -> Result<Endpoint, Error> {
    let certificate = server_identity::from_pkcs8(server_chain, server_key)?;
    build_server_endpoint_certified(
        addr,
        certificate,
        client_ca,
        lab_mtu,
        ServerProtocol {
            policy_v3,
            active,
            lab_active_alpn: false,
        },
        client_crl,
    )
}

/// Identité opaque utilisable avec CNG; mêmes frontières IP et mTLS. La voie
/// administrée exige une CRL et ne permet pas la reprise TLS sans certificat.
pub fn server_endpoint_certified(
    addr: SocketAddr,
    certificate: Arc<rustls::sign::CertifiedKey>,
    client_ca: CertificateDer<'static>,
    client_crl: Option<CertificateRevocationListDer<'static>>,
    active: bool,
    lab_active_alpn: bool,
) -> Result<Endpoint, Error> {
    if (active || lab_active_alpn) && client_crl.is_none() {
        return Err(Error::TlsConfiguration);
    }
    if active && lab_active_alpn {
        return Err(Error::TlsConfiguration);
    }
    if active {
        if !is_active_candidate_ip(addr.ip()) || addr.port() == 0 {
            return Err(Error::LabAddressDenied);
        }
    } else if !addr.ip().is_loopback() {
        check_lab_addr(addr)?;
    }
    build_server_endpoint_certified(
        addr,
        certificate,
        client_ca,
        None,
        ServerProtocol {
            policy_v3: true,
            active,
            lab_active_alpn,
        },
        client_crl,
    )
}

#[derive(Clone, Copy)]
struct ServerProtocol {
    policy_v3: bool,
    active: bool,
    lab_active_alpn: bool,
}

fn build_server_endpoint_certified(
    addr: SocketAddr,
    certificate: Arc<rustls::sign::CertifiedKey>,
    client_ca: CertificateDer<'static>,
    lab_mtu: Option<LabPathMtu>,
    protocol: ServerProtocol,
    client_crl: Option<CertificateRevocationListDer<'static>>,
) -> Result<Endpoint, Error> {
    let ServerProtocol {
        policy_v3,
        active,
        lab_active_alpn,
    } = protocol;
    let mut builder = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots(client_ca)?));
    if let Some(crl) = client_crl {
        if crl.as_ref().is_empty() {
            return Err(Error::TlsConfiguration);
        }
        builder = builder.with_crls([crl]).enforce_revocation_expiration();
    }
    let verifier = builder.build().map_err(|_| Error::TlsConfiguration)?;
    let mut tls = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certificate)));
    tls.alpn_protocols = if active || lab_active_alpn {
        vec![ALPN_ACTIVE_V3.to_vec()]
    } else if policy_v3 {
        vec![ALPN_V3.to_vec(), ALPN.to_vec()]
    } else {
        vec![ALPN.to_vec()]
    };
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let crypto = QuicServerConfig::try_from(tls).map_err(|_| Error::TlsConfiguration)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    configure_lab_mtu(&mut transport, lab_mtu);
    transport.max_concurrent_bidi_streams(1u8.into());
    transport.max_concurrent_uni_streams(0u8.into());
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    config.transport_config(Arc::new(transport));
    Endpoint::server(config, addr).map_err(|error| Error::Bind(format!("quic_udp {addr}: {error}")))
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
    accept_with_identity_allowed(endpoint, grants, None, false, false, false).await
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
    accept_with_identity_allowed(endpoint, grants, Some(allowed_peers), false, false, false).await
}

/// Exclusivement pour un serveur qui applique ensuite la politique et envoie
/// une réponse V3 après réservation. Aucun succès V3 n'est émis ici.
pub async fn accept_policy_with_identity(
    endpoint: &Endpoint,
    grants: &[Grant],
    allowed_peers: Option<&[IpAddr]>,
) -> Result<AuthenticatedSession, Error> {
    if let Some(peers) = allowed_peers {
        if peers.is_empty() || peers.len() > 32 || !peers.iter().all(|ip| is_isolated_lab_ip(*ip)) {
            return Err(Error::LabAddressDenied);
        }
    }
    accept_with_identity_allowed(endpoint, grants, allowed_peers, true, false, false).await
}

pub async fn accept_active_candidate_policy_with_identity(
    endpoint: &Endpoint,
    grants: &[Grant],
    peers: &[IpAddr],
) -> Result<AuthenticatedSession, Error> {
    if peers.is_empty() || peers.len() > 32 || !peers.iter().all(|ip| is_active_candidate_ip(*ip)) {
        return Err(Error::LabAddressDenied);
    }
    accept_with_identity_allowed(endpoint, grants, Some(peers), true, true, false).await
}

/// Client Windows existant, ALPN produit, uniquement avec pairs du laboratoire.
pub async fn accept_policy_windows_isolated_lab(
    endpoint: &Endpoint,
    grants: &[Grant],
    peers: &[IpAddr],
) -> Result<AuthenticatedSession, Error> {
    if peers.is_empty() || peers.len() > 32 || !peers.iter().all(|ip| is_isolated_lab_ip(*ip)) {
        return Err(Error::LabAddressDenied);
    }
    let authenticated =
        accept_with_identity_allowed(endpoint, grants, Some(peers), true, false, true).await?;
    #[cfg(windows)]
    if windows_chain::verify(&authenticated.certificate).is_err() {
        authenticated.session.close();
        return Err(Error::Unauthorized);
    }
    Ok(authenticated)
}

async fn accept_with_identity_allowed(
    endpoint: &Endpoint,
    grants: &[Grant],
    allowed_peers: Option<&[IpAddr]>,
    policy_v3: bool,
    active: bool,
    lab_active_alpn: bool,
) -> Result<AuthenticatedSession, Error> {
    let incoming = tokio::time::timeout(DEADLINE, endpoint.accept())
        .await
        .map_err(|_| Error::Timeout)?
        .ok_or(Error::Transport)?;
    let connection = tokio::time::timeout(DEADLINE, incoming)
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|_| Error::Transport)?;
    let negotiated = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol.clone())
        .ok_or(Error::Protocol)?;
    let is_v3 = policy_v3
        && if active || lab_active_alpn {
            negotiated == ALPN_ACTIVE_V3
        } else {
            negotiated == ALPN_V3
        };
    if !is_v3 && (active || lab_active_alpn || negotiated != ALPN) {
        connection.close(1u8.into(), b"ALPN denied");
        return Err(Error::Protocol);
    }
    let remote = connection.remote_address();
    if let Some(peers) = allowed_peers {
        if !(if active {
            is_active_candidate_ip(remote.ip())
        } else {
            is_isolated_lab_ip(remote.ip())
        }) || !peers.contains(&remote.ip())
        {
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
    if let Err(error) = read_exact(&mut recv, &mut header).await {
        connection.close(1u8.into(), b"incomplete header");
        return Err(error);
    }
    if (&header[..4] != if is_v3 { b"KVP3" } else { MAGIC })
        || u16::from_be_bytes([header[4], header[5]]) != if is_v3 { 3 } else { VERSION }
        || header[6] == 0
        || usize::from(header[6]) > MAX_ID
        || header[7] == 0
        || usize::from(header[7]) > MAX_ID
    {
        if !is_v3 {
            let _ = tokio::time::timeout(DEADLINE, send.write_all(&[0])).await;
        }
        connection.close(1u8.into(), b"protocol denied");
        return Err(Error::Protocol);
    }
    let admission = if is_v3 {
        let mut nonce = [0u8; 16];
        if let Err(error) = read_exact(&mut recv, &mut nonce).await {
            connection.close(1u8.into(), b"incomplete nonce");
            return Err(error);
        }
        if nonce.iter().all(|byte| *byte == 0) {
            connection.close(1u8.into(), b"nonce denied");
            return Err(Error::Protocol);
        }
        AdmissionRequest::V3 { nonce }
    } else {
        AdmissionRequest::V2
    };
    let mut organization = vec![0u8; usize::from(header[6])];
    let mut hub = vec![0u8; usize::from(header[7])];
    if let Err(error) = read_exact(&mut recv, &mut organization).await {
        connection.close(1u8.into(), b"incomplete organization");
        return Err(error);
    }
    if let Err(error) = read_exact(&mut recv, &mut hub).await {
        connection.close(1u8.into(), b"incomplete hub");
        return Err(error);
    }
    let (organization_id, hub_id) = match (String::from_utf8(organization), String::from_utf8(hub))
    {
        (Ok(organization_id), Ok(hub_id))
            if validate_id(&organization_id).is_ok() && validate_id(&hub_id).is_ok() =>
        {
            (organization_id, hub_id)
        }
        _ => {
            connection.close(1u8.into(), b"scope denied");
            return Err(Error::Protocol);
        }
    };
    if !grants.iter().any(|grant| {
        grant.certificate == *leaf
            && grant.organization_id == organization_id
            && grant.hub_id == hub_id
    }) {
        if !is_v3 {
            let _ = tokio::time::timeout(DEADLINE, send.write_all(&[0])).await;
        }
        connection.close(1u8.into(), b"binding denied");
        return Err(Error::Unauthorized);
    }
    if !is_v3 {
        tokio::time::timeout(DEADLINE, send.write_all(&[1]))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Transport)?;
    }
    Ok(AuthenticatedSession {
        organization_id,
        hub_id,
        certificate: leaf.clone(),
        admission,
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
        .map_err(|_| Error::Connectivity)?
        .map_err(|error| match error {
            quinn::ConnectionError::TimedOut | quinn::ConnectionError::Reset => Error::Connectivity,
            _ => Error::Transport,
        })?;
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

/// Réponse de succès KVP3. Sa provenance est garantie par l'appelant, pas par
/// cet encodeur. Entiers réseau ; l'identité PnP n'est pas dans policy v2.
pub fn encode_admission_v3(binding: &AdmissionBindingV3<'_>) -> Result<Vec<u8>, Error> {
    validate_id(binding.organization_id)?;
    validate_id(binding.hub_id)?;
    if binding.nonce.iter().all(|b| *b == 0)
        || binding.mac == [0; 6]
        || binding.mac[0] & 1 != 0
        || !(1..=4094).contains(&binding.vlan)
        || binding.port == 0
        || binding.revision == 0
        || binding.expires_at == 0
        || binding.session_id.iter().all(|b| *b == 0)
        || binding.certificate_sha256.iter().all(|b| *b == 0)
    {
        return Err(Error::Protocol);
    }
    let mut out = Vec::with_capacity(102 + binding.organization_id.len() + binding.hub_id.len());
    out.extend_from_slice(b"KVA3\x03\x01\x00\x00");
    out.extend_from_slice(&binding.nonce);
    out.extend_from_slice(&binding.mac);
    out.extend_from_slice(&binding.vlan.to_be_bytes());
    out.extend_from_slice(&binding.port.to_be_bytes());
    out.extend_from_slice(&binding.revision.to_be_bytes());
    out.extend_from_slice(&binding.expires_at.to_be_bytes());
    out.extend_from_slice(&binding.session_id);
    out.extend_from_slice(&binding.certificate_sha256);
    out.push(binding.organization_id.len() as u8);
    out.push(binding.hub_id.len() as u8);
    out.extend_from_slice(binding.organization_id.as_bytes());
    out.extend_from_slice(binding.hub_id.as_bytes());
    Ok(out)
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

    pub async fn send_admission_v3(
        &mut self,
        binding: &AdmissionBindingV3<'_>,
    ) -> Result<(), Error> {
        let response = encode_admission_v3(binding)?;
        tokio::time::timeout(DEADLINE, self.send.write_all(&response))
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
#[cfg(test)]
mod active_candidate_tests {
    use super::*;
    #[test]
    fn active_addresses_allow_owner_selected_unicast_and_refuse_unusable_endpoints() {
        for good in ["10.253.10.1", "10.253.20.3", "192.168.4.1", "198.18.0.1", "198.19.255.254"] {
            assert!(is_active_candidate_ip(good.parse().unwrap()), "{good}");
        }
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
        ] {
            assert!(!is_active_candidate_ip(bad.parse().unwrap()), "{bad}");
        }
        assert_ne!(ALPN_ACTIVE_V3, ALPN_V3);
        assert_ne!(ALPN_ACTIVE_V3, ALPN);
    }
}
#[test]
#[ignore = "requires KVPN_ACTIVE_TEST_PKI fixture"]
fn active_crl_fixture_signature_and_revocation() {
    let dir = std::env::var("KVPN_ACTIVE_TEST_PKI").expect("KVPN_ACTIVE_TEST_PKI required");
    let read = |name: &str| std::fs::read(std::path::Path::new(&dir).join(name)).unwrap();
    let ca = CertificateDer::from(read("ca.der"));
    let a = CertificateDer::from(read("clientA.der"));
    let b = CertificateDer::from(read("clientB.der"));
    let original = CertificateRevocationListDer::from(read("ca.crl"));
    let revoked = CertificateRevocationListDer::from(read("ca-revoke-clientA.crl"));
    assert!(validate_active_crl_with_client(ca.clone(), original.clone(), a.clone()).is_ok());
    assert!(validate_active_crl_with_client(ca.clone(), revoked.clone(), a).is_err());
    assert!(validate_active_crl_with_client(ca.clone(), revoked.clone(), b.clone()).is_ok());
    let mut bad = read("ca.crl");
    let end = bad.len() - 1;
    bad[end] ^= 1;
    assert!(
        validate_active_crl_with_client(ca, CertificateRevocationListDer::from(bad), b).is_err()
    );
}
#[cfg(test)]
#[tokio::test]
async fn active_tls_loopback_handshake_uses_exclusive_alpn() {
    use quinn::crypto::rustls::QuicClientConfig;
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
        ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SerialNumber,
    };
    use rustls::pki_types::PrivatePkcs8KeyDer;
    let ca_key = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    cp.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = cp.self_signed(&ca_key).unwrap();
    let issue = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(vec![name.to_string()]).unwrap();
        p.extended_key_usages = vec![usage];
        let cert = p.signed_by(&key, &ca, &ca_key).unwrap();
        (cert.der().clone(), key.serialize_der())
    };
    let (server_cert, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2020, 1, 1),
        next_update: date_time_ymd(2040, 1, 1),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: vec![],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&ca, &ca_key)
    .unwrap();
    let endpoint = build_server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![server_cert],
        PrivatePkcs8KeyDer::from(server_key).into(),
        ca.der().clone(),
        None,
        true,
        true,
        Some(CertificateRevocationListDer::from(crl.der().to_vec())),
    )
    .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![client_cert],
            PrivatePkcs8KeyDer::from(client_key).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![ALPN_ACTIVE_V3.to_vec()];
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let server = async { endpoint.accept().await.unwrap().await.unwrap() };
    let connect = client
        .connect(endpoint.local_addr().unwrap(), "localhost")
        .unwrap();
    let (server_conn, client_conn) = tokio::join!(server, connect);
    let client_conn = client_conn.unwrap();
    let hs = server_conn
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap();
    assert_eq!(hs.protocol.as_deref(), Some(ALPN_ACTIVE_V3));
    assert!(server_conn.peer_identity().is_some());
    endpoint.close(0u8.into(), b"test shutdown");
    tokio::time::timeout(Duration::from_secs(2), client_conn.closed())
        .await
        .unwrap();
}
