//! RPC QUIC/TLS 1.3 loopback, une requête bornée par connexion, sans 0-RTT.
use std::{net::SocketAddr, sync::Arc, time::Duration};

use quinn::{crypto::rustls::QuicServerConfig, Endpoint};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::{Authority, Config, Error, Reply, Request, MAX_MESSAGE};

pub const ALPN: &[u8] = b"kvp-policy-authority-lab/1";

/// Client LAB explicite, sans cache, sans reprise 0-RTT et sans fallback moteur.
/// Chaque appel authentifie le serveur (chaîne, nom localhost et pin DER).
pub struct LabClient {
    config: Config,
    endpoint: Endpoint,
    server_sha256: String,
}

impl LabClient {
    /// Produit un nonce aléatoire neuf à chaque consultation. La réponse doit
    /// être consommée immédiatement ; elle ne peut être conservée en permis.
    pub async fn observe(
        &self,
        address: SocketAddr,
        organization: String,
        revision: u64,
        policy_sha256: String,
        certificate_sha256: String,
    ) -> Result<Reply, Error> {
        use ring::rand::SecureRandom;
        let mut random = [0; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| Error::Unavailable)?;
        let nonce = kvp_policy::fingerprint(&random);
        self.exchange(
            address,
            Request::Observe {
                organization,
                revision,
                policy_sha256,
                certificate_sha256,
                nonce,
            },
        )
        .await
    }
    pub fn new(
        config: Config,
        server_ca: Vec<u8>,
        certificate: Vec<u8>,
        key: Vec<u8>,
    ) -> Result<Self, Error> {
        use quinn::crypto::rustls::QuicClientConfig;
        config.validate()?;
        let server_sha256 = kvp_policy::fingerprint(&read(&config.server_certificate)?);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(server_ca))
            .map_err(|_| Error::Invalid)?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Invalid)?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|_| Error::Invalid)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.enable_early_data = false;
        let crypto = QuicClientConfig::try_from(tls).map_err(|_| Error::Invalid)?;
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse().map_err(|_| Error::Invalid)?)
            .map_err(|_| Error::Unavailable)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        Ok(Self {
            config,
            endpoint,
            server_sha256,
        })
    }

    pub async fn exchange(&self, address: SocketAddr, request: Request) -> Result<Reply, Error> {
        if !address.ip().is_loopback() {
            return Err(Error::Invalid);
        }
        let operation = async {
            let connection = self
                .endpoint
                .connect(address, "localhost")
                .map_err(|_| Error::Invalid)?
                .await
                .map_err(|_| Error::Unavailable)?;
            let outcome = async {
                let identity = connection.peer_identity().ok_or(Error::Invalid)?;
                let chain = identity
                    .downcast::<Vec<CertificateDer<'static>>>()
                    .map_err(|_| Error::Invalid)?;
                if kvp_policy::fingerprint(chain.first().ok_or(Error::Invalid)?.as_ref())
                    != self.server_sha256
                {
                    return Err(Error::Invalid);
                }
                let encoded = serde_json::to_vec(&request).map_err(|_| Error::Invalid)?;
                if encoded.len() > MAX_MESSAGE {
                    return Err(Error::Invalid);
                }
                let (mut send, mut recv) =
                    connection.open_bi().await.map_err(|_| Error::Unavailable)?;
                send.write_all(&encoded)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                send.finish().map_err(|_| Error::Unavailable)?;
                let bytes = recv
                    .read_to_end(MAX_MESSAGE)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
                check_reply(&self.config, &request, &reply)?;
                Ok(reply)
            }
            .await;
            connection.close(0_u32.into(), b"done");
            outcome
        };
        tokio::time::timeout(Duration::from_secs(3), operation)
            .await
            .map_err(|_| Error::Unavailable)?
    }
}

pub(super) fn check_reply(config: &Config, request: &Request, reply: &Reply) -> Result<(), Error> {
    match reply.status.as_str() {
        "current" | "revoked" => {
            let Request::Observe {
                organization,
                revision,
                policy_sha256,
                certificate_sha256,
                nonce,
            } = request
            else {
                return Err(Error::Invalid);
            };
            if !super::digest(nonce) || reply.nonce.as_ref() != Some(nonce) {
                return Err(Error::Invalid);
            }
            let publication = reply.publication.as_ref().ok_or(Error::Invalid)?;
            let s = publication.verify(config)?;
            super::fresh(&s, super::wall_now()?)?;
            if organization != &s.organization
                || revision != &s.revision
                || policy_sha256 != &s.policy_sha256
                || s.revision < config.checkpoint.revision
                || (s.revision == config.checkpoint.revision
                    && kvp_policy::fingerprint(&publication.document)
                        != config.checkpoint.document_sha256)
                || s.revoked_certificates.contains(certificate_sha256)
                    != (reply.status == "revoked")
            {
                return Err(Error::Conflict);
            }
        }
        "published" | "unchanged" if matches!(request, Request::Publish { .. }) => {
            if reply.nonce.is_some() || reply.publication.is_some() {
                return Err(Error::Invalid);
            }
        }
        "forbidden" | "conflict" | "invalid" | "unavailable" => {
            if reply.nonce.is_some() || reply.publication.is_some() {
                return Err(Error::Invalid);
            }
        }
        _ => return Err(Error::Invalid),
    }
    Ok(())
}

/// Écoute volontairement limitée à loopback. Une VM/réseau privé exige un
/// provisionnement et une qualification distincts ; aucun endpoint par défaut.
pub fn bind(config: &Config, address: SocketAddr) -> Result<Endpoint, Error> {
    config.validate()?;
    if !address.ip().is_loopback() {
        return Err(Error::Invalid);
    }
    let certificate = read(&config.server_certificate)?;
    let key = read(&config.server_key)?;
    let ca = read(&config.client_ca)?;
    // Empêche de réutiliser la clé Ed25519 d'issuer comme clé TLS si elle est
    // PKCS#8 Ed25519. Les autres algorithmes TLS ne peuvent pas être cette clé.
    if let Ok(pair) = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&key) {
        use ring::signature::KeyPair;
        if pair.public_key().as_ref() == config.issuer_public_key {
            return Err(Error::Invalid);
        }
    }
    if [
        config.publisher_sha256.as_str(),
        config.reader_sha256.as_str(),
    ]
    .contains(&kvp_policy::fingerprint(&certificate).as_str())
    {
        return Err(Error::Invalid);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca))
        .map_err(|_| Error::Invalid)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|_| Error::Invalid)?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::Invalid)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(certificate)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|_| Error::Invalid)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let crypto = QuicServerConfig::try_from(tls).map_err(|_| Error::Invalid)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(1_u32.into());
    transport.max_concurrent_uni_streams(0_u32.into());
    transport.max_idle_timeout(Some(
        Duration::from_secs(3)
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ));
    transport.receive_window((MAX_MESSAGE as u32).into());
    transport.stream_receive_window((MAX_MESSAGE as u32).into());
    server.transport_config(Arc::new(transport));
    Endpoint::server(server, address).map_err(|_| Error::Unavailable)
}

pub fn read(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| Error::Store)?
        .take(MAX_MESSAGE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Store)?;
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE {
        return Err(Error::Store);
    }
    Ok(bytes)
}

/// Les ACK ne sortent qu'après sync_all. La boucle sérialise les publications,
/// et borne handshake/lecture/écriture à une échéance totale de trois secondes.
pub async fn serve(endpoint: Endpoint, mut authority: Authority) {
    while let Some(incoming) = endpoint.accept().await {
        let operation = async {
            let connection = incoming.await.map_err(|_| Error::Invalid)?;
            let outcome = respond(&connection, &mut authority).await;
            connection.close(0_u32.into(), b"done");
            outcome
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(3), operation).await,
            Ok(Ok(()))
        ) {
            eprintln!(
                "{}",
                serde_json::json!({"event":"policy_authority", "mode":"LAB_ONLY", "operation":"rpc", "outcome":"invalid_or_timeout"})
            );
        }
    }
}

async fn respond(connection: &quinn::Connection, authority: &mut Authority) -> Result<(), Error> {
    let identity = connection.peer_identity().ok_or(Error::Invalid)?;
    let chain = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| Error::Invalid)?;
    let peer = kvp_policy::fingerprint(chain.first().ok_or(Error::Invalid)?.as_ref());
    let role = if peer == authority.config.publisher_sha256 {
        "publisher"
    } else if peer == authority.config.reader_sha256 {
        "reader"
    } else {
        "unrecognized"
    };
    let (mut send, mut recv) = connection.accept_bi().await.map_err(|_| Error::Invalid)?;
    let bytes = recv
        .read_to_end(MAX_MESSAGE)
        .await
        .map_err(|_| Error::Invalid)?;
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
    let operation = match &request {
        Request::Publish { .. } => "publish",
        Request::Observe { .. } => "observe",
    };
    let reply = match authority.handle(&peer, request) {
        Ok(reply) => reply,
        Err(Error::Conflict) => Reply::status("conflict"),
        Err(Error::Invalid) => Reply::status("invalid"),
        Err(_) => Reply::status("unavailable"),
    };
    // Métadonnées bornées de l'état signé : ni DER, clé, nonce ou document.
    eprintln!(
        "{}",
        serde_json::json!({
            "event":"policy_authority", "mode":"LAB_ONLY", "operation":operation,
            "role":role, "outcome":reply.status, "revision":authority.statement.revision,
            "documentSha256":kvp_policy::fingerprint(&authority.current.document),
            "timestamp":crate::unix_now(),
        })
    );
    let encoded = serde_json::to_vec(&reply).map_err(|_| Error::Invalid)?;
    if encoded.len() > MAX_MESSAGE {
        return Err(Error::Invalid);
    }
    send.write_all(&encoded)
        .await
        .map_err(|_| Error::Unavailable)?;
    send.finish().map_err(|_| Error::Unavailable)?;
    send.stopped().await.map_err(|_| Error::Unavailable)?;
    Ok(())
}
