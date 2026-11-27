//! An opt-in, independently hosted freshness observation before admission starts.
use super::{read_file, Failure};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Bytes, client::conn::http1, Request};
use hyper_util::rt::TokioIo;
use kvp_policy::production::Checkpoint;
use rustls::{client::{ResolvesClientCert, danger::{ServerCertVerifier, ServerCertVerified, HandshakeSignatureValid}}, pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime}, sign::CertifiedKey};
use serde::Deserialize;
use std::{path::{Path, PathBuf}, sync::Arc, time::Duration};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    host: String,
    port: u16,
    server_certificate_sha256: String,
    server_ca_der: PathBuf,
    server_crl_der: PathBuf,
    client_certificate_der: PathBuf,
    client_certificate_sha256: String,
}

impl Settings {
    pub(super) fn validate(&self) -> Result<(), Failure> {
        // Host is also placed in an HTTP header. Accept DNS names or IP literals only.
        let host = self.host.as_str();
        if host.is_empty() || host.len() > 253 || self.port == 0 ||
            !host.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':')) ||
            ServerName::try_from(self.host.clone()).is_err() ||
            [&self.server_ca_der, &self.server_crl_der, &self.client_certificate_der].iter().any(|p| !p.is_absolute()) ||
            kvp_transport_quic::server_identity::parse_sha256(&self.server_certificate_sha256).is_err() ||
            kvp_transport_quic::server_identity::parse_sha256(&self.client_certificate_sha256).is_err() ||
            self.server_certificate_sha256.eq_ignore_ascii_case(&self.client_certificate_sha256)
        { return Err("invalid startup checkpoint custodian configuration".into()); }
        Ok(())
    }
}

#[derive(Debug)]
struct ClientIdentity(Arc<CertifiedKey>);
impl ResolvesClientCert for ClientIdentity {
    fn resolve(&self, _: &[&[u8]], schemes: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.0.key.choose_scheme(schemes).map(|_| self.0.clone())
    }
    fn has_certs(&self) -> bool { true }
}

#[derive(Debug)]
struct PinnedServerVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    pin: [u8; 32],
}
impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(&self, leaf: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>, ocsp_response: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        use subtle::ConstantTimeEq;
        let verified = self.inner.verify_server_cert(leaf, intermediates, server_name, ocsp_response, now)?;
        if super::sha256(leaf.as_ref()).ct_eq(&self.pin).unwrap_u8() != 1 {
            return Err(rustls::Error::General("custodian certificate pin mismatch".into()));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, signature: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, signature)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, signature: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.inner.supported_verify_schemes() }
    fn requires_raw_public_keys(&self) -> bool { self.inner.requires_raw_public_keys() }
    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> { self.inner.root_hint_subjects() }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply { nonce: String, checkpoint: Checkpoint }

struct ConnectionTask(tokio::task::JoinHandle<()>);
impl Drop for ConnectionTask {
    fn drop(&mut self) { self.0.abort(); }
}

pub(super) fn ensure_local(path: &Path, expected: &Checkpoint) -> Result<(), Failure> {
    let current: Checkpoint = serde_json::from_slice(&read_file(path, 1, 4096)?)?;
    if &current != expected { return Err("local checkpoint changed during startup".into()); }
    Ok(())
}

pub(super) async fn check(settings: &Settings, checkpoint_path: &Path) -> Result<Checkpoint, Failure> {
    settings.validate()?;
    use super::super::storage_guard::{self, RequiredFile};
    let files = [&settings.server_ca_der, &settings.server_crl_der, &settings.client_certificate_der];
    let required: Vec<_> = files.iter().map(|path| RequiredFile { path, confidential: false }).collect();
    storage_guard::verify(&required, Duration::from_millis(1500))?;
    let local: Checkpoint = serde_json::from_slice(&read_file(checkpoint_path, 1, 4096)?)?;
    let ca = CertificateDer::from(read_file(&settings.server_ca_der, 1, 65536)?);
    let crl = CertificateRevocationListDer::from(read_file(&settings.server_crl_der, 1, 16 * 1024 * 1024)?);
    let client = CertificateDer::from(read_file(&settings.client_certificate_der, 1, 65536)?);
    let identity = kvp_transport_quic::server_identity::from_cng(vec![client], &settings.client_certificate_sha256)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca)?;
    let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
        .with_crls([crl]).enforce_revocation_expiration().build()?;
    let server_pin = kvp_transport_quic::server_identity::parse_sha256(&settings.server_certificate_sha256)?;
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous().with_custom_certificate_verifier(Arc::new(PinnedServerVerifier { inner: verifier, pin: server_pin }))
        .with_client_cert_resolver(Arc::new(ClientIdentity(identity)));
    compare_observation(&local, tokio::time::timeout(Duration::from_secs(35), query(settings, config)).await??)?;
    ensure_local(checkpoint_path, &local)?;
    Ok(local)
}

fn compare_observation(local: &Checkpoint, observed: Checkpoint) -> Result<(), Failure> {
    if &observed != local { return Err("independent checkpoint does not match local policy".into()); }
    Ok(())
}

async fn query(settings: &Settings, config: rustls::ClientConfig) -> Result<Checkpoint, Failure> {
    use ring::rand::SecureRandom;
    let mut random = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut random).map_err(|_| "random generator unavailable")?;
    let nonce = kvp_policy::fingerprint(&random);
    let stream = tokio::net::TcpStream::connect((settings.host.as_str(), settings.port)).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tls = connector.connect(ServerName::try_from(settings.host.clone())?, stream).await?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(tls)).await?;
    let _task = ConnectionTask(tokio::spawn(async move { let _ = connection.await; }));
    let payload = serde_json::to_vec(&serde_json::json!({"action":"read", "nonce":nonce}))?;
    let host = if settings.host.contains(':') { format!("[{}]:{}", settings.host, settings.port) } else { format!("{}:{}", settings.host, settings.port) };
    let request = Request::post("/v1/checkpoint").header("host", host)
        .header("content-type", "application/json").header("cache-control", "no-store")
        .body(Full::new(Bytes::from(payload)))?;
    let response = sender.send_request(request).await?;
    if response.status() != hyper::StatusCode::OK ||
        !response.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(';').next().is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json")))
    { return Err("invalid custodian response".into()); }
    let bytes = Limited::new(response.into_body(), 4096).collect().await
        .map_err(|_| "invalid or oversized custodian response")?.to_bytes();
    let reply: Reply = serde_json::from_slice(&bytes)?;
    if reply.nonce != nonce || reply.checkpoint.revision == 0 || reply.checkpoint.publication_sha256.len() != 64 ||
        !reply.checkpoint.publication_sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    { return Err("invalid custodian observation".into()); }
    Ok(reply.checkpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SerialNumber, date_time_ymd};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn local_candidate_must_still_match_the_independent_observation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checkpoint.json");
        let expected = Checkpoint { revision: 2, publication_sha256: "a".repeat(64) };
        std::fs::write(&path, serde_json::to_vec(&expected).unwrap()).unwrap();
        assert!(ensure_local(&path, &expected).is_ok());
        let fork = Checkpoint { revision: 2, publication_sha256: "b".repeat(64) };
        std::fs::write(&path, serde_json::to_vec(&fork).unwrap()).unwrap();
        assert!(ensure_local(&path, &expected).is_err());
        assert!(compare_observation(&expected, fork).is_err());
        std::fs::remove_file(path).unwrap();
        assert!(ensure_local(&dir.path().join("checkpoint.json"), &expected).is_err());
    }

    #[tokio::test]
    async fn tls_custodian_binds_nonce_pin_and_checkpoint() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issue = |usage| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.extended_key_usages = vec![usage];
            (params.signed_by(&key, &ca, &ca_key).unwrap().der().clone(), key.serialize_der())
        };
        let (server_cert, server_key) = issue(ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = issue(ExtendedKeyUsagePurpose::ClientAuth);
        let crl = CertificateRevocationListParams { this_update: date_time_ymd(2020,1,1), next_update: date_time_ymd(2040,1,1),
            crl_number: SerialNumber::from(1u64), issuing_distribution_point: None, revoked_certs: vec![], key_identifier_method: KeyIdMethod::Sha256 }
            .signed_by(&ca, &ca_key).unwrap();
        let mut roots = rustls::RootCertStore::empty(); roots.add(ca.der().clone()).unwrap();
        let client_verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots.clone())).build().unwrap();
        let server_config = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![server_cert.clone()], PrivatePkcs8KeyDer::from(server_key).into()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .with_crls([crl.der().clone()]).enforce_revocation_expiration().build().unwrap();
        let client_config = |pin| rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous().with_custom_certificate_verifier(Arc::new(PinnedServerVerifier { inner: verifier.clone(), pin }))
            .with_client_auth_cert(vec![client_cert.clone()], PrivatePkcs8KeyDer::from(client_key.clone()).into()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let settings = Settings { host: "localhost".into(), port, server_certificate_sha256: "a".repeat(64),
            server_ca_der: PathBuf::new(), server_crl_der: PathBuf::new(), client_certificate_der: PathBuf::new(), client_certificate_sha256: "b".repeat(64) };
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (socket, _) = listener.accept().await.unwrap();
                let accepted = acceptor.accept(socket).await;
                if index == 2 {
                    assert!(accepted.is_err(), "incorrect server pin must prevent client authentication");
                    continue;
                }
                let mut tls = accepted.unwrap();
                assert!(tls.get_ref().1.peer_certificates().is_some());
                let mut request = Vec::new();
                loop {
                    let mut data = [0; 4096];
                    let n = tls.read(&mut data).await.unwrap();
                    assert!(n > 0); request.extend_from_slice(&data[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..pos]);
                        let length: usize = headers.lines().find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap();
                        if request.len() >= pos + 4 + length { break; }
                    }
                }
                let pos = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let input: serde_json::Value = serde_json::from_slice(&request[pos..]).unwrap();
                assert_eq!(input["action"], "read");
                let nonce = if index == 0 { input["nonce"].as_str().unwrap() } else { "stale" };
                let body = serde_json::json!({"nonce":nonce,"checkpoint":{"revision":2,"publication_sha256":"a".repeat(64)}}).to_string();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                tls.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let pin = super::super::sha256(server_cert.as_ref());
        let observed = query(&settings, client_config(pin)).await.unwrap();
        assert!(compare_observation(&observed, observed.clone()).is_ok());
        assert!(compare_observation(&Checkpoint { revision: 1, publication_sha256: "a".repeat(64) }, observed).is_err());
        assert!(query(&settings, client_config(pin)).await.is_err());
        assert!(query(&settings, client_config([0; 32])).await.is_err());
        server.await.unwrap();
    }
}
