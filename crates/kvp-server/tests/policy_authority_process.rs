//! Processus/QUIC/mTLS/fichiers OS réels ; PKI et émetteur éphémères de test.
use std::{
    io::{BufRead, BufReader},
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    time::Duration,
};

use kvp_server::policy_authority_lab::{
    signing_message,
    transport::{LabClient, ALPN},
    Checkpoint, Config, Publication, Request, Statement,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

struct Process {
    child: Child,
    address: SocketAddr,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    config: Config,
    config_path: PathBuf,
    ca: Vec<u8>,
    publisher: (Vec<u8>, Vec<u8>),
    reader: (Vec<u8>, Vec<u8>),
    stranger: (Vec<u8>, Vec<u8>),
    expired: (Vec<u8>, Vec<u8>),
    wrong_usage: (Vec<u8>, Vec<u8>),
    signer: Ed25519KeyPair,
    first: Publication,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca = params.self_signed(&ca_key).unwrap();
        let issue = |name: &str, usage: ExtendedKeyUsagePurpose, expired: bool| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.extended_key_usages = vec![usage];
            if expired {
                params.not_after = rcgen::date_time_ymd(2020, 1, 1);
            }
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            (cert.der().to_vec(), key.serialize_der())
        };
        let server = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth, false);
        let publisher = issue("publisher", ExtendedKeyUsagePurpose::ClientAuth, false);
        let reader = issue("reader", ExtendedKeyUsagePurpose::ClientAuth, false);
        let stranger = issue("stranger", ExtendedKeyUsagePurpose::ClientAuth, false);
        let expired = issue("expired", ExtendedKeyUsagePurpose::ClientAuth, true);
        let wrong_usage = issue("wrong", ExtendedKeyUsagePurpose::ServerAuth, false);
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let first = Self::sign(
            &signer,
            &Statement {
                version: 1,
                mode: "LAB_ONLY".into(),
                authority_id: "separate-authority".into(),
                organization: "org-a".into(),
                revision: 1,
                policy_sha256: "a".repeat(64),
                previous_sha256: "0".repeat(64),
                publication_id: "1".repeat(64),
                issued_at: now - 1,
                expires_at: now + 120,
                revoked_certificates: vec![],
            },
        );
        let config = Config {
            mode: "LAB_ONLY".into(),
            authority_id: "separate-authority".into(),
            organization: "org-a".into(),
            issuer_public_key: signer.public_key().as_ref().to_vec(),
            checkpoint: Checkpoint {
                revision: 1,
                document_sha256: kvp_policy::fingerprint(&first.document),
            },
            store: dir.path().join("authority.journal"),
            server_certificate: dir.path().join("server.der"),
            server_key: dir.path().join("server.pk8"),
            client_ca: dir.path().join("ca.der"),
            publisher_sha256: kvp_policy::fingerprint(&publisher.0),
            reader_sha256: kvp_policy::fingerprint(&reader.0),
        };
        std::fs::write(&config.server_certificate, server.0).unwrap();
        std::fs::write(&config.server_key, server.1).unwrap();
        std::fs::write(&config.client_ca, ca.der()).unwrap();
        let mut bytes = serde_json::to_vec(&first).unwrap();
        bytes.push(b'\n');
        std::fs::write(&config.store, bytes).unwrap();
        let config_path = dir.path().join("config.json");
        std::fs::write(&config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        Self {
            _dir: dir,
            config,
            config_path,
            ca: ca.der().to_vec(),
            publisher,
            reader,
            stranger,
            expired,
            wrong_usage,
            signer,
            first,
        }
    }
    fn sign(signer: &Ed25519KeyPair, statement: &Statement) -> Publication {
        let document = serde_json::to_vec(statement).unwrap();
        let signature = signer.sign(&signing_message(&document)).as_ref().to_vec();
        Publication {
            document,
            signature,
        }
    }
    fn next(&self, previous: &Publication, revision: u64, revoked: Vec<String>) -> Publication {
        let mut s: Statement = serde_json::from_slice(&previous.document).unwrap();
        s.revision = revision;
        s.previous_sha256 = kvp_policy::fingerprint(&previous.document);
        s.publication_id = format!("{revision:064x}");
        s.revoked_certificates = revoked;
        Self::sign(&self.signer, &s)
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_kvp-policy-authority-lab"));
        cmd.args(["--lab-only", "LAB_ONLY", "--config"])
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd
    }
    fn start(&self) -> Process {
        let mut child = self.command().spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        // Le garde récolte aussi un enfant en cas de panic avant readiness.
        let mut process = Process {
            child,
            address: "127.0.0.1:0".parse().unwrap(),
        };
        let line = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ready["activation"], "unavailable");
        process.address = ready["address"].as_str().unwrap().parse().unwrap();
        process
    }
    fn client(&self, identity: &(Vec<u8>, Vec<u8>)) -> LabClient {
        LabClient::new(
            self.config.clone(),
            self.ca.clone(),
            identity.0.clone(),
            identity.1.clone(),
        )
        .unwrap()
    }
    fn query(&self, revision: u64, nonce: char) -> Request {
        Request::Observe {
            organization: "org-a".into(),
            revision,
            policy_sha256: "a".repeat(64),
            certificate_sha256: "e".repeat(64),
            nonce: nonce.to_string().repeat(64),
        }
    }
}

#[tokio::test]
async fn separate_process_mtls_roles_revocation_crash_and_restart() {
    let f = Fixture::new();
    let process = f.start();
    let publisher = f.client(&f.publisher);
    let reader = f.client(&f.reader);
    let stranger = f.client(&f.stranger);
    assert_eq!(
        reader
            .exchange(process.address, f.query(1, '1'))
            .await
            .unwrap()
            .status,
        "current"
    );
    assert_eq!(
        stranger
            .exchange(process.address, f.query(1, '2'))
            .await
            .unwrap()
            .status,
        "forbidden"
    );
    assert_eq!(
        publisher
            .exchange(process.address, f.query(1, '3'))
            .await
            .unwrap()
            .status,
        "forbidden"
    );
    let next = f.next(&f.first, 2, vec!["e".repeat(64)]);
    assert_eq!(
        reader
            .exchange(
                process.address,
                Request::Publish {
                    publication: next.clone()
                }
            )
            .await
            .unwrap()
            .status,
        "forbidden"
    );
    let mut bad = next.clone();
    bad.signature[0] ^= 1;
    assert_eq!(
        publisher
            .exchange(process.address, Request::Publish { publication: bad })
            .await
            .unwrap()
            .status,
        "invalid"
    );
    assert_eq!(
        publisher
            .exchange(
                process.address,
                Request::Publish {
                    publication: next.clone()
                }
            )
            .await
            .unwrap()
            .status,
        "published"
    );
    assert_eq!(
        publisher
            .exchange(
                process.address,
                Request::Publish {
                    publication: next.clone()
                }
            )
            .await
            .unwrap()
            .status,
        "unchanged"
    );
    assert_eq!(
        reader
            .exchange(process.address, f.query(1, '4'))
            .await
            .unwrap()
            .status,
        "conflict"
    );
    let revoked = reader
        .exchange(process.address, f.query(2, '5'))
        .await
        .unwrap();
    assert_eq!(revoked.status, "revoked");
    assert_eq!(revoked.nonce, Some("5".repeat(64)));
    assert_eq!(revoked.publication.unwrap().document, next.document);
    let mut other_org = f.query(2, '6');
    if let Request::Observe { organization, .. } = &mut other_org {
        *organization = "org-b".into();
    }
    assert_eq!(
        reader
            .exchange(process.address, other_org)
            .await
            .unwrap()
            .status,
        "forbidden"
    );
    // Aucun processus moteur n'existe dans ce banc ; l'ACK a persisté au crash.
    drop(process);
    let restarted = f.start();
    assert_eq!(
        publisher
            .exchange(
                restarted.address,
                Request::Publish {
                    publication: f.first.clone()
                }
            )
            .await
            .unwrap()
            .status,
        "conflict"
    );
    assert_eq!(
        reader
            .exchange(restarted.address, f.query(2, '7'))
            .await
            .unwrap()
            .status,
        "revoked"
    );
    let revoke_reader = f.next(&next, 3, vec![f.config.reader_sha256.clone()]);
    assert_eq!(
        publisher
            .exchange(
                restarted.address,
                Request::Publish {
                    publication: revoke_reader
                }
            )
            .await
            .unwrap()
            .status,
        "published"
    );
    assert_eq!(
        reader
            .exchange(restarted.address, f.query(3, '8'))
            .await
            .unwrap()
            .status,
        "forbidden"
    );
    // Un second processus sur le même stockage est réellement refusé.
    let status = f.command().status().unwrap();
    assert!(!status.success());
    let old_address = restarted.address;
    drop(restarted);
    assert!(reader.exchange(old_address, f.query(3, '9')).await.is_err());
}

#[tokio::test]
async fn tls_invalid_identity_unsigned_request_expiration_and_bad_startup() {
    let f = Fixture::new();
    let process = f.start();
    for identity in [&f.expired, &f.wrong_usage] {
        assert!(f
            .client(identity)
            .exchange(process.address, f.query(1, '1'))
            .await
            .is_err());
    }
    let untrusted = Fixture::new();
    let untrusted_client = f.client(&untrusted.reader);
    assert!(untrusted_client
        .exchange(process.address, f.query(1, '1'))
        .await
        .is_err());
    let wrong_ca = LabClient::new(
        f.config.clone(),
        untrusted.ca.clone(),
        f.reader.0.clone(),
        f.reader.1.clone(),
    )
    .unwrap();
    assert!(wrong_ca
        .exchange(process.address, f.query(1, '1'))
        .await
        .is_err());
    let mut wrong_pin = f.config.clone();
    wrong_pin.server_certificate = untrusted.config.server_certificate.clone();
    let wrong_pin_client = LabClient::new(
        wrong_pin,
        f.ca.clone(),
        f.reader.0.clone(),
        f.reader.1.clone(),
    )
    .unwrap();
    assert!(wrong_pin_client
        .exchange(process.address, f.query(1, '1'))
        .await
        .is_err());
    // Pas de certificat client : rustls doit rejeter avant la réponse RPC.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(f.ca.clone())).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let without_identity = tokio::time::timeout(Duration::from_secs(4), async {
        let c = endpoint
            .connect(process.address, "localhost")
            .unwrap()
            .await?;
        let (mut send, mut recv) = c.open_bi().await?;
        send.write_all(&serde_json::to_vec(&f.query(1, '2')).unwrap())
            .await?;
        send.finish()?;
        recv.read_to_end(65_536).await.map(|_| ())?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await;
    assert!(!matches!(without_identity, Ok(Ok(()))));
    let publisher = f.client(&f.publisher);
    let reader = f.client(&f.reader);
    let mut short: Statement = serde_json::from_slice(&f.first.document).unwrap();
    short.revision = 2;
    short.publication_id = "2".repeat(64);
    short.previous_sha256 = kvp_policy::fingerprint(&f.first.document);
    short.expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 2;
    assert_eq!(
        publisher
            .exchange(
                process.address,
                Request::Publish {
                    publication: Fixture::sign(&f.signer, &short)
                }
            )
            .await
            .unwrap()
            .status,
        "published"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        reader
            .exchange(process.address, f.query(2, '3'))
            .await
            .unwrap()
            .status,
        "unavailable"
    );
    drop(process);
    // État tronqué : pas de readiness et jamais de recréation implicite.
    std::fs::write(&f.config.store, b"partial").unwrap();
    assert!(!f.command().status().unwrap().success());
    assert_eq!(std::fs::read(&f.config.store).unwrap(), b"partial");
}

async fn raw_rpc(
    f: &Fixture,
    address: SocketAddr,
    bytes: Vec<u8>,
    alpn: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(f.ca.clone()))?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_client_auth_cert(
        vec![CertificateDer::from(f.reader.0.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(f.reader.1.clone())),
    )?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let result = tokio::time::timeout(Duration::from_secs(4), async {
        let connection = endpoint.connect(address, "localhost")?.await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&bytes).await?;
        send.finish()?;
        let bytes = recv.read_to_end(65_536).await?;
        // Une fermeture peut rendre un flux vide selon l'ordonnancement QUIC ;
        // aucun octet incomplet/vide ne constitue une réponse RPC acceptée.
        let _: kvp_server::policy_authority_lab::Reply = serde_json::from_slice(&bytes)?;
        Ok::<_, Box<dyn std::error::Error>>(bytes)
    })
    .await??;
    Ok(result)
}

#[tokio::test]
async fn malformed_oversized_and_protocol_downgrade_refused_without_poisoning_authority() {
    let f = Fixture::new();
    let process = f.start();
    for (index, bytes) in [
        b"{}".to_vec(),
        br#"{"operation":"observe","operation":"publish"}"#.to_vec(),
        br#"{"operation":"observe","unknown":true}"#.to_vec(),
        br#"{"operation":"connect"}"#.to_vec(),
        vec![b'x'; 65_537],
    ]
    .into_iter()
    .enumerate()
    {
        let result = raw_rpc(&f, process.address, bytes, ALPN).await;
        assert!(result.is_err(), "cas {index}: {result:?}");
    }
    assert!(raw_rpc(
        &f,
        process.address,
        serde_json::to_vec(&f.query(1, 'a')).unwrap(),
        b"kvp/1"
    )
    .await
    .is_err());
    let reader = f.client(&f.reader);
    let first = reader
        .observe(
            process.address,
            "org-a".into(),
            1,
            "a".repeat(64),
            "e".repeat(64),
        )
        .await
        .unwrap();
    let second = reader
        .observe(
            process.address,
            "org-a".into(),
            1,
            "a".repeat(64),
            "e".repeat(64),
        )
        .await
        .unwrap();
    assert_eq!(first.status, "current");
    assert_ne!(first.nonce, second.nonce);
}

#[tokio::test]
async fn tls_key_cannot_be_reused_as_authority_issuer_and_listener_stays_loopback() {
    use kvp_server::policy_authority_lab::transport;
    let mut f = Fixture::new();
    assert!(transport::bind(&f.config, "0.0.0.0:0".parse().unwrap()).is_err());
    let tls_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = params.self_signed(&tls_key).unwrap();
    let private = tls_key.serialize_der();
    std::fs::write(&f.config.server_key, &private).unwrap();
    std::fs::write(&f.config.server_certificate, certificate.der()).unwrap();
    // Certificat/clé TLS Ed25519 valides avec l'issuer distinct initial.
    let endpoint = transport::bind(&f.config, "127.0.0.1:0".parse().unwrap()).unwrap();
    drop(endpoint);
    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&private).unwrap();
    f.config.issuer_public_key = pair.public_key().as_ref().to_vec();
    assert!(transport::bind(&f.config, "127.0.0.1:0".parse().unwrap()).is_err());
    f.config.reader_sha256 = f.config.publisher_sha256.clone();
    assert!(f.config.validate().is_err());
}
