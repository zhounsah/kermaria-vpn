//! LAB_ONLY : trois processus sur loopback, trames Ethernet simulées.
use kvp_server::{Binding, Policy, Rule, VerifiedPolicy};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

struct Process {
    child: Child,
    input: Option<ChildStdin>,
    output: Receiver<String>,
    errors: Receiver<String>,
}
impl Process {
    fn spawn(exe: &str, args: &[String]) -> Self {
        Self::spawn_with_env(exe, args, &[])
    }
    fn spawn_with_env(exe: &str, args: &[String], variables: &[(&str, &str)]) -> Self {
        let mut child = Command::new(exe)
            .args(args)
            .env_remove("KVPN_LAB_SHUTDOWN_STDIN")
            .env_remove("KVPN_LAB_SERVER_KEY_STDIN")
            .envs(variables.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        fn lines(stream: impl std::io::Read + Send + 'static) -> Receiver<String> {
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            });
            rx
        }
        let output = lines(child.stdout.take().unwrap());
        let errors = lines(child.stderr.take().unwrap());
        Self {
            child,
            input: Some(input),
            output,
            errors,
        }
    }
    fn line(&self) -> String {
        self.output
            .recv_timeout(Duration::from_secs(15))
            .expect("sortie du processus")
    }
    fn event(&self, name: &str) -> String {
        loop {
            let event = self
                .errors
                .recv_timeout(Duration::from_secs(15))
                .expect("événement du serveur");
            if event.contains(name) {
                return event;
            }
        }
    }
    fn send(&mut self, command: &str) {
        writeln!(self.input.as_mut().unwrap(), "{command}").unwrap();
        self.input.as_mut().unwrap().flush().unwrap();
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn write(dir: &Path, name: &str, data: &[u8]) -> String {
    let path = dir.join(name);
    std::fs::write(&path, data).unwrap();
    path.to_string_lossy().into_owned()
}
fn ethernet(source: u8, destination: [u8; 6], kind: u16) -> Vec<u8> {
    let mut f = vec![0; 60];
    f[..6].copy_from_slice(&destination);
    f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, source]);
    f[12..14].copy_from_slice(&kind.to_be_bytes());
    f
}
fn hex(frame: &[u8]) -> String {
    frame.iter().map(|v| format!("{v:02x}")).collect()
}

struct Fixture {
    _dir: tempfile::TempDir,
    paths: Vec<String>,
    policy: Policy,
    signing: Ed25519KeyPair,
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
        let issue = |name: &str, usage: ExtendedKeyUsagePurpose| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            (cert.der().to_vec(), key.serialize_der())
        };
        let (server, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let (a, a_key) = issue("client-a", ExtendedKeyUsagePurpose::ClientAuth);
        let (b, b_key) = issue("client-b", ExtendedKeyUsagePurpose::ClientAuth);
        let (c, c_key) = issue("client-c", ExtendedKeyUsagePurpose::ClientAuth);
        let signing = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signing = Ed25519KeyPair::from_pkcs8(signing.as_ref()).unwrap();
        let policy = Policy {
            version: 2,
            lab_only: true,
            organization_id: "org-a".into(),
            revision: 1,
            issued_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 1,
            expires_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600,
            revoked_subjects: vec![],
            router: None,
            ethernet_segments: Vec::new(),
            local_account_freshness: Vec::new(),
            ip_access_rules: None,
            peer_unicast_quotas: Vec::new(),
            max_sessions: 2,
            queue_capacity: 4,
            bindings: vec![
                Binding {
                    certificate_der: a.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 1,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 1],
                    max_unicast_frames_per_second: None,
                },
                Binding {
                    certificate_der: b.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 2,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 2],
                    max_unicast_frames_per_second: None,
                },
                Binding {
                    certificate_der: c.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 3,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 3],
                    max_unicast_frames_per_second: None,
                },
            ],
            rules: vec![
                Rule {
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    from_port: 1,
                    to_port: 2,
                },
                Rule {
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    from_port: 2,
                    to_port: 1,
                },
            ],
        };
        write(dir.path(), "journal-key", &[7u8; 32]);
        // Le magasin Windows exige un fichier préexistant.
        write(dir.path(), "revisions.log", &[]);
        write(dir.path(), "control.log", &[]);
        let json = serde_json::to_vec(&policy).unwrap();
        let sig = signing.sign(&json);
        let paths = vec![
            write(dir.path(), "server.der", &server),
            write(dir.path(), "server-key.der", &server_key),
            write(dir.path(), "ca.der", ca.der().as_ref()),
            write(dir.path(), "policy.json", &json),
            write(dir.path(), "signature.bin", sig.as_ref()),
            write(dir.path(), "public.bin", signing.public_key().as_ref()),
            write(dir.path(), "a.der", &a),
            write(dir.path(), "a-key.der", &a_key),
            write(dir.path(), "b.der", &b),
            write(dir.path(), "b-key.der", &b_key),
            write(dir.path(), "c.der", &c),
            write(dir.path(), "c-key.der", &c_key),
        ];
        Self {
            _dir: dir,
            paths,
            policy,
            signing,
        }
    }
    fn server(&self) -> Process {
        let mut args = vec!["127.0.0.1:0".into()];
        args.extend(self.paths[..6].iter().cloned());
        let state = self
            ._dir
            .path()
            .join("revisions.log")
            .to_string_lossy()
            .into_owned();
        Process::spawn_with_env(
            env!("CARGO_BIN_EXE_kvp-server-lab"),
            &args,
            &[
                ("KVPN_LAB_POLICY_ORGANIZATION", "org-a"),
                ("KVPN_LAB_POLICY_STATE", &state),
                (
                    "KVPN_LAB_POLICY_JOURNAL_KEY",
                    &self._dir.path().join("journal-key").to_string_lossy(),
                ),
            ],
        )
    }
    fn server_with_status(&self) -> Process {
        let mut args = vec!["127.0.0.1:0".into()];
        args.extend(self.paths[..6].iter().cloned());
        let state = self
            ._dir
            .path()
            .join("revisions.log")
            .to_string_lossy()
            .into_owned();
        Process::spawn_with_env(
            env!("CARGO_BIN_EXE_kvp-server-lab"),
            &args,
            &[
                ("KVPN_LAB_POLICY_ORGANIZATION", "org-a"),
                ("KVPN_LAB_POLICY_STATE", &state),
                (
                    "KVPN_LAB_POLICY_JOURNAL_KEY",
                    &self._dir.path().join("journal-key").to_string_lossy(),
                ),
                (
                    "KVPN_LAB_ENGINE_TOKEN",
                    "status-token-for-lab-only-1234567890",
                ),
                ("KVPN_LAB_ENGINE_ORGANIZATION", "org-a"),
                ("KVPN_LAB_ENGINE_PORT", "0"),
            ],
        )
    }
    fn server_with_control_status(&self) -> Process {
        let mut args = vec!["127.0.0.1:0".into()];
        args.extend(self.paths[..6].iter().cloned());
        let state = self
            ._dir
            .path()
            .join("revisions.log")
            .to_string_lossy()
            .into_owned();
        let control = self
            ._dir
            .path()
            .join("control.log")
            .to_string_lossy()
            .into_owned();
        Process::spawn_with_env(
            env!("CARGO_BIN_EXE_kvp-server-lab"),
            &args,
            &[
                ("KVPN_LAB_POLICY_ORGANIZATION", "org-a"),
                ("KVPN_LAB_POLICY_STATE", &state),
                (
                    "KVPN_LAB_POLICY_JOURNAL_KEY",
                    &self._dir.path().join("journal-key").to_string_lossy(),
                ),
                (
                    "KVPN_LAB_ENGINE_TOKEN",
                    "status-token-for-lab-only-1234567890",
                ),
                ("KVPN_LAB_ENGINE_ORGANIZATION", "org-a"),
                ("KVPN_LAB_ENGINE_PORT", "0"),
                (
                    "KVPN_LAB_CONTROL_TOKEN",
                    "control-token-for-lab-only-123456789",
                ),
                ("KVPN_LAB_CONTROL_ORGANIZATION", "org-a"),
                ("KVPN_LAB_CONTROL_JOURNAL", &control),
            ],
        )
    }
    fn publish(&self, policy: &Policy) {
        let document = serde_json::to_vec(policy).unwrap();
        std::fs::write(&self.paths[4], self.signing.sign(&document).as_ref()).unwrap();
        std::fs::write(&self.paths[3], document).unwrap();
    }
    fn client(&self, addr: &str, index: usize, org: &str) -> Process {
        self.client_hub(addr, index, org, "lab")
    }
    fn client_hub(&self, addr: &str, index: usize, org: &str, hub: &str) -> Process {
        let args = vec![
            addr.into(),
            "localhost".into(),
            self.paths[2].clone(),
            self.paths[index].clone(),
            self.paths[index + 1].clone(),
            org.into(),
            hub.into(),
        ];
        Process::spawn(env!("CARGO_BIN_EXE_kvp-probe-lab"), &args)
    }
}

#[test]
#[cfg(unix)]
fn interrupt_closes_live_server_and_releases_udp_socket() {
    let fixture = Fixture::new();
    let mut server = fixture.server();
    let ready = server.line();
    let address = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let client = fixture.client(address, 6, "org-a");
    assert_eq!(client.line(), "LAB_ONLY CONNECTED");
    assert_eq!(
        unsafe { libc::kill(server.child.id() as i32, libc::SIGINT) },
        0
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "arrêt serveur expiré");
        thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "arrêt serveur : {status}");
    std::net::UdpSocket::bind(address).expect("socket UDP non libérée");
}

#[test]
fn stdin_shutdown_is_opt_in_and_closes_listener() {
    for (flag, command, expected_success) in [
        (true, Some(1), true),
        (true, Some(2), false),
        (true, None, true),
        (false, Some(1), true),
    ] {
        let fixture = Fixture::new();
        let mut args = vec!["127.0.0.1:0".into()];
        args.extend(fixture.paths[..6].iter().cloned());
        let state = fixture
            ._dir
            .path()
            .join("revisions.log")
            .to_string_lossy()
            .into_owned();
        let key = fixture
            ._dir
            .path()
            .join("journal-key")
            .to_string_lossy()
            .into_owned();
        let mut env = vec![
            ("KVPN_LAB_POLICY_ORGANIZATION", "org-a"),
            ("KVPN_LAB_POLICY_STATE", state.as_str()),
            ("KVPN_LAB_POLICY_JOURNAL_KEY", key.as_str()),
        ];
        if flag {
            env.push(("KVPN_LAB_SHUTDOWN_STDIN", "LAB_ONLY"));
        }
        let mut server = Process::spawn_with_env(env!("CARGO_BIN_EXE_kvp-server-lab"), &args, &env);
        let ready = server.line();
        let address = ready.strip_prefix("LAB_ONLY READY ").unwrap();
        if let Some(command) = command {
            server
                .input
                .as_mut()
                .unwrap()
                .write_all(&[command])
                .unwrap();
            server.input.as_mut().unwrap().flush().unwrap();
        } else {
            drop(server.input.take());
        }
        if !flag {
            thread::sleep(Duration::from_millis(250));
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "stdin ne doit pas arrêter le mode historique"
            );
            continue;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = server.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "arrêt stdin expiré");
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            status.success(),
            expected_success,
            "statut inattendu : {status}"
        );
        std::net::UdpSocket::bind(address).expect("socket UDP non libérée");
    }
}

#[test]
fn stdin_shutdown_refuses_key_stdin_before_loading_files() {
    let output = Command::new(env!("CARGO_BIN_EXE_kvp-server-lab"))
        .args([
            "127.0.0.1:0",
            "missing-cert",
            "-",
            "missing-ca",
            "missing-policy",
            "missing-signature",
            "missing-public",
        ])
        .env("KVPN_LAB_SHUTDOWN_STDIN", "LAB_ONLY")
        .env("KVPN_LAB_SERVER_KEY_STDIN", "LAB_ONLY")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("incompatible avec la clé stdin"));
}

#[test]
fn v3_binding_is_from_signed_policy_and_v2_still_exchanges_frames() {
    use quinn::crypto::rustls::QuicClientConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::sync::Arc;

    let f = Fixture::new();
    let server = f.server();
    let ready = server.line();
    let addr: std::net::SocketAddr = ready
        .strip_prefix("LAB_ONLY READY ")
        .unwrap()
        .parse()
        .unwrap();
    let mut legacy = f.client(&addr.to_string(), 8, "org-a");
    assert_eq!(legacy.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(std::fs::read(&f.paths[2]).unwrap()))
            .unwrap();
        let cert = std::fs::read(&f.paths[6]).unwrap();
        let key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(std::fs::read(&f.paths[7]).unwrap()).into();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![CertificateDer::from(cert.clone())], key)
            .unwrap();
        tls.alpn_protocols = vec![b"kermaria-lab/3".to_vec()];
        tls.enable_early_data = false;
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).unwrap(),
        )));
        let connection = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let nonce = [0x5a; 16];
        let mut request = b"KVP3\x00\x03\x05\x03".to_vec();
        request.extend_from_slice(&nonce);
        request.extend_from_slice(b"org-alab");
        send.write_all(&request).await.unwrap();
        let mut response = [0u8; 102];
        tokio::time::timeout(Duration::from_secs(5), recv.read_exact(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&response[..8], b"KVA3\x03\x01\x00\x00");
        assert_eq!(&response[8..24], &nonce);
        assert_eq!(&response[24..30], &f.policy.bindings[0].source_mac);
        assert_eq!(u16::from_be_bytes(response[30..32].try_into().unwrap()), 10);
        assert_eq!(u32::from_be_bytes(response[32..36].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_be_bytes(response[36..44].try_into().unwrap()),
            f.policy.revision
        );
        assert_eq!(
            u64::from_be_bytes(response[44..52].try_into().unwrap()),
            f.policy.expires_at
        );
        assert_ne!(&response[52..68], &[0; 16]);
        assert_eq!(
            &response[68..100],
            ring::digest::digest(&ring::digest::SHA256, &cert).as_ref()
        );
        assert_eq!(&response[100..102], &[5, 3]);
        let mut scope = [0u8; 8];
        recv.read_exact(&mut scope).await.unwrap();
        assert_eq!(&scope, b"org-alab");
        server.event("session_open");
        let frame = ethernet(1, [255; 6], 0x0806);
        send.write_all(&(frame.len() as u16).to_be_bytes())
            .await
            .unwrap();
        send.write_all(&frame).await.unwrap();
        legacy.send("RECV");
        assert_eq!(legacy.line(), format!("FRAME {}", hex(&frame)));

        // The same certificate cannot use another organization, and a
        // second live connection cannot reserve the already owned port.
        for (org, nonce, magic) in [
            ("org-a", [0u8; 16], b"KVP3"),
            ("org-a", [0x7a; 16], b"KVP2"),
            ("org-b", [0x7a; 16], b"KVP3"),
            ("org-a", [0x7a; 16], b"KVP3"),
        ] {
            let second = endpoint.connect(addr, "localhost").unwrap().await.unwrap();
            let (mut s, mut r) = second.open_bi().await.unwrap();
            let mut req = magic.to_vec();
            req.extend_from_slice(b"\x00\x03\x05\x03");
            req.extend_from_slice(&nonce);
            req.extend_from_slice(org.as_bytes());
            req.extend_from_slice(b"lab");
            s.write_all(&req).await.unwrap();
            let mut one = [0u8; 1];
            assert!(
                tokio::time::timeout(Duration::from_secs(5), r.read_exact(&mut one))
                    .await
                    .unwrap()
                    .is_err()
            );
            second.close(0u8.into(), b"test done");
        }
        connection.close(0u8.into(), b"test done");
        endpoint.close(0u8.into(), b"test done");
    });
}

#[test]
fn signature_is_required_and_invalid_topologies_fail_closed() {
    let f = Fixture::new();
    let doc = std::fs::read(&f.paths[3]).unwrap();
    let sig = std::fs::read(&f.paths[4]).unwrap();
    let key = std::fs::read(&f.paths[5]).unwrap();
    let verify = |document: &[u8], signature: &[u8], key: &[u8]| {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("state"), []).unwrap();
        let mut store =
            kvp_policy::RevisionStore::open(&tmp.path().join("state"), "org-a", key, &[7; 32])
                .unwrap();
        VerifiedPolicy::verify_and_commit(
            document,
            signature,
            key,
            "org-a",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            &mut store,
        )
    };
    assert!(verify(&doc, &sig, &key).is_ok());
    let mut changed = doc.clone();
    changed.push(b' ');
    assert!(verify(&changed, &sig, &key).is_err());
    assert!(verify(&doc, &[0; 64], &key).is_err());
    assert_eq!(f.policy.max_sessions, 2);
    let signing = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signing = Ed25519KeyPair::from_pkcs8(signing.as_ref()).unwrap();
    let mut invalid = f.policy.clone();
    invalid.bindings[1].port_id = invalid.bindings[0].port_id;
    let invalid = serde_json::to_vec(&invalid).unwrap();
    assert!(verify(
        &invalid,
        signing.sign(&invalid).as_ref(),
        signing.public_key().as_ref()
    )
    .is_err());
}

#[test]
fn two_clients_exchange_and_reconnect_with_signed_server_bindings() {
    let f = Fixture::new();
    let server = f.server();
    let ready = server.line();
    let addr = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let mut a = f.client(addr, 6, "org-a");
    assert_eq!(a.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    let mut b = f.client(addr, 8, "org-a");
    assert_eq!(b.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    let mut c = f.client(addr, 10, "org-a");
    server.event("session_quota_or_duplicate");
    let _ = writeln!(c.input.as_mut().unwrap(), "RECV");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if c.child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "le client au-delà du quota doit se fermer"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let spoof = ethernet(3, [255; 6], 0x0806);
    a.send(&format!("SEND {}", hex(&spoof)));
    assert_eq!(a.line(), "SENT");
    server.event("frame_refused");
    // Une session inactive doit survivre au délai d'inactivité QUIC habituel.
    thread::sleep(Duration::from_secs(35));
    let arp = ethernet(1, [255; 6], 0x0806);
    a.send(&format!("SEND {}", hex(&arp)));
    assert_eq!(a.line(), "SENT");
    b.send("RECV");
    assert_eq!(b.line(), format!("FRAME {}", hex(&arp)));
    let reply = ethernet(2, [2, 0, 0, 0, 0, 1], 0x0806);
    b.send(&format!("SEND {}", hex(&reply)));
    assert_eq!(b.line(), "SENT");
    a.send("RECV");
    assert_eq!(a.line(), format!("FRAME {}", hex(&reply)));
    b.send("CLOSE");
    assert_eq!(b.line(), "CLOSED");
    let purged: serde_json::Value = serde_json::from_str(&server.event("port_fdb_purged")).unwrap();
    assert_eq!(purged["port_id"], 2);
    assert_eq!(purged["entries"], 1);
    server.event("session_closed");
    let _b2 = f.client(addr, 8, "org-a");
    assert_eq!(_b2.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    let mut denied = f.client(addr, 6, "org-other");
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = denied.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "le client non autorisé doit être refusé"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    server.event("session_refused");
}

fn status_request(address: &str, token: &str, organization: &str) -> String {
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        socket,
        "GET /internal/v1/status?organization={organization} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

fn control_create_request(address: &str, id: &str) -> String {
    let body = format!(
        "{{\"organization\":\"org-a\",\"id\":\"{id}\",\"name\":\"Lab\",\"reasonHash\":\"{}\",\"key\":\"391a568f-bec0-4924-badd-94c5fa0b8caa\"}}",
        "a".repeat(64)
    );
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        socket,
        "POST /internal/v1/hubs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer control-token-for-lab-only-123456789\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ).unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

fn session_http(address: &str, method: &str, path: &str, token: &str, body: &str) -> String {
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(socket, "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn disconnect_is_generation_bound_durable_and_closes_real_quic() {
    let f = Fixture::new();
    let server = f.server_with_control_status();
    let ready = server.line();
    let quic = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let status = server.line();
    let address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    let mut client = f.client(quic, 6, "org-a");
    assert_eq!(client.line(), "LAB_ONLY CONNECTED");
    let read = |token| {
        session_http(
            address,
            "GET",
            "/internal/v1/session-targets?organization=org-a",
            token,
            "",
        )
    };
    assert!(read("status-token-for-lab-only-1234567890").starts_with("HTTP/1.1 401"));
    let targets = read("control-token-for-lab-only-123456789");
    let json: serde_json::Value =
        serde_json::from_str(targets.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let generation = json["sessions"][0]["generation"].as_str().unwrap();
    let body = format!("{{\"organization\":\"org-a\",\"id\":\"lab\",\"name\":\"1-{generation}\",\"reasonHash\":\"{}\",\"key\":\"391a568f-bec0-4924-badd-94c5fa0b8caa\"}}", "a".repeat(64));
    let call = |body: &str| {
        session_http(
            address,
            "POST",
            "/internal/v1/sessions/disconnect",
            "control-token-for-lab-only-123456789",
            body,
        )
    };
    assert!(call(&body).contains("disconnected"));
    client.send("RECV");
    let deadline = Instant::now() + Duration::from_secs(15);
    while client.child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    let mut next = f.client(quic, 6, "org-a");
    assert_eq!(next.line(), "LAB_ONLY CONNECTED");
    assert!(call(&body).contains("replayed"));
    let stale = body.replace(
        "391a568f-bec0-4924-badd-94c5fa0b8caa",
        "391a568f-bec0-4924-badd-94c5fa0b8cab",
    );
    assert!(call(&stale).starts_with("HTTP/1.1 409"));
    assert!(
        status_request(address, "status-token-for-lab-only-1234567890", "org-a")
            .contains("\"portId\":1")
    );
    next.send("CLOSE");
    assert_eq!(next.line(), "CLOSED");
    drop(next);
    drop(client);
    drop(server);
    // Le journal est exclusif sous Windows : inspecter après l'arrêt, puis
    // vérifier que son résultat reste rejouable au redémarrage ci-dessous.
    let journal = std::fs::read_to_string(f._dir.path().join("control.log")).unwrap();
    assert!(journal.contains(&format!("\"target\":\"1-{generation}\"")));
    let restarted = f.server_with_control_status();
    assert!(restarted.line().starts_with("LAB_ONLY READY "));
    let status = restarted.line();
    let address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    assert!(session_http(
        address,
        "POST",
        "/internal/v1/sessions/disconnect",
        "control-token-for-lab-only-123456789",
        &body
    )
    .contains("replayed"));
}

#[test]
fn signed_acl_validation_preserves_revision_for_corrected_document() {
    let fixture = Fixture::new();
    let server = fixture.server_with_control_status();
    assert!(server.line().starts_with("LAB_ONLY READY "));
    let status = server.line();
    let address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    let mut next = fixture.policy.clone();
    next.revision = 2;
    next.rules.push(next.rules[0].clone());
    fixture.publish(&next);
    server.event("policy_update_refused");
    next.rules.pop();
    next.bindings[1].vlan_id = 20;
    fixture.publish(&next);
    server.event("policy_update_refused");
    next.bindings[1].vlan_id = 10;
    next.rules[0].organization_id = "org-b".into();
    fixture.publish(&next);
    server.event("policy_update_refused");
    next.rules[0].organization_id = "org-a".into();
    next.rules[0].to_port = 99;
    fixture.publish(&next);
    server.event("policy_update_refused");
    next.rules[0].to_port = 2;
    fixture.publish(&next);
    server.event("policy_applied");
    assert!(
        status_request(address, "status-token-for-lab-only-1234567890", "org-b")
            .starts_with("HTTP/1.1 403")
    );
    drop(server);
    let restarted = fixture.server_with_control_status();
    assert!(restarted.line().starts_with("LAB_ONLY READY "));
}

#[test]
fn signed_hub_promotion_preserves_control_journal_on_restart() {
    let fixture = Fixture::new();
    let server = fixture.server_with_control_status();
    assert!(server.line().starts_with("LAB_ONLY READY "));
    let status = server.line();
    let address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    assert!(control_create_request(address, "empty-hub").starts_with("HTTP/1.1 201"));
    let mut next = fixture.policy.clone();
    next.revision = 2;
    next.bindings[2].hub_id = "empty-hub".into();
    fixture.publish(&next);
    server.event("policy_applied");
    let observed = status_request(address, "status-token-for-lab-only-1234567890", "org-a");
    assert!(observed.contains("\"id\":\"empty-hub\",\"ports\":[{\"id\":3"));
    drop(server);
    let restarted = fixture.server_with_control_status();
    assert!(restarted.line().starts_with("LAB_ONLY READY "));
    let status = restarted.line();
    let address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    assert!(
        status_request(address, "status-token-for-lab-only-1234567890", "org-a")
            .contains("\"id\":\"empty-hub\",\"ports\":[{\"id\":3")
    );
}

#[test]
fn real_server_status_tracks_real_session_without_cross_organization_access() {
    let fixture = Fixture::new();
    let server = fixture.server_with_status();
    let ready = server.line();
    let quic_address = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let status = server.line();
    let status_address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    assert!(status_request(status_address, "wrong", "org-a").starts_with("HTTP/1.1 401"));
    assert!(status_request(
        status_address,
        "status-token-for-lab-only-1234567890",
        "org-b"
    )
    .starts_with("HTTP/1.1 403"));
    let before = status_request(
        status_address,
        "status-token-for-lab-only-1234567890",
        "org-a",
    );
    assert!(before.starts_with("HTTP/1.1 200"));
    assert!(before.contains("\"sessions\":[]"));
    let mut client = fixture.client(quic_address, 6, "org-a");
    assert_eq!(client.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    let active = status_request(
        status_address,
        "status-token-for-lab-only-1234567890",
        "org-a",
    );
    assert!(active.contains("\"portId\":1"));
    assert!(active.contains("\"state\":\"connected\""));
    assert!(!active.contains("org-b"));
    let mut peer = fixture.client(quic_address, 8, "org-a");
    assert_eq!(peer.line(), "LAB_ONLY CONNECTED");
    let frame = arp_frame(
        [2, 0, 0, 0, 0, 1],
        [192, 0, 2, 2],
        [0; 6],
        [192, 0, 2, 3],
        false,
    );
    client.send(&format!("SEND {}", hex(&frame)));
    assert_eq!(client.line(), "SENT");
    assert_eq!(recv_frame(&mut peer), frame);
    let traffic = status_request(
        status_address,
        "status-token-for-lab-only-1234567890",
        "org-a",
    );
    assert!(traffic.contains("\"received\":\"1\""));
    assert!(traffic.contains("\"forwarded\":\"1\""));
    assert!(traffic.contains(&format!("\"receivedBytes\":\"{}\"", frame.len())));
    assert!(traffic.contains(&format!("\"forwardedBytes\":\"{}\"", frame.len())));
    peer.send("CLOSE");
    assert_eq!(peer.line(), "CLOSED");
    client.send("CLOSE");
    assert_eq!(client.line(), "CLOSED");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let after = status_request(
            status_address,
            "status-token-for-lab-only-1234567890",
            "org-a",
        );
        if after.contains("\"sessions\":[]") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "déconnexion non reflétée par le statut"
        );
        thread::sleep(Duration::from_millis(100));
    }
    drop(peer);
    drop(client);
    drop(server);
    let restarted = fixture.server_with_status();
    assert!(restarted.line().starts_with("LAB_ONLY READY "));
    let status = restarted.line();
    let address = status.strip_prefix("LAB_ONLY STATUS ").unwrap();
    let reset = status_request(address, "status-token-for-lab-only-1234567890", "org-a");
    assert!(reset.contains("\"received\":\"0\""));
    assert!(reset.contains("\"receivedBytes\":\"0\""));
}

#[test]
fn live_revocation_and_persistent_rollback_guard() {
    let f = Fixture::new();
    let server = f.server();
    let ready = server.line();
    let addr = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let mut client = f.client(addr, 6, "org-a");
    assert_eq!(client.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    let mut next = f.policy.clone();
    next.revision = 2;
    next.revoked_subjects
        .push(kvp_policy::fingerprint(&next.bindings[0].certificate_der));
    f.publish(&next);
    server.event("policy_applied");
    client.send("RECV");
    let deadline = Instant::now() + Duration::from_secs(15);
    while client.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "la session revoquee doit se fermer"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let mut denied = f.client(addr, 6, "org-a");
    let deadline = Instant::now() + Duration::from_secs(15);
    while denied.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "le client revoque doit etre refuse"
        );
        thread::sleep(Duration::from_millis(20));
    }
    f.publish(&f.policy);
    server.event("policy_update_refused");
    drop(server);
    let mut old = f.server();
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = old.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "le redemarrage avec ancienne politique doit echouer"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    f.publish(&next);
    let restarted = f.server();
    assert!(restarted.line().starts_with("LAB_ONLY READY "));
}

#[test]
fn expiration_closes_a_live_session() {
    let f = Fixture::new();
    let mut p = f.policy.clone();
    p.expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 4;
    f.publish(&p);
    let server = f.server();
    let ready = server.line();
    let addr = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let mut client = f.client(addr, 6, "org-a");
    assert_eq!(client.line(), "LAB_ONLY CONNECTED");
    server.event("session_open");
    server.event("policy_expired");
    client.send("RECV");
    let deadline = Instant::now() + Duration::from_secs(15);
    while client.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "la session expiree doit se fermer"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn policy_store_rejects_replay_conflicts_corruption_and_cross_organization() {
    use kvp_policy::{Error, RevisionStore};
    let f = Fixture::new();
    let key = f.signing.public_key().as_ref();
    let path = f._dir.path().join("guard-test");
    std::fs::write(&path, []).unwrap();
    let mut store = RevisionStore::open(&path, "org-a", key, &[7; 32]).unwrap();
    assert!(RevisionStore::open(&path, "org-a", key, &[7; 32]).is_err());
    let check = |p: &Policy, store: &mut RevisionStore, org: &str, now: u64| {
        let bytes = serde_json::to_vec(p).unwrap();
        VerifiedPolicy::verify_and_commit(
            &bytes,
            f.signing.sign(&bytes).as_ref(),
            key,
            org,
            now,
            store,
        )
    };
    let p = f.policy.clone();
    let now = p.issued_at + 1;
    let verified = check(&p, &mut store, "org-a", now).unwrap();
    assert!(verified
        .authorize("org-a", "lab", &p.bindings[0].certificate_der, now)
        .is_ok());
    assert!(verified
        .authorize("org-b", "lab", &p.bindings[0].certificate_der, now)
        .is_err());
    assert!(verified
        .authorize("org-a", "other", &p.bindings[0].certificate_der, now)
        .is_err());
    assert!(verified
        .authorize("org-a", "lab", &p.bindings[0].certificate_der, p.expires_at)
        .is_err());
    let mut changed = p.clone();
    changed.queue_capacity += 1;
    assert!(matches!(
        check(&changed, &mut store, "org-a", now),
        Err(Error::Replay)
    ));
    changed.revision = 2;
    changed.bindings[0].organization_id = "org-b".into();
    assert!(matches!(
        check(&changed, &mut store, "org-a", now),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        check(&p, &mut store, "org-b", now),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        check(&p, &mut store, "org-a", p.expires_at),
        Err(Error::Time)
    ));
    drop(store);
    // Parallel process creation may briefly retain the descriptor across fork until exec.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut reopened = loop {
        match RevisionStore::open(&path, "org-a", key, &[7; 32]) {
            Ok(store) => break store,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Err(error) => panic!("réouverture du journal impossible : {error}"),
        }
    };
    assert!(check(&p, &mut reopened, "org-a", now).is_ok());
    drop(reopened);
    std::fs::write(&path, b"partial").unwrap();
    assert!(RevisionStore::open(&path, "org-a", key, &[7; 32]).is_err());
}

#[test]
fn journal_authentication_rejects_tampering_wrong_key_and_middle_deletion() {
    use kvp_policy::RevisionStore;
    let f = Fixture::new();
    let key = f.signing.public_key().as_ref();
    let path = f._dir.path().join("integrity-test");
    std::fs::write(&path, []).unwrap();
    let mut store = RevisionStore::open(&path, "org-a", key, &[7; 32]).unwrap();
    let mut p = f.policy.clone();
    let now = p.issued_at + 1;
    for revision in 1..=3 {
        p.revision = revision;
        let bytes = serde_json::to_vec(&p).unwrap();
        VerifiedPolicy::verify_and_commit(
            &bytes,
            f.signing.sign(&bytes).as_ref(),
            key,
            "org-a",
            now,
            &mut store,
        )
        .unwrap();
    }
    drop(store);
    let original = std::fs::read_to_string(&path).unwrap();
    assert!(RevisionStore::open(&path, "org-a", key, &[8; 32]).is_err());
    let mut edited = original.clone().into_bytes();
    let offset = edited.iter().position(|b| *b == b'1').unwrap();
    edited[offset] = b'2';
    std::fs::write(&path, edited).unwrap();
    assert!(RevisionStore::open(&path, "org-a", key, &[7; 32]).is_err());
    let lines: Vec<_> = original.lines().collect();
    std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
    assert!(RevisionStore::open(&path, "org-a", key, &[7; 32]).is_err());
}

#[test]
fn signer_rotation_preserves_revision_floor_and_revokes_retired_key() {
    use kvp_policy::{Error, RevisionStore};
    let f = Fixture::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let next_key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let old = f.signing.public_key().as_ref();
    let new = next_key.public_key().as_ref();
    let both = [old, new].concat();
    let path = f._dir.path().join("rotation");
    std::fs::write(&path, []).unwrap();
    let mut store = RevisionStore::open(&path, "org-a", &both, &[7; 32]).unwrap();
    let mut p = f.policy.clone();
    let now = p.issued_at + 1;
    let doc = serde_json::to_vec(&p).unwrap();
    VerifiedPolicy::verify_and_commit(
        &doc,
        f.signing.sign(&doc).as_ref(),
        &both,
        "org-a",
        now,
        &mut store,
    )
    .unwrap();
    p.revision = 2;
    let doc2 = serde_json::to_vec(&p).unwrap();
    VerifiedPolicy::verify_and_commit(
        &doc2,
        next_key.sign(&doc2).as_ref(),
        &both,
        "org-a",
        now,
        &mut store,
    )
    .unwrap();
    drop(store);
    let mut store = RevisionStore::open(&path, "org-a", new, &[7; 32]).unwrap();
    assert!(VerifiedPolicy::verify_and_commit(
        &doc2,
        next_key.sign(&doc2).as_ref(),
        new,
        "org-a",
        now,
        &mut store
    )
    .is_ok());
    p.revision = 3;
    let doc3 = serde_json::to_vec(&p).unwrap();
    assert!(matches!(
        VerifiedPolicy::verify_and_commit(
            &doc3,
            f.signing.sign(&doc3).as_ref(),
            new,
            "org-a",
            now,
            &mut store
        ),
        Err(Error::Signature)
    ));
    assert!(matches!(
        VerifiedPolicy::verify_and_commit(
            &doc,
            f.signing.sign(&doc).as_ref(),
            &both,
            "org-a",
            now,
            &mut store
        ),
        Err(Error::Replay)
    ));
}

fn csum(bytes: &[u8]) -> u16 {
    let mut n = 0u32;
    for pair in bytes.chunks(2) {
        n += (u32::from(pair[0]) << 8) | u32::from(*pair.get(1).unwrap_or(&0));
        n = (n & 0xffff) + (n >> 16);
    }
    !(n as u16)
}
fn arp_frame(src: [u8; 6], sip: [u8; 4], dst: [u8; 6], tip: [u8; 4], reply: bool) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[..6].copy_from_slice(if reply { &dst } else { &[255; 6] });
    f[6..12].copy_from_slice(&src);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    f[14..22].copy_from_slice(if reply {
        &[0, 1, 8, 0, 6, 4, 0, 2]
    } else {
        &[0, 1, 8, 0, 6, 4, 0, 1]
    });
    f[22..28].copy_from_slice(&src);
    f[28..32].copy_from_slice(&sip);
    if reply {
        f[32..38].copy_from_slice(&dst);
    }
    f[38..42].copy_from_slice(&tip);
    f
}
fn ping_frame(
    src: [u8; 6],
    gateway: [u8; 6],
    sip: [u8; 4],
    dip: [u8; 4],
    reply: bool,
    ttl: u8,
) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[..6].copy_from_slice(&gateway);
    f[6..12].copy_from_slice(&src);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    f[16..18].copy_from_slice(&28u16.to_be_bytes());
    f[22] = ttl;
    f[23] = 1;
    f[26..30].copy_from_slice(&sip);
    f[30..34].copy_from_slice(&dip);
    let sum = csum(&f[14..34]);
    f[24..26].copy_from_slice(&sum.to_be_bytes());
    f[34] = if reply { 0 } else { 8 };
    f[38..40].copy_from_slice(&1u16.to_be_bytes());
    let sum = csum(&f[34..42]);
    f[36..38].copy_from_slice(&sum.to_be_bytes());
    f
}
fn recv_frame(client: &mut Process) -> Vec<u8> {
    client.send("RECV");
    let line = client.line();
    let hex = line.strip_prefix("FRAME ").unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn routed_two_hubs_solicited_arp_and_ttl_error_in_real_service() {
    use kvp_policy::{RouterConfig, RouterInterface, RouterNeighbor, RouterPermit};
    use std::net::Ipv4Addr;
    let f = Fixture::new();
    let mut p = f.policy.clone();
    p.bindings[1].hub_id = "remote".into();
    p.rules = vec![
        Rule {
            organization_id: "org-a".into(),
            hub_id: "lab".into(),
            from_port: 1,
            to_port: 100,
        },
        Rule {
            organization_id: "org-a".into(),
            hub_id: "lab".into(),
            from_port: 100,
            to_port: 1,
        },
        Rule {
            organization_id: "org-a".into(),
            hub_id: "remote".into(),
            from_port: 2,
            to_port: 200,
        },
        Rule {
            organization_id: "org-a".into(),
            hub_id: "remote".into(),
            from_port: 200,
            to_port: 2,
        },
    ];
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let ra = [2, 0, 0, 0, 1, 1];
    let rb = [2, 0, 0, 0, 1, 2];
    let ip = |v: [u8; 4]| Ipv4Addr::from(v);
    p.router = Some(RouterConfig {
        client_networks: vec![],
        subject_networks: vec![],
        interfaces: vec![
            RouterInterface {
                id: "a".into(),
                hub_id: "lab".into(),
                port_id: 100,
                vlan_id: 10,
                address: ip([192, 0, 2, 1]),
                network: ip([192, 0, 2, 0]),
                prefix: 24,
                mac: ra,
                mtu: 1500,
                neighbors: vec![RouterNeighbor {
                    address: ip([192, 0, 2, 2]),
                    mac: a,
                }],
            },
            RouterInterface {
                id: "b".into(),
                hub_id: "remote".into(),
                port_id: 200,
                vlan_id: 10,
                address: ip([192, 0, 3, 1]),
                network: ip([192, 0, 3, 0]),
                prefix: 24,
                mac: rb,
                mtu: 1500,
                neighbors: vec![RouterNeighbor {
                    address: ip([192, 0, 3, 2]),
                    mac: b,
                }],
            },
        ],
        permits: vec![
            RouterPermit {
                from: "a".into(),
                to: "b".into(),
            },
            RouterPermit {
                from: "b".into(),
                to: "a".into(),
            },
        ],
    });
    f.publish(&p);
    let server = f.server();
    let ready = server.line();
    let addr = ready.strip_prefix("LAB_ONLY READY ").unwrap();
    let mut ca = f.client_hub(addr, 6, "org-a", "lab");
    assert_eq!(ca.line(), "LAB_ONLY CONNECTED");
    let mut cb = f.client_hub(addr, 8, "org-a", "remote");
    assert_eq!(cb.line(), "LAB_ONLY CONNECTED");
    let req = arp_frame(a, [192, 0, 2, 2], [0; 6], [192, 0, 2, 1], false);
    ca.send(&format!("SEND {}", hex(&req)));
    assert_eq!(ca.line(), "SENT");
    let answer = recv_frame(&mut ca);
    assert_eq!(&answer[6..12], &ra);
    assert_eq!(answer[21], 2);
    let ping = ping_frame(a, ra, [192, 0, 2, 2], [192, 0, 3, 2], false, 64);
    ca.send(&format!("SEND {}", hex(&ping)));
    assert_eq!(ca.line(), "SENT");
    let arp = recv_frame(&mut cb);
    assert_eq!(arp[21], 1);
    assert_eq!(&arp[38..42], &[192, 0, 3, 2]);
    let answer = arp_frame(b, [192, 0, 3, 2], rb, [192, 0, 3, 1], true);
    cb.send(&format!("SEND {}", hex(&answer)));
    assert_eq!(cb.line(), "SENT");
    let routed = recv_frame(&mut cb);
    assert_eq!(&routed[..6], &b);
    assert_eq!(&routed[6..12], &rb);
    assert_eq!(routed[22], 63);
    assert_eq!(csum(&routed[14..34]), 0);
    let reply = ping_frame(b, rb, [192, 0, 3, 2], [192, 0, 2, 2], true, 64);
    cb.send(&format!("SEND {}", hex(&reply)));
    assert_eq!(cb.line(), "SENT");
    let arp = recv_frame(&mut ca);
    assert_eq!(arp[21], 1);
    assert_eq!(&arp[38..42], &[192, 0, 2, 2]);
    let answer = arp_frame(a, [192, 0, 2, 2], ra, [192, 0, 2, 1], true);
    ca.send(&format!("SEND {}", hex(&answer)));
    assert_eq!(ca.line(), "SENT");
    let routed = recv_frame(&mut ca);
    assert_eq!(&routed[..6], &a);
    assert_eq!(&routed[6..12], &ra);
    assert_eq!(routed[22], 63);
    assert_eq!(routed[34], 0);
    let expired = ping_frame(a, ra, [192, 0, 2, 2], [192, 0, 3, 2], false, 1);
    ca.send(&format!("SEND {}", hex(&expired)));
    assert_eq!(ca.line(), "SENT");
    let error = recv_frame(&mut ca);
    assert_eq!((error[34], error[35]), (11, 0));
    assert_eq!(csum(&error[34..70]), 0);
}

#[test]
fn invalid_l3_revision_is_not_committed_and_same_revision_can_be_corrected() {
    use kvp_policy::{RouterConfig, RouterInterface};
    let f = Fixture::new();
    let server = f.server();
    assert!(server.line().starts_with("LAB_ONLY READY "));
    let mut p = f.policy.clone();
    p.revision = 2;
    p.router = Some(RouterConfig {
        client_networks: vec![],
        subject_networks: vec![],
        interfaces: vec![RouterInterface {
            id: "bad".into(),
            hub_id: "lab".into(),
            port_id: 100,
            vlan_id: 10,
            address: [192, 0, 2, 1].into(),
            network: [192, 0, 2, 0].into(),
            prefix: 33,
            mac: [2, 0, 0, 0, 1, 1],
            mtu: 1500,
            neighbors: vec![],
        }],
        permits: vec![],
    });
    f.publish(&p);
    server.event("policy_update_refused");
    assert!(server.child.id() > 0);
    p.router = None;
    f.publish(&p);
    server.event("policy_applied");
    drop(server);
    let restarted = f.server();
    assert!(restarted.line().starts_with("LAB_ONLY READY "));
}
