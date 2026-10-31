#![cfg(unix)]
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
    input: ChildStdin,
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
            input,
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
        writeln!(self.input, "{command}").unwrap();
        self.input.flush().unwrap();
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
                },
                Binding {
                    certificate_der: b.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 2,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 2],
                },
                Binding {
                    certificate_der: c.clone(),
                    organization_id: "org-a".into(),
                    hub_id: "lab".into(),
                    port_id: 3,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 3],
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
    fn publish(&self, policy: &Policy) {
        let document = serde_json::to_vec(policy).unwrap();
        std::fs::write(&self.paths[4], self.signing.sign(&document).as_ref()).unwrap();
        std::fs::write(&self.paths[3], document).unwrap();
    }
    fn client(&self, addr: &str, index: usize, org: &str) -> Process {
        let args = vec![
            addr.into(),
            "localhost".into(),
            self.paths[2].clone(),
            self.paths[index].clone(),
            self.paths[index + 1].clone(),
            org.into(),
            "lab".into(),
        ];
        Process::spawn(env!("CARGO_BIN_EXE_kvp-probe-lab"), &args)
    }
}

#[test]
fn signature_is_required_and_invalid_topologies_fail_closed() {
    let f = Fixture::new();
    let doc = std::fs::read(&f.paths[3]).unwrap();
    let sig = std::fs::read(&f.paths[4]).unwrap();
    let key = std::fs::read(&f.paths[5]).unwrap();
    let verify = |document: &[u8], signature: &[u8], key: &[u8]| {
        let tmp = tempfile::tempdir().unwrap();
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
    let _ = writeln!(c.input, "RECV");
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
    let mut reopened = RevisionStore::open(&path, "org-a", key, &[7; 32]).unwrap();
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
