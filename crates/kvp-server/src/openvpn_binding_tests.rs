use super::*;
use crate::{build_fabric, control::ControlStore, ActiveSession, ControlConfig};
use kvp_policy::{fingerprint, openvpn::OpenVpnTunnelGrant, RevisionStore, VerifiedPolicy};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use tokio::sync::{mpsc, watch};

struct Fixture {
    _private: tempfile::TempDir,
    engine: Arc<Mutex<State>>,
    adapter: EngineBinding,
    request: Request,
    _receiver: mpsc::Receiver<crate::QueuedFrame>,
    _close_receiver: watch::Receiver<bool>,
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}
impl Fixture {
    fn new() -> Self {
        let private = tempfile::tempdir().unwrap();
        let now = crate::unix_now().unwrap();
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let store_path = private.path().join("policy");
        std::fs::File::create_new(&store_path).unwrap();
        let mut store = RevisionStore::open(
            &store_path,
            "LAB_ONLY",
            signer.public_key().as_ref(),
            &[7; 32],
        )
        .unwrap();
        let grant = OpenVpnTunnelGrant {
            provider_id: "openvpn-dev-1".into(),
            hub_id: "test".into(),
            port_id: 1,
            peer_port_id: 2,
            certificate_sha256: fingerprint(b"own"),
            peer_certificate_sha256: fingerprint(b"peer"),
            role: 1,
            image_sha256: "aa".repeat(32),
            config_sha256: "bb".repeat(32),
            connected_subnet: "10.253.125.0/30".into(),
            nonce: "cc".repeat(32),
            issued_at: now - 1,
            expires_at: now + 60,
        };
        let document = serde_json::to_vec(&json!({
            "version": 2, "lab_only": true, "organization_id": "LAB_ONLY", "revision": 1,
            "issued_at": now - 1, "expires_at": now + 60, "max_sessions": 2, "queue_capacity": 4,
            "bindings": [
                {"certificate_der": b"own", "organization_id": "LAB_ONLY", "hub_id": "test",
                 "port_id": 1, "vlan_id": 10, "source_mac": [2,0,0,0,0,1]},
                {"certificate_der": b"peer", "organization_id": "LAB_ONLY", "hub_id": "test",
                 "port_id": 2, "vlan_id": 10, "source_mac": [2,0,0,0,0,2]}
            ],
            "rules": [
                {"organization_id": "LAB_ONLY", "hub_id": "test", "from_port": 1, "to_port": 2},
                {"organization_id": "LAB_ONLY", "hub_id": "test", "from_port": 2, "to_port": 1}
            ],
            "revoked_subjects": [], "openvpn_tunnels": [grant]
        }))
        .unwrap();
        let signature = signer.sign(&document);
        let verified = VerifiedPolicy::verify_and_commit(
            &document,
            signature.as_ref(),
            signer.public_key().as_ref(),
            "LAB_ONLY",
            now,
            &mut store,
        )
        .unwrap();
        let (fabric, _) = build_fabric(verified.policy()).unwrap();
        let token = "test".repeat(16);
        std::fs::File::create_new(private.path().join("control")).unwrap();
        let control = ControlStore::open(ControlConfig {
            organization_id: "LAB_ONLY".into(),
            token: token.clone(),
            journal_path: private.path().join("control"),
        })
        .unwrap();
        let (sender, receiver) = mpsc::channel(2);
        let (close, close_receiver) = watch::channel(false);
        let engine = Arc::new(Mutex::new(State {
            fabric,
            sessions: [(
                ("LAB_ONLY".into(), "test".into(), 1),
                ActiveSession {
                    sender,
                    generation: [3; 16],
                    certificate_sha256: Some(
                        ring::digest::digest(&ring::digest::SHA256, b"own")
                            .as_ref()
                            .try_into()
                            .unwrap(),
                    ),
                    identity: crate::SessionIdentity::Certificate,
                    admitted: true,
                    admission_expires_at: Some(now + 60),
                    closer: Some(CloseHandle::Tls(close)),
                    transport: "tls_tcp",
                    listener_id: "fixture".into(),
                },
            )]
            .into(),
            start: Instant::now(),
            bridge_senders: Default::default(),
            bridge_counters: Default::default(),
            delivery_rejections: Default::default(),
            certificate_authority_sha256: None,
            epoch: 0,
            policy: verified.policy().clone(),
            policy_document: document.clone(),
            policy_signature: signature.as_ref().to_vec(),
            verified_policy: Some(verified),
            revision_store: Some(Arc::new(Mutex::new(store))),
            control: Some(control),
            router: None,
            provider_runs: Default::default(),
            listeners: None,
            commercial_listener: None,
        }));
        let adapter = EngineBinding {
            engine: Arc::downgrade(&engine),
            token_hash: fingerprint(token.as_bytes()),
            target: ("test".into(), 1, [3; 16]),
            owner: None,
        };
        let request = Request {
            domain: "KERMARIA_OPENVPN_MTLS_BINDING_V1",
            challenge: [1; 32],
            policy: PolicyBinding {
                organization: "LAB_ONLY".into(),
                revision: 1,
                document_sha256: fingerprint(&document),
                grant,
            },
            stage: Stage::BeforeSpawn,
            process: None,
            tls: None,
            session: None,
        };
        Self {
            _private: private,
            engine,
            adapter,
            request,
            _receiver: receiver,
            _close_receiver: close_receiver,
        }
    }

    fn authenticate(&mut self) -> SessionIdentity {
        let allowed = self.adapter.attest(&self.request, deadline()).unwrap();
        assert_eq!(allowed.request_sha256, self.request.digest().unwrap());
        assert_eq!(allowed.identity.generation, [3; 16]);
        assert_eq!(
            allowed.identity.principal,
            format!("x509:{}", fingerprint(b"own"))
        );
        let identity = allowed.identity;
        self.request.session = Some(identity.clone());
        identity
    }

    fn suspended(&mut self) -> SessionIdentity {
        let identity = self.authenticate();
        self.request.stage = Stage::Suspended;
        self.request.challenge[0] += 1;
        self.request.process = Some(ProcessIdentity {
            pid: 42,
            creation_time: 21,
        });
        self.adapter.attest(&self.request, deadline()).unwrap();
        identity
    }
}

#[test]
fn denies_inactive_worker_different_certificate_unsigned_grant_and_old_revision() {
    let mut fixture = Fixture::new();
    for change in [
        "certificate",
        "grant",
        "policy",
        "deadline",
        "non-tls",
        "closed",
        "not-admitted",
    ] {
        let mut request = fixture.request.clone();
        let end = match change {
            "deadline" => Instant::now(),
            _ => deadline(),
        };
        let mut state = fixture.engine.lock().unwrap();
        let session = state.sessions.values_mut().next().unwrap();
        match change {
            "certificate" => session.certificate_sha256 = Some([9; 32]),
            "grant" => request.policy.grant.config_sha256 = "11".repeat(32),
            "policy" => request.policy.revision += 1,
            "non-tls" => session.transport = "quic_udp",
            "closed" => session.closer.as_ref().unwrap().close(),
            "not-admitted" => session.admitted = false,
            "deadline" => (),
            _ => unreachable!(),
        }
        let hash = session.certificate_sha256;
        drop(state);
        assert!(fixture.adapter.attest(&request, end).is_err(), "{change}");
        let mut state = fixture.engine.lock().unwrap();
        let session = state.sessions.values_mut().next().unwrap();
        if change == "certificate" {
            assert_ne!(hash.unwrap(), [0; 32]);
            session.certificate_sha256 = Some(
                ring::digest::digest(&ring::digest::SHA256, b"own")
                    .as_ref()
                    .try_into()
                    .unwrap(),
            );
        }
        session.admitted = true;
        session.transport = "tls_tcp";
        if let Some(CloseHandle::Tls(close)) = session.closer.as_ref() {
            close.send_replace(false);
        }
    }
    fixture.authenticate();
}

#[test]
fn replaced_generation_denies_even_if_same_cert_and_teardown_stays_correlated() {
    let mut fixture = Fixture::new();
    let identity = fixture.suspended();
    let mut state = fixture.engine.lock().unwrap();
    state.sessions.values_mut().next().unwrap().generation = [4; 16];
    drop(state);
    fixture.request.stage = Stage::Held;
    fixture.request.challenge[0] += 1;
    assert!(fixture
        .adapter
        .attest(&fixture.request, deadline())
        .is_err());
    fixture.request.stage = Stage::Teardown;
    fixture.request.challenge[0] += 1;

    let mut wrong_process = fixture.request.clone();
    wrong_process.process.as_mut().unwrap().creation_time += 1;
    assert!(fixture
        .adapter
        .record_teardown(&wrong_process, &identity, deadline())
        .is_err());
    let ack = fixture
        .adapter
        .record_teardown(&fixture.request, &identity, deadline())
        .unwrap();
    assert_eq!(ack, fixture.request.digest().unwrap());
    assert!(fixture
        .adapter
        .record_teardown(&fixture.request, &identity, deadline())
        .is_err());
    let mut state = fixture.engine.lock().unwrap();
    let records = state
        .control
        .as_mut()
        .unwrap()
        .test_journal_bytes()
        .unwrap();
    assert!(String::from_utf8_lossy(&records).contains(STOP_ACTION));
    assert_eq!(state.sessions.values().next().unwrap().generation, [4; 16]);
    drop(state.control.take());
    ControlStore::open(ControlConfig {
        organization_id: "LAB_ONLY".into(),
        token: "test".repeat(16),
        journal_path: fixture._private.path().join("control"),
    })
    .unwrap();
}

#[test]
fn teardown_without_a_synced_record_returns_no_acknowledgement() {
    let mut fixture = Fixture::new();
    let identity = fixture.suspended();
    fixture
        .engine
        .lock()
        .unwrap()
        .control
        .as_mut()
        .unwrap()
        .inject_write_failure();
    fixture.request.stage = Stage::Teardown;
    fixture.request.challenge[0] += 1;
    assert!(fixture
        .adapter
        .record_teardown(&fixture.request, &identity, deadline())
        .is_err());
    assert!(fixture
        .adapter
        .record_teardown(&fixture.request, &identity, deadline())
        .is_err());
}
