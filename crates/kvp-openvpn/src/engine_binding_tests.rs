//! Doubles explicites : ces tests n'attestent aucune identité produit.
use super::*;
use std::{cell::RefCell, rc::Rc};

#[derive(Default)]
pub(crate) struct State {
    pub revoked: bool,
    pub unavailable: bool,
    pub replay: bool,
    pub bad_ack: bool,
    pub mutate: Option<fn(&mut SessionIdentity)>,
    pub overrun: bool,
    pub requests: Vec<Request>,
    pub teardowns: usize,
}

pub(crate) struct TestAuthority {
    pub state: Rc<RefCell<State>>,
    expected: Rc<RefCell<PolicyBinding>>,
    identity: SessionIdentity,
    last_digest: Option<String>,
}

impl TestAuthority {
    pub(crate) fn new(policy: PolicyBinding) -> Self {
        Self {
            state: Rc::new(RefCell::new(State::default())),
            identity: SessionIdentity {
                organization: policy.organization.clone(),
                principal: "fixture-principal".into(),
                session: "fixture-session".into(),
                generation: [4; 16],
                certificate_sha256: policy.grant.certificate_sha256.clone(),
                hub: policy.grant.hub_id.clone(),
                port: policy.grant.port_id,
            },
            expected: Rc::new(RefCell::new(policy)),
            last_digest: None,
        }
    }
}

impl Authority for TestAuthority {
    fn attest(&mut self, request: &Request, deadline: Instant) -> io::Result<Attestation> {
        let mut state = self.state.borrow_mut();
        state.requests.push(request.clone());
        if state.revoked {
            return Err(refused());
        }
        if state.unavailable {
            return Err(unavailable());
        }
        if request.policy != *self.expected.borrow() {
            return Err(refused());
        }
        let mut identity = self.identity.clone();
        if let Some(mutate) = state.mutate {
            mutate(&mut identity);
        }
        let current = request.digest()?;
        let reply = if state.replay {
            self.last_digest.clone().unwrap()
        } else {
            current.clone()
        };
        self.last_digest = Some(current);
        if state.overrun {
            std::thread::sleep(
                deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(2),
            );
        }
        Ok(Attestation {
            request_sha256: reply,
            identity,
        })
    }
    fn record_teardown(
        &mut self,
        request: &Request,
        identity: &SessionIdentity,
        _: Instant,
    ) -> io::Result<String> {
        let mut state = self.state.borrow_mut();
        state.teardowns += 1;
        assert!(request.stage == Stage::Teardown);
        assert!(request.session.as_ref() == Some(identity));
        assert!(identity == &self.identity);
        state.requests.push(request.clone());
        if state.unavailable {
            return Err(unavailable());
        }
        if state.bad_ack {
            return Ok("00".repeat(32));
        }
        request.digest()
    }
}

pub(crate) fn fixture() -> PolicyBinding {
    let time = now().unwrap();
    PolicyBinding {
        organization: "LAB_ONLY".into(),
        revision: 1,
        document_sha256: "aa".repeat(32),
        grant: OpenVpnTunnelGrant {
            provider_id: "openvpn-dev-1".into(),
            hub_id: "fixture-hub".into(),
            port_id: 1,
            peer_port_id: 2,
            certificate_sha256: "bb".repeat(32),
            peer_certificate_sha256: "cc".repeat(32),
            role: 1,
            image_sha256: crate::windows_tunnel_grant::IMAGE_HASH.into(),
            config_sha256: "dd".repeat(32),
            connected_subnet: "10.253.125.0/30".into(),
            nonce: "ee".repeat(32),
            issued_at: time - 1,
            expires_at: time + 60,
        },
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
pub(crate) fn process() -> ProcessIdentity {
    ProcessIdentity {
        pid: 42,
        creation_time: 1234,
    }
}
fn tls() -> FirstTlsSession {
    FirstTlsSession {
        barrier: 100,
        tls: 100,
        aes: 101,
        connected: 101,
    }
}

#[test]
fn unavailable_service_never_yields_a_binding() {
    assert!(
        matches!(Binding::open(&mut UnavailableAuthority, fixture(), deadline()), Err(e) if e.kind() == io::ErrorKind::NotConnected)
    );
}

#[test]
fn every_stage_and_poll_requires_fresh_exact_context_and_teardown_is_terminal() {
    let policy = fixture();
    let mut authority = TestAuthority::new(policy.clone());
    let state = authority.state.clone();
    let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
    for stage in [
        Stage::Suspended,
        Stage::Held,
        Stage::Released,
        Stage::TlsObserved,
    ] {
        binding
            .advance(
                stage,
                process(),
                (stage == Stage::TlsObserved).then(tls),
                deadline(),
            )
            .unwrap();
    }
    binding.check(deadline()).unwrap();
    binding.complete(deadline()).unwrap();
    assert!(binding.check(deadline()).is_err());
    assert!(binding.complete(deadline()).is_err());
    let state = state.borrow();
    assert_eq!(state.teardowns, 1);
    assert_eq!(state.requests.len(), 7);
    for (index, request) in state.requests.iter().enumerate() {
        assert!(request.challenge != [0; 32]);
        assert!(!state.requests[..index]
            .iter()
            .any(|old| old.challenge == request.challenge));
        assert_eq!(request.process.is_some(), index > 0);
        assert_eq!(request.session.is_some(), index > 0);
    }
    assert!(state.requests.last().unwrap().tls == Some(tls()));
}

#[test]
fn identity_cannot_change_or_be_inferred_from_a_matching_certificate_alone() {
    let mutations: [fn(&mut SessionIdentity); 10] = [
        |i| i.organization = "other".into(),
        |i| i.certificate_sha256 = "ff".repeat(32),
        |i| i.hub = "other".into(),
        |i| i.port += 1,
        |i| i.principal = "different-principal".into(),
        |i| i.session = "different-session".into(),
        |i| i.generation = [5; 16],
        |i| i.generation = [0; 16],
        |i| i.principal.clear(),
        |i| i.session = "untrusted\ntext".into(),
    ];
    for mutate in mutations {
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let state = authority.state.clone();
        let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
        state.borrow_mut().mutate = Some(mutate);
        assert!(binding.check(deadline()).is_err());
        state.borrow_mut().mutate = None;
        assert!(
            binding.check(deadline()).is_err(),
            "a new positive must not clear failure"
        );
    }
}

#[test]
fn replayed_attestation_and_service_loss_invalidate_the_binding() {
    for mode in 0..3 {
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let state = authority.state.clone();
        let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
        match mode {
            0 => state.borrow_mut().replay = true,
            1 => state.borrow_mut().unavailable = true,
            _ => state.borrow_mut().revoked = true,
        }
        assert!(binding
            .advance(Stage::Suspended, process(), None, deadline())
            .is_err());
        *state.borrow_mut() = State::default();
        assert!(binding.check(deadline()).is_err());
    }
}

#[test]
fn request_digest_covers_process_tls_policy_grant_and_session() {
    let policy = fixture();
    let mut authority = TestAuthority::new(policy.clone());
    let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
    binding
        .advance(Stage::Suspended, process(), None, deadline())
        .unwrap();
    let original = binding.request.clone();
    let mutations: [fn(&mut Request); 13] = [
        |r| r.process.as_mut().unwrap().pid += 1,
        |r| r.process.as_mut().unwrap().creation_time += 1,
        |r| r.policy.grant.peer_certificate_sha256 = "ff".repeat(32),
        |r| r.policy.grant.config_sha256 = "ff".repeat(32),
        |r| r.policy.grant.nonce = "ff".repeat(32),
        |r| r.policy.document_sha256 = "ff".repeat(32),
        |r| r.policy.revision += 1,
        |r| r.session.as_mut().unwrap().generation = [8; 16],
        |r| r.session.as_mut().unwrap().principal = "other".into(),
        |r| r.challenge[0] ^= 1,
        |r| r.stage = Stage::Released,
        |r| r.tls = Some(tls()),
        |r| r.domain = "other-domain",
    ];
    for mutate in mutations {
        let mut changed = original.clone();
        mutate(&mut changed);
        assert_ne!(changed.digest().unwrap(), original.digest().unwrap());
    }
}

#[test]
fn pid_reuse_repeated_release_and_unrelated_tls_fail_closed() {
    for mode in 0..5 {
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
        binding
            .advance(Stage::Suspended, process(), None, deadline())
            .unwrap();
        let result = match mode {
            0 => binding.advance(
                Stage::Held,
                ProcessIdentity {
                    creation_time: 5678,
                    ..process()
                },
                None,
                deadline(),
            ),
            1 => binding.advance(Stage::Released, process(), None, deadline()),
            2 => binding.advance(Stage::Held, process(), Some(tls()), deadline()),
            _ => {
                binding
                    .advance(Stage::Held, process(), None, deadline())
                    .unwrap();
                binding
                    .advance(Stage::Released, process(), None, deadline())
                    .unwrap();
                if mode == 3 {
                    binding.advance(Stage::Released, process(), None, deadline())
                } else {
                    binding.advance(
                        Stage::TlsObserved,
                        process(),
                        Some(FirstTlsSession { tls: 99, ..tls() }),
                        deadline(),
                    )
                }
            }
        };
        assert!(result.is_err());
        assert!(binding.check(deadline()).is_err());
    }
}

#[test]
fn policy_replacement_must_be_current_and_acknowledged_by_service() {
    for mode in 0..4 {
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let mut binding = Binding::open(&mut authority, policy.clone(), deadline()).unwrap();
        let mut changed = policy;
        match mode {
            0 => changed.revision = 0,
            1 => changed.document_sha256 = "ff".repeat(32),
            2 => changed.grant.nonce = "ff".repeat(32),
            _ => {
                changed.revision += 1;
                changed.document_sha256 = "ff".repeat(32);
            }
        }
        let result = binding.policy(changed);
        if mode < 3 {
            assert!(result.is_err());
        } else {
            result.unwrap();
            assert!(binding.check(deadline()).is_err());
        }
    }
}

#[test]
fn a_current_revision_can_advance_without_extending_lease_or_changing_identity() {
    let policy = fixture();
    let mut authority = TestAuthority::new(policy.clone());
    let expected = authority.expected.clone();
    let original_deadline = deadline();
    let mut binding = Binding::open(&mut authority, policy.clone(), original_deadline).unwrap();
    let original_identity = binding.request.session.clone();
    let mut current = policy;
    current.revision += 1;
    current.document_sha256 = "ff".repeat(32);
    *expected.borrow_mut() = current.clone();
    binding.policy(current).unwrap();
    binding.check(deadline()).unwrap();
    assert!(binding.request.session == original_identity);
    assert_eq!(binding.deadline, original_deadline);
}

#[test]
fn callback_cannot_extend_deadline_or_revive_expired_lease() {
    let policy = fixture();
    let mut authority = TestAuthority::new(policy.clone());
    let state = authority.state.clone();
    let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
    state.borrow_mut().overrun = true;
    assert!(binding
        .check(Instant::now() + Duration::from_millis(10))
        .is_err());
    state.borrow_mut().overrun = false;
    assert!(binding.check(deadline()).is_err());
    for mode in 0..3 {
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
        match mode {
            0 => binding.deadline = Instant::now(),
            1 => binding.last_time = now().unwrap() + 10,
            _ => binding.request.policy.grant.expires_at = now().unwrap(),
        }
        assert!(binding.check(deadline()).is_err());
    }
}

#[test]
fn teardown_after_revocation_is_correlated_and_cannot_be_replayed() {
    for bad_ack in [false, true] {
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let state = authority.state.clone();
        let mut binding = Binding::open(&mut authority, policy, deadline()).unwrap();
        binding
            .advance(Stage::Suspended, process(), None, deadline())
            .unwrap();
        state.borrow_mut().revoked = true;
        assert!(binding.check(deadline()).is_err());
        state.borrow_mut().bad_ack = bad_ack;
        assert_eq!(binding.complete(deadline()).is_err(), bad_ack);
        assert!(binding.complete(deadline()).is_err());
        assert_eq!(state.borrow().teardowns, 1);
    }
}
