//! LAB_ONLY: signed ephemeral policies + fake live authority, no native session.
use kvp_policy::{
    fingerprint, Error, ProviderGrant, ProviderRequest, RevisionStore, VerifiedPolicy,
    WireGuardKeyRegistry, WireGuardKeyScope,
};
use kvp_wireguard::{admission::*, Peer, Prefix};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::{json, Value};
use std::{cell::RefCell, rc::Rc};

struct Fixture {
    signer: Ed25519KeyPair,
    store: RevisionStore,
    doc: Value,
    _temp: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("revision");
        std::fs::write(&path, []).unwrap();
        let store =
            RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[7; 32]).unwrap();
        let doc = json!({"version":2,"lab_only":true,"organization_id":"org-a","revision":2,"issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
          "bindings":[{"certificate_der":[1],"organization_id":"org-a","hub_id":"hub-a","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]},
            {"certificate_der":[2],"organization_id":"org-a","hub_id":"hub-b","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]}],
          "rules":[{"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},{"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}],"revoked_subjects":[],
          "router":{"interfaces":[{"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,"address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,"neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
             {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,"address":"10.2.0.1","network":"10.2.0.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
             "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],"client_networks":[{"hub_id":"hub-a","port_id":1,"certificate_sha256":fingerprint(&[1]),"routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[]}]},
          "provider_grants":[{"organization_id":"org-a","certificate_sha256":fingerprint(&[1]),"hub_id":"hub-a","port_id":1,"provider_id":"wg-lab","protocol":"wireguard","layer":"l3","wireguard_public_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[],"policy_revision":2,"policy_expires_at":100}]});
        Self {
            signer,
            store,
            doc,
            _temp: temp,
        }
    }
    fn verify(&mut self) -> VerifiedPolicy {
        let bytes = serde_json::to_vec(&self.doc).unwrap();
        VerifiedPolicy::verify_and_commit(
            &bytes,
            self.signer.sign(&bytes).as_ref(),
            self.signer.public_key().as_ref(),
            "org-a",
            20,
            &mut self.store,
        )
        .unwrap()
    }
}
fn request(g: &ProviderGrant) -> ProviderRequest<'_> {
    ProviderRequest {
        organization_id: &g.organization_id,
        certificate_der: &[1],
        hub_id: &g.hub_id,
        port_id: g.port_id,
        provider_id: &g.provider_id,
        protocol: g.protocol,
        layer: g.layer,
        routes: &g.routes,
        dns: &g.dns,
    }
}
fn peer() -> Peer {
    let p = Prefix::new("10.2.0.0".parse().unwrap(), 24).unwrap();
    Peer::propose("org-a", [3; 32], vec![p], "org-a", &[p]).unwrap()
}

#[derive(Clone)]
struct State {
    error: Option<AdmissionError>,
    registry: bool,
    session: [u8; 32],
    epoch: u64,
    checked_at: Option<u64>,
    until: u64,
    live_calls: usize,
}
struct FakeAuthority {
    state: Rc<RefCell<State>>,
    expected_grant: ProviderGrant,
    expected_hash: String,
}
impl FakeAuthority {
    fn new(policy: &VerifiedPolicy) -> Self {
        Self {
            state: Rc::new(RefCell::new(State {
                error: None,
                registry: true,
                session: [9; 32],
                epoch: 1,
                checked_at: None,
                until: 90,
                live_calls: 0,
            })),
            expected_grant: policy.provider_grants()[0].clone(),
            expected_hash: fingerprint(policy.document()),
        }
    }
}
impl WireGuardKeyRegistry for FakeAuthority {
    fn check(&mut self, s: &WireGuardKeyScope<'_>) -> Result<(), Error> {
        let g = &self.expected_grant;
        if self.state.borrow().registry
            && *s.key == [3; 32]
            && s.organization_id == g.organization_id
            && s.certificate_sha256 == g.certificate_sha256
            && s.hub_id == g.hub_id
            && s.port_id == g.port_id
            && s.provider_id == g.provider_id
            && s.policy_revision == g.policy_revision
            && s.policy_sha256 == self.expected_hash
        {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
}
impl AdmissionAuthority for FakeAuthority {
    fn check_live(
        &mut self,
        scope: &AdmissionScope,
        now: u64,
    ) -> Result<AuthorityEvidence, AdmissionError> {
        assert_eq!(scope.grant(), &self.expected_grant);
        assert_eq!(scope.policy_sha256(), self.expected_hash);
        assert_eq!(scope.peer(), &peer());
        let mut s = self.state.borrow_mut();
        s.live_calls += 1;
        if let Some(e) = s.error {
            return Err(e);
        }
        Ok(AuthorityEvidence {
            session_id: s.session,
            epoch: s.epoch,
            checked_at: s.checked_at.unwrap_or(now),
            valid_until: s.until,
        })
    }
}

#[test]
fn exact_selection_can_be_consumed_only_under_rechecked_short_lease() {
    let mut f = Fixture::new();
    let policy = f.verify();
    let g = &policy.provider_grants()[0];
    let req = request(g);
    assert_eq!(
        policy.authorize_provider(&req, 20, &f.store),
        Err(Error::Denied)
    );
    let mut a = FakeAuthority::new(&policy);
    let state = a.state.clone();
    let mut lease = admit(&policy, &req, &peer(), 20, &f.store, &mut a).unwrap();
    assert_eq!(lease.expires_at(), 50);
    let plan = lease
        .with_authorization(&policy, &f.store, 21, |permit| {
            assert!(permit.is_current());
            assert_eq!(permit.expires_at(), 50);
            assert!(permit.remaining() <= std::time::Duration::from_secs(30));
            assert_eq!(permit.scope().public_key(), &[3; 32]);
            permit.scope().grant().clone()
        })
        .unwrap();
    assert_eq!(&plan, g);
    assert_eq!(state.borrow().live_calls, 3);
    state.borrow_mut().until = 99;
    lease
        .with_authorization(&policy, &f.store, 22, |_| ())
        .unwrap();
    assert_eq!(lease.expires_at(), 50); // no renewal
    assert_eq!(
        lease.with_authorization(&policy, &f.store, 50, |_| panic!("expired")),
        Err(AdmissionError::ExpiredOrClockRollback)
    );
    assert_eq!(
        lease.with_authorization(&policy, &f.store, 23, |_| ()),
        Err(AdmissionError::Revoked)
    );
}

#[test]
fn authority_refusals_never_produce_a_lease() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    for error in [
        AdmissionError::AuthorityUnavailable,
        AdmissionError::PossessionUnavailable,
        AdmissionError::SessionUnavailable,
        AdmissionError::RegistryUnavailable,
        AdmissionError::Revoked,
    ] {
        let mut a = FakeAuthority::new(&p);
        a.state.borrow_mut().error = Some(error);
        assert!(matches!(admit(&p, &req, &peer(), 20, &f.store, &mut a), Err(e) if e == error));
    }
    let mut a = FakeAuthority::new(&p);
    a.state.borrow_mut().registry = false;
    assert!(matches!(
        admit(&p, &req, &peer(), 20, &f.store, &mut a),
        Err(AdmissionError::BindingDenied)
    ));
    assert_eq!(a.state.borrow().live_calls, 0);
}

#[test]
fn wrong_certificate_key_routes_or_dns_do_not_reach_live_authority() {
    let mut f = Fixture::new();
    let p = f.verify();
    let g = &p.provider_grants()[0];
    for mutation in 0..7 {
        let mut req = request(g);
        let mut peer = peer();
        let wrong_prefix = Prefix::new("10.3.0.0".parse().unwrap(), 24).unwrap();
        let dns = [kvp_policy::ClientDns {
            suffix: "wrong.example".into(),
            servers: vec!["10.2.0.53".parse().unwrap()],
        }];
        match mutation {
            0 => req.certificate_der = &[2],
            1 => req.provider_id = "other",
            2 => req.routes = &[],
            3 => req.dns = &dns,
            4 => {
                peer = Peer::propose("org-a", [4; 32], peer_allowed(), "org-a", &peer_allowed())
                    .unwrap()
            }
            5 => {
                peer = Peer::propose(
                    "org-a",
                    [3; 32],
                    vec![wrong_prefix],
                    "org-a",
                    &[wrong_prefix],
                )
                .unwrap()
            }
            _ => req.organization_id = "org-b",
        }
        let mut a = FakeAuthority::new(&p);
        assert!(matches!(
            admit(&p, &req, &peer, 20, &f.store, &mut a),
            Err(AdmissionError::BindingDenied)
        ));
        assert_eq!(a.state.borrow().live_calls, 0);
    }
}
fn peer_allowed() -> Vec<Prefix> {
    vec![Prefix::new("10.2.0.0".parse().unwrap(), 24).unwrap()]
}

#[test]
fn malformed_stale_or_future_evidence_is_rejected() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    for mutation in 0..5 {
        let mut a = FakeAuthority::new(&p);
        {
            let mut s = a.state.borrow_mut();
            match mutation {
                0 => s.session = [0; 32],
                1 => s.epoch = 0,
                2 => s.checked_at = Some(19),
                3 => s.checked_at = Some(21),
                _ => s.until = 20,
            }
        }
        assert!(matches!(
            admit(&p, &req, &peer(), 20, &f.store, &mut a),
            Err(AdmissionError::InvalidEvidence)
        ));
    }
}

#[test]
fn shorter_authority_or_policy_deadline_bounds_lease() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    a.state.borrow_mut().until = 25;
    assert_eq!(
        admit(&p, &req, &peer(), 20, &f.store, &mut a)
            .unwrap()
            .expires_at(),
        25
    );
    let mut a = FakeAuthority::new(&p);
    a.state.borrow_mut().until = 200;
    assert_eq!(
        admit(&p, &req, &peer(), 90, &f.store, &mut a)
            .unwrap()
            .expires_at(),
        100
    );
    assert!(matches!(
        admit(&p, &req, &peer(), 100, &f.store, &mut a),
        Err(AdmissionError::BindingDenied)
    ));
}

#[test]
fn changes_to_session_epoch_registry_or_authority_permanently_close_lease() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    for mutation in 0..5 {
        let mut a = FakeAuthority::new(&p);
        let state = a.state.clone();
        let original = state.borrow().clone();
        let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
        {
            let mut s = state.borrow_mut();
            match mutation {
                0 => s.session = [8; 32],
                1 => s.epoch += 1,
                2 => s.registry = false,
                3 => s.error = Some(AdmissionError::PossessionUnavailable),
                _ => s.error = Some(AdmissionError::AuthorityUnavailable),
            }
        }
        assert!(lease
            .with_authorization(&p, &f.store, 21, |_| panic!("denied"))
            .is_err());
        *state.borrow_mut() = original;
        assert_eq!(
            lease.with_authorization(&p, &f.store, 22, |_| ()),
            Err(AdmissionError::Revoked)
        );
    }
}

#[test]
fn local_revocation_and_clock_rollback_are_permanent() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    let revoke = lease.revocation_handle();
    std::thread::spawn(move || revoke.revoke()).join().unwrap();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 20, |_| ()),
        Err(AdmissionError::Revoked)
    );
    drop(lease);
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    lease.with_authorization(&p, &f.store, 22, |_| ()).unwrap();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |_| ()),
        Err(AdmissionError::ExpiredOrClockRollback)
    );
    assert_eq!(
        lease.with_authorization(&p, &f.store, 23, |_| ()),
        Err(AdmissionError::Revoked)
    );
}

#[test]
fn current_revision_update_revokes_retained_policy_and_callback_panic_closes_gate() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = lease.with_authorization(&p, &f.store, 21, |_| panic!("LAB_ONLY callback fault"));
    }))
    .is_err());
    assert_eq!(
        lease.with_authorization(&p, &f.store, 22, |_| ()),
        Err(AdmissionError::Revoked)
    );
    drop(lease);
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    f.doc["revision"] = json!(3);
    f.doc["provider_grants"] = json!([]);
    f.doc["router"]["client_networks"] = json!([]);
    f.doc["revoked_subjects"] = json!([fingerprint(&[1])]);
    let current = f.verify();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |_| ()),
        Err(AdmissionError::BindingDenied)
    );
    assert_eq!(
        lease.with_authorization(&current, &f.store, 21, |_| ()),
        Err(AdmissionError::Revoked)
    );
}

#[test]
fn revalidation_can_only_shorten_authorization() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let state = a.state.clone();
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    state.borrow_mut().until = 24;
    lease.with_authorization(&p, &f.store, 21, |_| ()).unwrap();
    assert_eq!(lease.expires_at(), 24);
    state.borrow_mut().until = 99;
    lease.with_authorization(&p, &f.store, 22, |_| ()).unwrap();
    assert_eq!(lease.expires_at(), 24);
    assert_eq!(
        lease.with_authorization(&p, &f.store, 24, |_| ()),
        Err(AdmissionError::ExpiredOrClockRollback)
    );
}

#[test]
fn monotonic_deadline_closes_gate_even_when_wall_clock_is_frozen() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    a.state.borrow_mut().until = 21;
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_eq!(
        lease.with_authorization(&p, &f.store, 20, |_| ()),
        Err(AdmissionError::ExpiredOrClockRollback)
    );
}

#[test]
fn cancellation_during_operation_does_not_report_success_or_reopen_gate() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    let revoke = lease.revocation_handle();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |permit| {
            assert!(permit.is_current());
            revoke.revoke();
            assert!(!permit.is_current());
            42
        }),
        Err(AdmissionError::Revoked)
    );
    assert_eq!(
        lease.with_authorization(&p, &f.store, 22, |_| ()),
        Err(AdmissionError::Revoked)
    );
}

#[test]
fn a_new_valid_policy_cannot_retarget_an_existing_lease() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let state = a.state.clone();
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    f.doc["revision"] = json!(3);
    f.doc["provider_grants"][0]["policy_revision"] = json!(3);
    let current = f.verify();
    assert_eq!(
        lease.with_authorization(&current, &f.store, 21, |_| ()),
        Err(AdmissionError::BindingDenied)
    );
    assert_eq!(state.borrow().live_calls, 1);
    let mut next_authority = FakeAuthority::new(&current);
    let next_req = request(&current.provider_grants()[0]);
    assert!(admit(
        &current,
        &next_req,
        &peer(),
        21,
        &f.store,
        &mut next_authority
    )
    .is_ok());
}

#[test]
fn authority_changes_during_callback_suppress_result_and_permanently_close_lease() {
    // Explicit fake authority: regression of the gate, no native possession.
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    for mutation in 0..7 {
        let mut a = FakeAuthority::new(&p);
        let state = a.state.clone();
        let original = state.borrow().clone();
        let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
        let result = lease.with_authorization(&p, &f.store, 21, |_| {
            let mut s = state.borrow_mut();
            match mutation {
                0 => s.session = [8; 32],
                1 => s.epoch += 1,
                2 => s.registry = false,
                3 => s.error = Some(AdmissionError::PossessionUnavailable),
                4 => s.error = Some(AdmissionError::Revoked),
                5 => s.until = 21,
                _ => s.checked_at = Some(20),
            }
            42
        });
        assert!(
            result.is_err(),
            "mutation {mutation} published callback result"
        );
        *state.borrow_mut() = original;
        assert_eq!(
            lease.with_authorization(&p, &f.store, 22, |_| ()),
            Err(AdmissionError::Revoked)
        );
    }
}

#[test]
fn shortened_authority_after_callback_never_renews_original_lease() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let state = a.state.clone();
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |_| {
            state.borrow_mut().until = 24;
            42
        }),
        Ok(42)
    );
    assert_eq!(lease.expires_at(), 24);
    state.borrow_mut().until = 90;
    lease.with_authorization(&p, &f.store, 22, |_| ()).unwrap();
    assert_eq!(lease.expires_at(), 24);
    assert_eq!(
        lease.with_authorization(&p, &f.store, 24, |_| ()),
        Err(AdmissionError::ExpiredOrClockRollback)
    );
}

#[test]
fn callback_elapsed_time_cannot_revive_a_shortened_authority_deadline() {
    // Real monotonic elapsed time, explicit fake authority; no native VPN.
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let state = a.state.clone();
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    let started = std::time::Instant::now();
    let result = lease.with_authorization(&p, &f.store, 21, |_| {
        // New expiry is five seconds from the pre-callback timestamp.
        state.borrow_mut().until = 26;
        std::thread::sleep(std::time::Duration::from_secs(10));
        42
    });
    assert!(started.elapsed() >= std::time::Duration::from_secs(10));
    assert!(
        result.is_err(),
        "expired shortened lease published {result:?}"
    );
    state.borrow_mut().until = 90;
    assert_eq!(
        lease.with_authorization(&p, &f.store, 32, |_| ()),
        Err(AdmissionError::Revoked)
    );
}

#[test]
fn shortened_deadline_keeps_entry_anchor_after_a_slow_callback() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let state = a.state.clone();
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |_| {
            state.borrow_mut().until = 25; // Four seconds from entry.
            std::thread::sleep(std::time::Duration::from_millis(1100));
            42
        }),
        Ok(42)
    );
    assert_eq!(lease.expires_at(), 25);
    // Past the true four-second bound, but before callback completion + 4s.
    std::thread::sleep(std::time::Duration::from_millis(4200).saturating_sub(started.elapsed()));
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |_| 99),
        Err(AdmissionError::ExpiredOrClockRollback)
    );
    state.borrow_mut().until = 90;
    assert_eq!(
        lease.with_authorization(&p, &f.store, 26, |_| ()),
        Err(AdmissionError::Revoked)
    );
}

#[test]
fn post_callback_evidence_cannot_reuse_the_entry_timestamp() {
    let mut f = Fixture::new();
    let p = f.verify();
    let req = request(&p.provider_grants()[0]);
    let mut a = FakeAuthority::new(&p);
    let state = a.state.clone();
    let mut lease = admit(&p, &req, &peer(), 20, &f.store, &mut a).unwrap();
    assert_eq!(
        lease.with_authorization(&p, &f.store, 21, |_| {
            state.borrow_mut().checked_at = Some(21);
            std::thread::sleep(std::time::Duration::from_millis(10));
            42
        }),
        Err(AdmissionError::InvalidEvidence)
    );
    state.borrow_mut().checked_at = None;
    assert_eq!(
        lease.with_authorization(&p, &f.store, 22, |_| ()),
        Err(AdmissionError::Revoked)
    );
}
