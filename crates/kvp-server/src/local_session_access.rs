use crate::{
    AuditMode, Key, SessionIdentity, State,
    directory_broker::{AccessChannel, Broker, LocalAccessCheck},
    event, event_record, remove_session_generation,
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
// The broker must refresh each monitored AD session at least every ten seconds.
pub(super) const AD_MAX_STALE_SECONDS: u16 = 10;

pub(super) async fn initial_directory_check<F, C>(organization: &str, hub: &str, sid: &str, layer: u8, group: Option<&str>, check: C) -> Result<Instant, ()>
where C: FnOnce(LocalAccessCheck) -> F, F: std::future::Future<Output = Result<Vec<bool>, ()>> {
    if hub.is_empty() || !matches!(layer, 2 | 3)
        || kvp_policy::ad_subject_hash(organization, sid).is_err()
        || group.is_some_and(|group| kvp_policy::ad_subject_hash(organization, group).is_err()) { return Err(()); }
    let request = LocalAccessCheck { hub_id: hub.into(), subject_id: sid.into(), layer, required_group_sid: group.map(str::to_owned), session_epoch: None };
    let started = Instant::now();
    let allowed = tokio::time::timeout(Duration::from_secs(3), check(request)).await.map_err(|_| ())??;
    if allowed.as_slice() != [true] { return Err(()); }
    Ok(started)
}

#[derive(Clone, Copy)]
pub(super) struct AuthorizationWindow {
    duration: Duration,
    expires_at: Instant,
}

impl AuthorizationWindow {
    pub(super) fn new(checked_at: Instant, seconds: u16) -> Self {
        let duration = Duration::from_secs(u64::from(seconds));
        Self {
            duration,
            expires_at: checked_at + duration,
        }
    }

    pub(super) fn is_current(self, now: Instant) -> bool {
        now < self.expires_at
    }

    fn renew(&mut self, checked_at: Instant, now: Instant) {
        let expires_at = checked_at + self.duration;
        if expires_at > now {
            self.expires_at = expires_at;
        }
    }
}

fn poll_interval(state: &State) -> Duration {
    state
        .verified_policy
        .as_ref()
        .and_then(|policy| {
            policy
                .local_account_freshness()
                .iter()
                .map(|entry| entry.max_stale_seconds)
                .min()
        })
        .map_or(DEFAULT_POLL_INTERVAL, |seconds| {
            DEFAULT_POLL_INTERVAL.min(Duration::from_secs(u64::from(seconds)) / 3)
        })
}

struct Observation {
    key: Key,
    generation: [u8; 16],
    check: LocalAccessCheck,
}

fn observe(state: &State, now: Instant) -> Vec<Observation> {
    state
        .sessions
        .iter()
        .filter_map(|(key, session)| {
            let SessionIdentity::Directory { sid, layer, required_group_sid, session_epoch, local_access: Some(_), .. } = &session.identity else {
                return None;
            };
            if key.0 != state.policy.organization_id
                || !session.access_is_current(now)
            {
                return None;
            }
            Some(Observation {
                key: key.clone(),
                generation: session.generation,
                check: LocalAccessCheck {
                    hub_id: key.1.clone(),
                    subject_id: sid.clone(),
                    layer: *layer,
                    required_group_sid: required_group_sid.clone(),
                    session_epoch: session_epoch.clone(),
                },
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessClass { Local, Directory }

impl AccessClass {
    fn includes(self, observation: &Observation) -> bool {
        observation.check.subject_id.starts_with("local:") == (self == Self::Local)
    }

    fn event(self, restored: bool) -> &'static str {
        match (self, restored) {
            (Self::Local, false) => "local_account_authority_unavailable",
            (Self::Local, true) => "local_account_authority_restored",
            (Self::Directory, false) => "directory_access_authority_unavailable",
            (Self::Directory, true) => "directory_access_authority_restored",
        }
    }
}

trait AccessSource {
    async fn check(&mut self, organization: &str, checks: &[LocalAccessCheck]) -> (Instant, Result<Vec<bool>, ()>);
    fn clear(&mut self);
}

struct BrokerAccessSource {
    broker: Broker,
    channel: Option<AccessChannel>,
}

impl AccessSource for BrokerAccessSource {
    async fn check(&mut self, organization: &str, checks: &[LocalAccessCheck]) -> (Instant, Result<Vec<bool>, ()>) {
        #[cfg(test)]
        let fixture_result = self.broker.fixture_check(organization, checks);
        #[cfg(not(test))]
        let fixture_result: Option<Result<Vec<bool>, ()>> = None;
        if fixture_result.is_none() && self.channel.as_ref().is_none_or(|connection| connection.needs_reopen()) {
            drop(self.channel.take());
            self.channel = self.broker.open_access_channel().await.ok();
        }
        let checked_at = Instant::now();
        let result = match fixture_result {
            Some(result) => result,
            None => match &mut self.channel {
                Some(connection) => connection.check(organization, checks).await,
                None => Err(()),
            },
        };
        (checked_at, result)
    }

    fn clear(&mut self) { self.channel = None; }
}

async fn access_loop<S: AccessSource>(state: Arc<Mutex<State>>, class: AccessClass, mut source: S) {
    let mut next_poll = tokio::time::Instant::now();
    let mut unavailable = false;
    loop {
        tokio::time::sleep_until(next_poll).await;
        let (observations, interval) = {
            let state = state.lock().expect("state lock");
            (observe(&state, Instant::now()).into_iter().filter(|item| class.includes(item)).collect::<Vec<_>>(), poll_interval(&state))
        };
        next_poll = tokio::time::Instant::now() + interval;
        let Some(first) = observations.first() else {
            source.clear();
            unavailable = false;
            continue;
        };
        let organization = &first.key.0;
        let checks = observations.iter().map(|item| LocalAccessCheck {
            hub_id: item.check.hub_id.clone(), subject_id: item.check.subject_id.clone(),
            layer: item.check.layer, required_group_sid: item.check.required_group_sid.clone(),
            session_epoch: item.check.session_epoch.clone(),
        }).collect::<Vec<_>>();
        let (checked_at, result) = source.check(organization, &checks).await;
        match result {
            Ok(allowed) if allowed.len() == observations.len() => {
                if unavailable {
                    event(AuditMode::Commercial, class.event(true), organization, "", 0);
                    unavailable = false;
                }
                reconcile(&mut state.lock().expect("state lock"), &observations, &allowed, checked_at, Instant::now());
            }
            _ => {
                source.clear();
                next_poll = tokio::time::Instant::now() + DEFAULT_POLL_INTERVAL;
                if !unavailable {
                    event(AuditMode::Commercial, class.event(false), organization, "", 0);
                    unavailable = true;
                }
            }
        }
    }
}

pub(super) fn start(state: Arc<Mutex<State>>, broker: Broker) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let local = BrokerAccessSource { broker: broker.clone(), channel: None };
        let directory = BrokerAccessSource { broker, channel: None };
        tokio::join!(access_loop(state.clone(), AccessClass::Local, local), access_loop(state, AccessClass::Directory, directory));
    })
}

fn reconcile(
    state: &mut State,
    observations: &[Observation],
    allowed: &[bool],
    checked_at: Instant,
    now: Instant,
) {
    if observations.len() != allowed.len() {
        return;
    }
    for (item, &allowed) in observations.iter().zip(allowed) {
        let Some(session) = state.sessions.get_mut(&item.key) else {
            continue;
        };
        if session.generation != item.generation {
            continue;
        }
        let (expired, revoked) = if item.check.required_group_sid.is_some() {
            ("ad_group_access_expired", "ad_group_access_revoked")
        } else if !item.check.subject_id.starts_with("local:") {
            ("ad_account_access_expired", "ad_account_access_revoked")
        } else {
            ("local_account_access_expired", "local_account_access_revoked")
        };
        if !session.access_is_current(now) {
            remove(
                state,
                &item.key,
                item.generation,
                expired,
            );
        } else if !allowed {
            remove(
                state,
                &item.key,
                item.generation,
                revoked,
            );
        } else {
            if let SessionIdentity::Directory {
                local_access: Some(window),
                ..
            } = &mut session.identity
            {
                window.renew(checked_at, now);
            }
        }
    }
}

pub(super) fn expire(state: &mut State, now: Instant) {
    let expired: Vec<_> = state
        .sessions
        .iter()
        .filter_map(|(key, session)| {
            let reason = match &session.identity {
                SessionIdentity::Directory { required_group_sid: Some(_), .. } => "ad_group_access_expired",
                SessionIdentity::Directory { sid, local_access: Some(_), .. } if !sid.starts_with("local:") => "ad_account_access_expired",
                _ => "local_account_access_expired",
            };
            (!session.access_is_current(now)).then(|| (key.clone(), session.generation, reason))
        })
        .collect();
    for (key, generation, reason) in expired {
        remove(state, &key, generation, reason);
    }
}

fn remove(state: &mut State, key: &Key, generation: [u8; 16], reason: &str) {
    if remove_session_generation(&mut state.sessions, key, generation) {
        let purged = state
            .fabric
            .hub_mut(&key.0, &key.0, &key.1)
            .map(|hub| hub.forget_port(key.2).unwrap_or(0))
            .unwrap_or(0);
        let mut record = event_record(AuditMode::Commercial, reason, &key.0, &key.1, key.2);
        record["entries"] = purged.into();
        eprintln!("{record}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActiveSession, Server, VerifiedPolicy, ethernet_bridge::Frame};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::json;
    use tokio::sync::mpsc;

    fn server(freshness: Option<serde_json::Value>) -> Server {
        let signer = Ed25519KeyPair::from_seed_unchecked(&[61; 32]).unwrap();
        let bindings = [1, 2, 3].map(|port| {
            json!({"certificate_der":[port],"organization_id":"org",
            "hub_id":"hub","port_id":port,"vlan_id":7,"source_mac":[2,0,0,0,0,port]})
        });
        let mut document = json!({"version":2,"lab_only":false,"organization_id":"org",
            "revision":1,"issued_at":10,"expires_at":100,"max_sessions":8,"queue_capacity":8,
            "revoked_subjects":[],"bindings":bindings,"rules":[]});
        if let Some(freshness) = freshness {
            document["local_account_freshness"] = freshness;
        }
        let bytes = serde_json::to_vec(&document).unwrap();
        let policy = VerifiedPolicy::verify_active_candidate_readonly(
            &bytes,
            signer.sign(&bytes).as_ref(),
            signer.public_key().as_ref(),
            "org",
            20,
            |_| Ok(()),
        )
        .unwrap();
        Server::new_commercial(policy).unwrap()
    }

    fn key(port: u32) -> Key {
        ("org".into(), "hub".into(), port)
    }

    fn session(
        state: &mut State,
        key: Key,
        generation: u8,
        sid: &str,
        local_access: Option<AuthorizationWindow>,
    ) -> mpsc::Receiver<crate::QueuedFrame> {
        let (sender, receiver) = mpsc::channel(2);
        state.sessions.insert(
            key,
            ActiveSession {
                sender,
                generation: [generation; 16],
                certificate_sha256: None,
                identity: SessionIdentity::Directory {
                    subject_hash: [0; 32],
                    sid: sid.into(),
                    layer: 2,
                    required_group_sid: None,
                    session_epoch: sid.starts_with("local:").then(|| "a".repeat(32)),
                    local_access,
                },
                admitted: true,
                admission_expires_at: None,
                closer: None,
                transport: "tls_tcp",
                listener_id: "fixture".into(),
            },
        );
        receiver
    }

    const ACCOUNT: &str = "local:abcdef0123456789abcdef0123456789";
    const AD: &str = "S-1-5-21-1-2-3-1001";
    const GROUP: &str = "S-1-5-21-1-2-3-1234";

    #[tokio::test]
    async fn initial_group_check_requires_one_positive_for_exact_scope() {
        let check = |item: LocalAccessCheck| async move {
            assert_eq!((item.hub_id.as_str(), item.subject_id.as_str(), item.layer, item.required_group_sid.as_deref()),
                ("hub", AD, 3, Some(GROUP)));
            Ok(vec![true])
        };
        assert!(initial_directory_check("org", "hub", AD, 3, Some(GROUP), check).await.is_ok());
        assert!(initial_directory_check("org", "hub", AD, 2, None, |item| async move {
            assert_eq!(item.subject_id, AD);
            assert!(item.required_group_sid.is_none());
            Ok(vec![true])
        }).await.is_ok());
        for answer in [Ok(vec![false]), Ok(vec![]), Ok(vec![true, true]), Err(())] {
            assert!(initial_directory_check("org", "hub", AD, 3, Some(GROUP), |_| async { answer }).await.is_err());
        }
        assert!(initial_directory_check("org", "hub", ACCOUNT, 2, None, |_| async { Ok(vec![true]) }).await.is_err());
        assert!(initial_directory_check("org", "hub", AD, 2, None, |_| std::future::pending()).await.is_err());
    }

    #[test]
    fn ad_group_renewal_is_bounded_scoped_and_fail_closed() {
        let server = server(None);
        let mut state = server.state.lock().unwrap();
        let now = Instant::now();
        let mut receiver = session(&mut state, key(1), 1, AD, Some(AuthorizationWindow::new(now, AD_MAX_STALE_SECONDS)));
        if let SessionIdentity::Directory { required_group_sid, .. } = &mut state.sessions.get_mut(&key(1)).unwrap().identity {
            *required_group_sid = Some(GROUP.into());
        } else { panic!("directory fixture"); }
        let _legacy = session(&mut state, key(2), 2, AD, None);
        let observations = observe(&state, now + Duration::from_secs(1));
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].check.required_group_sid.as_deref(), Some(GROUP));
        assert_eq!(observations[0].check.subject_id, AD);
        reconcile(&mut state, &observations, &[true], now + Duration::from_secs(1), now + Duration::from_secs(2));
        assert!(state.sessions[&key(1)].access_is_current(now + Duration::from_secs(10)));
        // Unavailability does not renew: the session expires exactly at its deadline.
        expire(&mut state, now + Duration::from_secs(11));
        assert!(!state.sessions.contains_key(&key(1)));
        assert_eq!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
        assert!(state.sessions.contains_key(&key(2)));
        // A stale positive reply must never revive an expired or replaced session.
        reconcile(&mut state, &observations, &[true], now + Duration::from_secs(1), now + Duration::from_secs(11));
        assert!(!state.sessions.contains_key(&key(1)));
        let _new = session(&mut state, key(1), 3, AD, Some(AuthorizationWindow::new(now + Duration::from_secs(11), 10)));
        if let SessionIdentity::Directory { required_group_sid, .. } = &mut state.sessions.get_mut(&key(1)).unwrap().identity { *required_group_sid = Some(GROUP.into()); }
        reconcile(&mut state, &observations, &[false], now + Duration::from_secs(11), now + Duration::from_secs(11));
        assert_eq!(state.sessions[&key(1)].generation, [3; 16]);
        let fresh = observe(&state, now + Duration::from_secs(11));
        reconcile(&mut state, &fresh, &[false], now + Duration::from_secs(11), now + Duration::from_secs(11));
        assert!(!state.sessions.contains_key(&key(1)));
    }

    #[test]
    fn denial_closes_only_the_exact_generation_and_refresh_retains_other_access() {
        let server = server(None);
        let mut state = server.state.lock().unwrap();
        let now = Instant::now();
        let mut denied = session(
            &mut state,
            key(1),
            1,
            ACCOUNT,
            Some(AuthorizationWindow::new(now - Duration::from_secs(8), 10)),
        );
        let _allowed = session(
            &mut state,
            key(2),
            2,
            ACCOUNT,
            Some(AuthorizationWindow::new(now - Duration::from_secs(8), 10)),
        );
        let _ad = session(&mut state, key(3), 3, "S-1-5-21-100", None);
        let observations = observe(&state, now);
        assert_eq!(observations.len(), 2);

        reconcile(&mut state, &observations, &[false, true], now, now);
        assert!(!state.sessions.contains_key(&key(1)));
        assert_eq!(
            denied.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        );
        assert!(state.sessions[&key(2)].access_is_current(now + Duration::from_secs(3)));

        let _replacement = session(
            &mut state,
            key(1),
            4,
            ACCOUNT,
            Some(AuthorizationWindow::new(now, 10)),
        );
        reconcile(&mut state, &observations, &[false, true], now, now);
        assert_eq!(state.sessions[&key(1)].generation, [4; 16]);
        expire(&mut state, now + Duration::from_secs(10));
        assert_eq!(
            state.sessions.keys().cloned().collect::<Vec<_>>(),
            vec![key(3)]
        );
    }

    #[test]
    fn expired_access_blocks_queued_ethernet_and_late_positive_cannot_restore_it() {
        let server = server(None);
        let mut state = server.state.lock().unwrap();
        let now = Instant::now();
        let _session = session(
            &mut state,
            key(1),
            1,
            ACCOUNT,
            Some(AuthorizationWindow::new(now - Duration::from_secs(10), 10)),
        );
        let frame = Frame {
            origin: crate::FrameOrigin::Session { key: key(1), generation: [1; 16], epoch: state.epoch },
            bytes: vec![],
        };
        assert!(!frame.source_is_admitted(&state, &key(2)));
        assert!(state.sessions[&key(1)].admitted);
        assert!(!state.sessions[&key(1)].is_admitted_now());

        let observations = observe(&state, now - Duration::from_millis(10));
        assert_eq!(observations.len(), 1);
        reconcile(&mut state, &observations, &[true], now, now);
        assert!(!state.sessions.contains_key(&key(1)));
    }

    #[test]
    fn one_broker_batch_renews_each_hub_only_for_its_signed_window() {
        let server = server(Some(json!([{"hub_id":"hub","max_stale_seconds":1}])));
        let mut state = server.state.lock().unwrap();
        let verified = state.verified_policy.as_ref().unwrap();
        let short_seconds = verified.local_account_max_stale_seconds("hub");
        let default_seconds = verified.local_account_max_stale_seconds("other-hub");
        assert_eq!((short_seconds, default_seconds), (1, 10));
        assert_eq!(poll_interval(&state), Duration::from_secs(1) / 3);
        let checked_at = Instant::now();
        let short = key(1);
        let default = ("org".into(), "other-hub".into(), 2);
        let _short = session(
            &mut state,
            short.clone(),
            1,
            ACCOUNT,
            Some(AuthorizationWindow::new(checked_at, short_seconds)),
        );
        let _default = session(
            &mut state,
            default.clone(),
            2,
            ACCOUNT,
            Some(AuthorizationWindow::new(checked_at, default_seconds)),
        );

        let renewed_at = checked_at + Duration::from_millis(400);
        let observations = observe(&state, renewed_at);
        assert_eq!(observations.len(), 2);
        reconcile(
            &mut state,
            &observations,
            &[true, true],
            renewed_at,
            renewed_at + Duration::from_millis(100),
        );
        expire(&mut state, renewed_at + Duration::from_secs(1));
        assert!(!state.sessions.contains_key(&short));
        assert!(state.sessions.contains_key(&default));
        expire(&mut state, renewed_at + Duration::from_secs(10));
        assert!(state.sessions.is_empty());
    }
    struct TestSource {
        calls: mpsc::UnboundedSender<Vec<(String, Option<String>)>>,
        pending: bool,
        answer: Result<Vec<bool>, ()>,
        dropped: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for TestSource {
        fn drop(&mut self) { self.dropped.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
    }

    impl AccessSource for TestSource {
        async fn check(&mut self, _: &str, checks: &[LocalAccessCheck]) -> (Instant, Result<Vec<bool>, ()>) {
            let checked = Instant::now();
            self.calls.send(checks.iter().map(|c| (c.subject_id.clone(), c.session_epoch.clone())).collect()).unwrap();
            if self.pending { std::future::pending::<()>().await; }
            (checked, self.answer.clone())
        }
        fn clear(&mut self) {}
    }

    #[tokio::test]
    async fn isolated_loops_allow_local_progress_while_ad_is_blocked_and_abort_together() {
        let server = server(None);
        let now = Instant::now();
        {
            let mut state = server.state.lock().unwrap();
            let _ = session(&mut state, key(1), 1, ACCOUNT, Some(AuthorizationWindow::new(now - Duration::from_secs(8), 10)));
            let _ = session(&mut state, key(2), 2, "local:fedcba9876543210fedcba9876543210", Some(AuthorizationWindow::new(now - Duration::from_secs(8), 10)));
            let _ = session(&mut state, key(3), 3, AD, Some(AuthorizationWindow::new(now - Duration::from_secs(8), 10)));
        }
        let (local_tx, mut local_rx) = mpsc::unbounded_channel();
        let (ad_tx, mut ad_rx) = mpsc::unbounded_channel();
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let local = TestSource { calls: local_tx, pending: false, answer: Ok(vec![true, true]), dropped: dropped.clone() };
        let ad = TestSource { calls: ad_tx, pending: true, answer: Err(()), dropped: dropped.clone() };
        let state = server.state.clone();
        let task = tokio::spawn(async move {
            tokio::join!(access_loop(state.clone(), AccessClass::Local, local), access_loop(state, AccessClass::Directory, ad));
        });
        let local_checks = tokio::time::timeout(Duration::from_secs(2), local_rx.recv()).await.unwrap().unwrap();
        let ad_checks = tokio::time::timeout(Duration::from_secs(2), ad_rx.recv()).await.unwrap().unwrap();
        assert_eq!(local_checks.len(), 2);
        assert!(local_checks.iter().all(|(sid, epoch)| sid.starts_with("local:") && epoch.as_deref() == Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")));
        assert_eq!(ad_checks, vec![(AD.to_string(), None)]);
        // The channel notification precedes reconciliation; allow that loop to finish its turn.
        tokio::task::yield_now().await;
        {
            let mut state = server.state.lock().unwrap();
            expire(&mut state, now + Duration::from_secs(3));
            assert!(state.sessions.contains_key(&key(1)) && state.sessions.contains_key(&key(2)));
            assert!(!state.sessions.contains_key(&key(3)));
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failed_or_partial_broker_responses_do_not_renew_either_class() {
        for (class, sid, response) in [(AccessClass::Local, ACCOUNT, Err(())), (AccessClass::Directory, AD, Ok(vec![]))] {
            let server = server(None);
            let now = Instant::now();
            let _ = session(&mut server.state.lock().unwrap(), key(1), 1, sid, Some(AuthorizationWindow::new(now - Duration::from_secs(8), 10)));
            let (tx, mut rx) = mpsc::unbounded_channel();
            let source = TestSource { calls: tx, pending: false, answer: response, dropped: Arc::new(std::sync::atomic::AtomicUsize::new(0)) };
            let task = tokio::spawn(access_loop(server.state.clone(), class, source));
            tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
            tokio::task::yield_now().await;
            expire(&mut server.state.lock().unwrap(), now + Duration::from_secs(2));
            assert!(server.state.lock().unwrap().sessions.is_empty());
            task.abort();
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn common_broker_failure_expires_both_classes_with_no_extra_attempts() {
        let server = server(Some(json!([{"hub_id":"hub","max_stale_seconds":1}])));
        let now = Instant::now();
        {
            let mut state = server.state.lock().unwrap();
            let _ = session(&mut state, key(1), 1, ACCOUNT, Some(AuthorizationWindow::new(now, 1)));
            let _ = session(&mut state, key(2), 2, AD, Some(AuthorizationWindow::new(now, 10)));
            assert_eq!(poll_interval(&state), Duration::from_secs(1) / 3);
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let local = TestSource { calls: tx.clone(), pending: false, answer: Err(()), dropped: dropped.clone() };
        let ad = TestSource { calls: tx, pending: false, answer: Err(()), dropped: dropped.clone() };
        let state = server.state.clone();
        let task = tokio::spawn(async move {
            tokio::join!(access_loop(state.clone(), AccessClass::Local, local), access_loop(state, AccessClass::Directory, ad));
        });
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_ne!(first[0].0.starts_with("local:"), second[0].0.starts_with("local:"));
        assert!(rx.try_recv().is_err());
        {
            let mut state = server.state.lock().unwrap();
            expire(&mut state, now + Duration::from_secs(1));
            assert!(!state.sessions.contains_key(&key(1)));
            assert!(state.sessions.contains_key(&key(2)));
            expire(&mut state, now + Duration::from_secs(10));
            assert!(state.sessions.is_empty());
        }
        task.abort();
        let _ = task.await;
        assert_eq!(dropped.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

}
