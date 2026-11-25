use crate::{
    AuditMode, Key, SessionIdentity, State,
    directory_broker::{AccessChannel, Broker, LocalAccessCheck},
    event, event_record, remove_session_generation,
};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) const VALIDITY: Duration = Duration::from_secs(10);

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
            let SessionIdentity::Directory { sid, layer, .. } = &session.identity else {
                return None;
            };
            if !sid.starts_with("local:")
                || key.0 != state.policy.organization_id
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
                },
            })
        })
        .collect()
}

pub(super) fn start(state: Arc<Mutex<State>>, broker: Broker) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut cadence = tokio::time::interval(Duration::from_secs(1));
        cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut channel: Option<AccessChannel> = None;
        let mut unavailable = false;
        loop {
            cadence.tick().await;
            let observations = observe(&state.lock().expect("state lock"), Instant::now());
            let Some(first) = observations.first() else {
                channel = None;
                unavailable = false;
                continue;
            };
            let organization = &first.key.0;
            if channel
                .as_ref()
                .is_none_or(|connection| connection.needs_reopen())
            {
                drop(channel.take());
                channel = broker.open_access_channel().await.ok();
            }
            let checked_at = Instant::now();
            let result = match &mut channel {
                Some(connection) => {
                    let checks = observations
                        .iter()
                        .map(|item| LocalAccessCheck {
                            hub_id: item.check.hub_id.clone(),
                            subject_id: item.check.subject_id.clone(),
                            layer: item.check.layer,
                        })
                        .collect::<Vec<_>>();
                    connection.check(organization, &checks).await
                }
                None => Err(()),
            };
            match result {
                Ok(allowed) if allowed.len() == observations.len() => {
                    if unavailable {
                        event(
                            AuditMode::Commercial,
                            "local_account_authority_restored",
                            organization,
                            "",
                            0,
                        );
                        unavailable = false;
                    }
                    reconcile(
                        &mut state.lock().expect("state lock"),
                        &observations,
                        &allowed,
                        checked_at,
                        Instant::now(),
                    );
                }
                _ => {
                    channel = None;
                    if !unavailable {
                        event(
                            AuditMode::Commercial,
                            "local_account_authority_unavailable",
                            organization,
                            "",
                            0,
                        );
                        unavailable = true;
                    }
                }
            }
        }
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
    let renewed_until = checked_at + VALIDITY;
    for (item, &allowed) in observations.iter().zip(allowed) {
        let Some(session) = state.sessions.get_mut(&item.key) else {
            continue;
        };
        if session.generation != item.generation {
            continue;
        }
        if !session.access_is_current(now) {
            remove(
                state,
                &item.key,
                item.generation,
                "local_account_access_expired",
            );
        } else if !allowed {
            remove(
                state,
                &item.key,
                item.generation,
                "local_account_access_revoked",
            );
        } else if renewed_until > now {
            if let SessionIdentity::Directory {
                local_access_until, ..
            } = &mut session.identity
            {
                *local_access_until = Some(renewed_until);
            }
        }
    }
}

pub(super) fn expire(state: &mut State, now: Instant) {
    let expired: Vec<_> = state
        .sessions
        .iter()
        .filter_map(|(key, session)| {
            (!session.access_is_current(now)).then(|| (key.clone(), session.generation))
        })
        .collect();
    for (key, generation) in expired {
        remove(state, &key, generation, "local_account_access_expired");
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

    fn server() -> Server {
        let signer = Ed25519KeyPair::from_seed_unchecked(&[61; 32]).unwrap();
        let bindings = [1, 2, 3].map(|port| {
            json!({"certificate_der":[port],"organization_id":"org",
            "hub_id":"hub","port_id":port,"vlan_id":7,"source_mac":[2,0,0,0,0,port]})
        });
        let bytes = serde_json::to_vec(
            &json!({"version":2,"lab_only":false,"organization_id":"org",
            "revision":1,"issued_at":10,"expires_at":100,"max_sessions":8,"queue_capacity":8,
            "revoked_subjects":[],"bindings":bindings,"rules":[]}),
        )
        .unwrap();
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
        port: u32,
        generation: u8,
        sid: &str,
        until: Option<Instant>,
    ) -> mpsc::Receiver<Vec<u8>> {
        let (sender, receiver) = mpsc::channel(2);
        state.sessions.insert(
            key(port),
            ActiveSession {
                sender,
                generation: [generation; 16],
                certificate_sha256: None,
                identity: SessionIdentity::Directory {
                    subject_hash: [0; 32],
                    sid: sid.into(),
                    layer: 2,
                    local_access_until: until,
                },
                admitted: true,
                closer: None,
                transport: "tls_tcp",
                listener_id: "fixture".into(),
            },
        );
        receiver
    }

    const ACCOUNT: &str = "local:abcdef0123456789abcdef0123456789";

    #[test]
    fn denial_closes_only_the_exact_generation_and_refresh_retains_other_access() {
        let server = server();
        let mut state = server.state.lock().unwrap();
        let now = Instant::now();
        let mut denied = session(
            &mut state,
            1,
            1,
            ACCOUNT,
            Some(now + Duration::from_secs(2)),
        );
        let _allowed = session(
            &mut state,
            2,
            2,
            ACCOUNT,
            Some(now + Duration::from_secs(2)),
        );
        let _ad = session(&mut state, 3, 3, "S-1-5-21-100", None);
        let observations = observe(&state, now);
        assert_eq!(observations.len(), 2);

        reconcile(&mut state, &observations, &[false, true], now, now);
        assert!(!state.sessions.contains_key(&key(1)));
        assert_eq!(
            denied.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        );
        assert!(state.sessions[&key(2)].access_is_current(now + Duration::from_secs(3)));

        let _replacement = session(&mut state, 1, 4, ACCOUNT, Some(now + VALIDITY));
        reconcile(&mut state, &observations, &[false, true], now, now);
        assert_eq!(state.sessions[&key(1)].generation, [4; 16]);
        expire(&mut state, now + VALIDITY);
        assert_eq!(
            state.sessions.keys().cloned().collect::<Vec<_>>(),
            vec![key(3)]
        );
    }

    #[test]
    fn expired_access_blocks_queued_ethernet_and_late_positive_cannot_restore_it() {
        let server = server();
        let mut state = server.state.lock().unwrap();
        let now = Instant::now();
        let _session = session(&mut state, 1, 1, ACCOUNT, Some(now));
        let frame = Frame {
            source_port: 1,
            source_generation: [1; 16],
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
}
