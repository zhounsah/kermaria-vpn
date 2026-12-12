use std::{
    collections::BTreeMap,
    io::Write,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use super::{event, event_record, AuditMode, Key, State};

const REPORT_INTERVAL: Duration = Duration::from_secs(1);
// Bound the backlog if the audit sink stops draining, including during policy changes.
const MAX_PENDING_WINDOWS: usize = 4096;

#[derive(Clone, Copy, Default)]
pub(super) struct PortCount {
    pub(super) refused: u64,
    pub(super) last_unix_ms: Option<u64>,
}

struct Window {
    refused: u64,
    port_total: u64,
    first_unix_ms: Option<u64>,
    last_unix_ms: Option<u64>,
}

#[derive(Default)]
pub(super) struct RateLimitAudit {
    revision: u64,
    ports: BTreeMap<Key, PortCount>,
    pending: BTreeMap<(u64, Key), Window>,
    omitted: u64,
}

impl RateLimitAudit {
    pub(super) fn record(&mut self, revision: u64, key: Key, now_ms: Option<u64>) {
        if self.revision != revision {
            self.revision = revision;
            self.ports.clear();
        }
        let port = self.ports.entry(key.clone()).or_default();
        port.refused = port.refused.saturating_add(1);
        port.last_unix_ms = now_ms;
        let port_total = port.refused;
        let scope = (revision, key);
        if let Some(window) = self.pending.get_mut(&scope) {
            window.refused = window.refused.saturating_add(1);
            window.port_total = port_total;
            window.last_unix_ms = now_ms;
            return;
        }
        if self.pending.len() == MAX_PENDING_WINDOWS {
            if self.pending.first_key_value().is_some_and(|((old, _), _)| *old < revision) {
                let (_, oldest) = self.pending.pop_first().expect("nonempty pending audit");
                self.omitted = self.omitted.saturating_add(oldest.refused);
            } else {
                self.omitted = self.omitted.saturating_add(1);
                return;
            }
        }
        self.pending.insert(scope, Window {
            refused: 1,
            port_total,
            first_unix_ms: now_ms,
            last_unix_ms: now_ms,
        });
    }

    pub(super) fn ports_for<'a>(
        &'a self, revision: u64, org: &'a str, hub: &'a str,
    ) -> impl Iterator<Item = (u32, PortCount)> + 'a {
        self.ports.iter().filter_map(move |((entry_org, entry_hub, port), count)| {
            (self.revision == revision && entry_org == org && entry_hub == hub)
                .then_some((*port, *count))
        })
    }
}

pub(super) fn start(state: &Arc<Mutex<State>>, live: &Arc<AtomicBool>) {
    let state = Arc::downgrade(state);
    let live = live.clone();
    let worker = thread::Builder::new().name("kvp-rate-audit".into()).spawn(move || {
        loop {
            thread::sleep(REPORT_INTERVAL);
            let Some(state) = state.upgrade() else { break };
            report(&state, |record| {
                let _ = writeln!(std::io::stderr(), "{record}");
            });
            if !live.load(Ordering::Acquire) {
                break;
            }
        }
    });
    if worker.is_err() {
        event(AuditMode::Commercial, "rate_limit_audit_unavailable", "", "", 0);
    }
}

pub(super) fn report(state: &Mutex<State>, mut emit: impl FnMut(serde_json::Value)) {
    let (windows, omitted) = {
        let mut state = state.lock().expect("state lock");
        let audit = &mut state.rate_limit_audit;
        (std::mem::take(&mut audit.pending), std::mem::take(&mut audit.omitted))
    };
    for ((revision, (org, hub, port)), window) in windows {
        let mut record = event_record(AuditMode::Commercial, "frame_refused", &org, &hub, port);
        record["reason"] = "rate_limited".into();
        record["policy_revision"] = revision.to_string().into();
        record["window_refused_count"] = window.refused.to_string().into();
        record["port_rate_limited_count"] = window.port_total.to_string().into();
        record["first_refusal_unix_ms"] = window.first_unix_ms.into();
        record["last_refusal_unix_ms"] = window.last_unix_ms.into();
        emit(record);
    }
    if omitted != 0 {
        let mut record = event_record(AuditMode::Commercial, "rate_limit_audit_window_overflow", "", "", 0);
        record["unreported_refusals"] = omitted.to_string().into();
        emit(record);
    }
}
