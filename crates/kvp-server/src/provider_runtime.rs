//! Composition contrôlée LAB_ONLY : session mTLS + grant courant + backend HOLD.
//! Ce contrôleur n'active aucun tunnel et ne produit jamais Connected. Le contrat
//! machine global reste absent : le plan public conserve son refus 503.
use crate::{provider_authority::EngineAuthority, State};
use serde::{Deserialize, Serialize};
use std::{
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

/// Même cible explicite que le plan ; aucune adresse, configuration ou commande
/// backend arbitraire n'est acceptée par le serveur HTTP.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeldRequest {
    pub organization: String,
    pub hub_id: String,
    pub port_id: u32,
    pub generation: String,
    pub policy_revision: u64,
    pub policy_sha256: String,
    pub provider_id: String,
    pub routes: Vec<kvp_policy::ClientRoute>,
    pub dns: Vec<kvp_policy::ClientDns>,
    pub idempotency_key: String,
    pub reason_hash: String,
    #[serde(skip_serializing)]
    pub correlation_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    Preparing,
    Held,
    Stopping,
    Stopped,
    Quarantine,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    Requested,
    LeaseExpired,
    AuthorityLost,
    BackendFailed,
    CleanupUnconfirmed,
    Interrupted,
}

/// Observations historiques, pas un état de connexion ni une preuve actuelle de
/// droits. Le status donne la date d'observation et ne revalide aucun backend.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeObservation {
    pub provider_id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub generation: String,
    pub policy_revision: u64,
    pub policy_sha256: String,
    pub correlation_id: String,
    pub phase: RuntimePhase,
    pub observed_at: u64,
    pub stop_reason: Option<StopReason>,
    pub backend_pid: Option<u32>,
    pub activation: &'static str,
}

/// Adaptateur de confiance intégré au programme appelant, jamais fourni par un
/// client HTTP. observe_held doit vérifier enfant/image/canal/namespace/HOLD et
/// l'absence de datapath natif. stop doit récolter l'enfant et prouver le retrait.
/// Les méthodes doivent être bornées ; Drop doit aussi tenter le retrait.
pub trait HeldBackend {
    fn observe_held(&mut self) -> io::Result<u32>;
    fn stop(&mut self) -> io::Result<()>;
}

#[derive(Clone)]
pub struct ProviderRuntime {
    engine: Arc<Mutex<State>>,
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "autorité provider indisponible",
    )
}
fn unavailable() -> io::Error {
    io::Error::other("cycle provider indisponible")
}
fn hex32(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl ProviderRuntime {
    pub(crate) fn new(engine: Arc<Mutex<State>>) -> Self {
        Self { engine }
    }

    /// Exécution synchrone sur le même thread que le backend natif. L'appelant
    /// lance ce travail dans un thread dédié, puis attend sa terminaison avant
    /// l'arrêt du moteur. Le budget monotone ne dépasse jamais 30 secondes.
    /// Une seule tentative durable par provider : après redémarrage, aucune
    /// réattribution sans procédure de récupération indépendante (non livrée).
    pub fn supervise_held<B: HeldBackend>(
        &self,
        token: &str,
        request: HeldRequest,
        budget: Duration,
        launch: impl FnOnce() -> io::Result<B>,
        mut stop_requested: impl FnMut() -> bool,
    ) -> io::Result<RuntimeObservation> {
        if budget.is_zero() || budget > Duration::from_secs(30) {
            return Err(refused());
        }
        let started = Instant::now();
        let authority = EngineAuthority::new().map_err(|_| unavailable())?;
        let mut last_time = crate::unix_now().ok_or_else(unavailable)?;
        {
            let mut state = self.engine.lock().map_err(|_| unavailable())?;
            let control = state.control.as_ref().ok_or_else(refused)?;
            if token.len() != control.token.len()
                || !bool::from(token.as_bytes().ct_eq(control.token.as_bytes()))
            {
                return Err(refused());
            }
            authorize(&state, &authority, &request, last_time)?;
            // Also prevents two separate controller handles racing on a provider.
            if state.provider_runs.contains_key(&request.provider_id)
                || state.provider_runs.len() >= 256
            {
                return Err(refused());
            }
            let intent = crate::control::CreateRequest {
                organization: request.organization.clone(),
                id: request.provider_id.clone(),
                name: kvp_policy::fingerprint(
                    &serde_json::to_vec(&request).map_err(|_| refused())?,
                ),
                reason_hash: request.reason_hash.clone(),
                key: request.idempotency_key.clone(),
            };
            let control = state.control.as_mut().ok_or_else(refused)?;
            if control
                .inspect_action(&intent, "provider.hold")
                .map_err(|_| refused())?
            {
                return Err(refused());
            }
            // Durable audit and replay fence BEFORE invoking any backend factory.
            control
                .commit_action(&intent, "provider.hold")
                .map_err(|_| unavailable())?;
            state.provider_runs.insert(
                request.provider_id.clone(),
                RuntimeObservation {
                    provider_id: request.provider_id.clone(),
                    hub_id: request.hub_id.clone(),
                    port_id: request.port_id,
                    generation: request.generation.clone(),
                    policy_revision: request.policy_revision,
                    policy_sha256: request.policy_sha256.clone(),
                    correlation_id: request.correlation_id.clone(),
                    phase: RuntimePhase::Preparing,
                    observed_at: last_time,
                    stop_reason: None,
                    backend_pid: None,
                    activation: "unavailable",
                },
            );
        }
        let mut run = RunGuard::<B> {
            engine: self.engine.clone(),
            id: request.provider_id.clone(),
            backend: None,
            finished: false,
        };
        // Un arrêt déjà demandé ne doit créer aucun processus, même en HOLD.
        // Le callback précède la dernière revalidation de l'autorité.
        if stop_requested() {
            return run.finish(StopReason::Requested);
        }
        // Revalidate after fsync before creating the process; a callback cannot
        // run at all on a stale revision, dead worker or mismatched generation.
        if started.elapsed() >= budget || !self.current(&authority, &request, &mut last_time) {
            return run.finish(StopReason::AuthorityLost);
        }
        run.backend = Some(match launch() {
            Ok(backend) => backend,
            Err(_) => {
                // A failed launch cannot attest the absence of partial effects.
                return run.finish(StopReason::CleanupUnconfirmed);
            }
        });
        let reason = loop {
            if started.elapsed() >= budget {
                break StopReason::LeaseExpired;
            }
            if !self.current(&authority, &request, &mut last_time) {
                break StopReason::AuthorityLost;
            }
            if stop_requested() {
                break StopReason::Requested;
            }
            let observed = run.backend.as_mut().ok_or_else(unavailable)?.observe_held();
            // No backend result can extend the lease or survive an authority
            // change that occurred while the native management query ran.
            if !self.current(&authority, &request, &mut last_time) {
                break StopReason::AuthorityLost;
            }
            if started.elapsed() >= budget {
                break StopReason::LeaseExpired;
            }
            match observed {
                Ok(pid) if pid > 0 => run.update(RuntimePhase::Held, None, Some(pid))?,
                _ => break StopReason::BackendFailed,
            }
            std::thread::sleep(
                Duration::from_millis(50).min(budget.saturating_sub(started.elapsed())),
            );
        };
        run.finish(reason)
    }

    fn current(
        &self,
        authority: &EngineAuthority,
        request: &HeldRequest,
        previous: &mut u64,
    ) -> bool {
        let Some(now) = crate::unix_now() else {
            return false;
        };
        if now < *previous {
            return false;
        }
        *previous = now;
        self.engine
            .lock()
            .ok()
            .is_some_and(|state| authorize(&state, authority, request, now).is_ok())
    }
}

fn authorize(
    state: &State,
    authority: &EngineAuthority,
    r: &HeldRequest,
    now: u64,
) -> io::Result<()> {
    if !crate::valid_id(&r.provider_id)
        || !crate::valid_id(&r.organization)
        || !crate::valid_id(&r.hub_id)
        || r.port_id == 0
        || !hex32(&r.generation)
        || !hex32(&r.correlation_id)
        || !crate::control::hex_hash(&r.policy_sha256)
        || !crate::control::hex_hash(&r.reason_hash)
        || !crate::control::valid_key(&r.idempotency_key)
        || r.routes.is_empty()
        || r.routes.len() > 32
        || r.dns.len() > 16
        || r.organization != state.policy.organization_id
        || r.policy_revision != state.policy.revision
        || r.policy_sha256 != kvp_policy::fingerprint(&state.policy_document)
    {
        return Err(refused());
    }
    // Includes exact fabric/binding identity, live close handle and sender,
    // signature/document consistency, journal freshness and control health.
    let inventory = authority.inventory(state).ok_or_else(refused)?;
    let checked_at = crate::unix_now().ok_or_else(refused)?;
    if checked_at < now || checked_at < inventory.captured_at || checked_at >= inventory.expires_at
    {
        return Err(refused());
    }
    let session = state
        .sessions
        .get(&(r.organization.clone(), r.hub_id.clone(), r.port_id))
        .ok_or_else(refused)?;
    let generation: String = session
        .generation
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !session.is_admitted_now() || generation != r.generation {
        return Err(refused());
    }
    let binding = state
        .policy
        .bindings
        .iter()
        .find(|b| {
            b.organization_id == r.organization && b.hub_id == r.hub_id && b.port_id == r.port_id
        })
        .ok_or_else(refused)?;
    let hub = state
        .fabric
        .hub(&r.organization, &r.organization, &r.hub_id)
        .map_err(|_| refused())?;
    if !hub.port(r.port_id).is_some_and(|p| p.enabled) {
        return Err(refused());
    }
    let verified = state.verified_policy.as_ref().ok_or_else(refused)?;
    let store = state
        .revision_store
        .as_ref()
        .ok_or_else(refused)?
        .lock()
        .map_err(|_| refused())?;
    verified
        .authorize_provider(
            &kvp_policy::ProviderRequest {
                organization_id: &r.organization,
                certificate_der: &binding.certificate_der,
                hub_id: &r.hub_id,
                port_id: r.port_id,
                provider_id: &r.provider_id,
                protocol: kvp_policy::ProviderProtocol::Openvpn,
                layer: kvp_policy::ProviderLayer::L3,
                routes: &r.routes,
                dns: &r.dns,
            },
            checked_at,
            &store,
        )
        .map_err(|_| refused())?;
    Ok(())
}

struct RunGuard<B: HeldBackend> {
    engine: Arc<Mutex<State>>,
    id: String,
    backend: Option<B>,
    finished: bool,
}
impl<B: HeldBackend> RunGuard<B> {
    fn update(
        &self,
        phase: RuntimePhase,
        reason: Option<StopReason>,
        pid: Option<u32>,
    ) -> io::Result<()> {
        let mut state = self.engine.lock().map_err(|_| unavailable())?;
        let record = state
            .provider_runs
            .get_mut(&self.id)
            .ok_or_else(unavailable)?;
        record.phase = phase;
        record.stop_reason = reason;
        record.backend_pid = pid;
        record.observed_at = crate::unix_now().ok_or_else(unavailable)?;
        // Bounded structured log, no token, certificate, routes, DNS or config.
        eprintln!(
            "{}",
            serde_json::json!({"event":"provider_runtime", "mode":"LAB_ONLY", "provider_id":record.provider_id,
            "correlation_id":record.correlation_id, "phase":phase, "reason":reason, "activation":"unavailable"})
        );
        Ok(())
    }
    fn finish(&mut self, reason: StopReason) -> io::Result<RuntimeObservation> {
        // Even if the status lock fails, always attempt native cleanup first.
        let _ = self.update(RuntimePhase::Stopping, Some(reason), None);
        let clean = self.backend.as_mut().is_none_or(|b| b.stop().is_ok());
        let reason = if clean {
            reason
        } else {
            StopReason::CleanupUnconfirmed
        };
        let phase = if reason == StopReason::CleanupUnconfirmed {
            RuntimePhase::Quarantine
        } else {
            RuntimePhase::Stopped
        };
        self.update(phase, Some(reason), None)?;
        self.finished = true;
        let state = self.engine.lock().map_err(|_| unavailable())?;
        state
            .provider_runs
            .get(&self.id)
            .cloned()
            .ok_or_else(unavailable)
    }
}
impl<B: HeldBackend> Drop for RunGuard<B> {
    fn drop(&mut self) {
        if !self.finished {
            if let Some(backend) = &mut self.backend {
                let _ = backend.stop();
            }
            let _ = self.update(
                RuntimePhase::Quarantine,
                Some(StopReason::Interrupted),
                None,
            );
        }
    }
}
