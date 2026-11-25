//! Observation moteur d'une liaison WireGuard signée à une session mTLS réelle.
//! Aucun bail d'admission, registre global, preuve de possession WG ou effet OS.
use crate::{provider_authority::EngineAuthority, State};
use base64::{engine::general_purpose::STANDARD, Engine};
use kvp_policy::{ClientDns, ClientRoute, ProviderGrant, ProviderLayer, ProviderProtocol};
use std::{
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

/// Cible explicite de consultation Rust ; aucun certificat déclaré par l'appelant.
/// Le certificat est toujours celui du transport admis par le moteur.
#[derive(Clone)]
pub struct WireGuardBindingTarget {
    pub organization: String,
    pub hub_id: String,
    pub port_id: u32,
    pub generation: String,
    pub policy_revision: u64,
    pub policy_sha256: String,
    pub provider_id: String,
    pub public_key: [u8; 32],
    pub routes: Vec<ClientRoute>,
    pub dns: Vec<ClientDns>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingError {
    Denied,
    Unavailable,
    Expired,
    Invalidated,
}

/// Fait historique non sérialisable, jamais une capacité d'activation.
/// Le grant est une déclaration signée ; son observation ne prouve pas WG.
pub struct WireGuardBindingObservation {
    grant: ProviderGrant,
    generation: [u8; 16],
    checked_at: u64,
    expires_at: u64,
}
impl WireGuardBindingObservation {
    pub fn grant(&self) -> &ProviderGrant {
        &self.grant
    }
    pub fn generation(&self) -> &[u8; 16] {
        &self.generation
    }
    pub fn checked_at(&self) -> u64 {
        self.checked_at
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Moniteur à usage borné, sans Clone ni renouvellement implicite. Toute perte
/// d'autorité le ferme définitivement ; sa destruction ne touche aucune ressource.
/// observe() doit être rappelé autour du travail de LAB par le compositeur futur.
/// Il ne remplace pas AdmissionAuthority et ne permet pas de construire un permis.
pub struct WireGuardBindingMonitor {
    // Une consultation ne doit pas prolonger le moteur ni ses verrous durables.
    engine: Weak<Mutex<State>>,
    authority: EngineAuthority,
    target: WireGuardBindingTarget,
    control_sha256: String,
    deadline: Instant,
    expires_at: u64,
    last_time: u64,
    failed: bool,
}

fn valid_target(t: &WireGuardBindingTarget) -> bool {
    crate::valid_id(&t.organization)
        && crate::valid_id(&t.hub_id)
        && crate::valid_id(&t.provider_id)
        && t.port_id != 0
        && t.policy_revision != 0
        && t.public_key != [0; 32]
        && t.generation.len() == 32
        && t.generation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && crate::control::hex_hash(&t.policy_sha256)
        && !t.routes.is_empty()
        && t.routes.len() <= 32
        && t.dns.len() <= 16
}

impl WireGuardBindingMonitor {
    pub(crate) fn new(
        engine: Arc<Mutex<State>>,
        token: &str,
        target: WireGuardBindingTarget,
    ) -> Result<Self, BindingError> {
        let started = Instant::now();
        if !valid_target(&target) {
            return Err(BindingError::Denied);
        }
        let authority = EngineAuthority::new().map_err(|_| BindingError::Unavailable)?;
        let now = crate::unix_now().ok_or(BindingError::Unavailable)?;
        let first = {
            let state = engine.lock().map_err(|_| BindingError::Unavailable)?;
            let control = state.control.as_ref().ok_or(BindingError::Denied)?;
            if token.len() != control.token.len()
                || !bool::from(token.as_bytes().ct_eq(control.token.as_bytes()))
            {
                return Err(BindingError::Denied);
            }
            inspect(&state, &authority, &target, now)?
        };
        let expires_at = now.saturating_add(30).min(first.grant.policy_expires_at);
        let deadline = started + Duration::from_secs(expires_at.saturating_sub(now));
        if first.checked_at >= expires_at || Instant::now() >= deadline {
            return Err(BindingError::Expired);
        }
        Ok(Self {
            engine: Arc::downgrade(&engine),
            authority,
            target,
            control_sha256: kvp_policy::fingerprint(token.as_bytes()),
            deadline,
            expires_at,
            last_time: now,
            failed: false,
        })
    }

    /// Relecture complète sous verrou moteur. Aucun cache de session/grant ne
    /// permet de survivre à une révocation, reconnexion ou avance du journal.
    pub fn observe(&mut self) -> Result<WireGuardBindingObservation, BindingError> {
        if self.failed {
            return Err(BindingError::Invalidated);
        }
        // Toute sortie d'erreur ou panic laisse le moniteur fermé.
        self.failed = true;
        let now = crate::unix_now().ok_or(BindingError::Unavailable)?;
        if now < self.last_time || now >= self.expires_at || Instant::now() >= self.deadline {
            return Err(BindingError::Expired);
        }
        let engine = self.engine.upgrade().ok_or(BindingError::Unavailable)?;
        let state = engine.lock().map_err(|_| BindingError::Unavailable)?;
        let control = state.control.as_ref().ok_or(BindingError::Unavailable)?;
        if kvp_policy::fingerprint(control.token.as_bytes()) != self.control_sha256 {
            return Err(BindingError::Denied);
        }
        let mut observation = inspect(&state, &self.authority, &self.target, now)?;
        if observation.checked_at >= self.expires_at || Instant::now() >= self.deadline {
            return Err(BindingError::Expired);
        }
        observation.expires_at = observation.expires_at.min(self.expires_at);
        self.last_time = observation.checked_at;
        self.failed = false;
        Ok(observation)
    }
}

fn inspect(
    state: &State,
    authority: &EngineAuthority,
    t: &WireGuardBindingTarget,
    now: u64,
) -> Result<WireGuardBindingObservation, BindingError> {
    if state.policy.organization_id != t.organization
        || state.policy.revision != t.policy_revision
        || kvp_policy::fingerprint(&state.policy_document) != t.policy_sha256
    {
        return Err(BindingError::Denied);
    }
    // Vérifie document/signature/journal courants, fabric, certificat TLS et worker.
    let inventory = authority
        .inventory(state)
        .ok_or(BindingError::Unavailable)?;
    let session = state
        .sessions
        .get(&(t.organization.clone(), t.hub_id.clone(), t.port_id))
        .ok_or(BindingError::Denied)?;
    let generation: String = session
        .generation
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if !session.is_admitted_now()
        || generation != t.generation
        || !state
            .fabric
            .hub(&t.organization, &t.organization, &t.hub_id)
            .ok()
            .and_then(|hub| hub.port(t.port_id))
            .is_some_and(|port| port.enabled)
    {
        return Err(BindingError::Denied);
    }
    let certificate = session.certificate_sha256.ok_or(BindingError::Denied)?;
    let certificate: String = certificate.iter().map(|b| format!("{b:02x}")).collect();
    let verified = state
        .verified_policy
        .as_ref()
        .ok_or(BindingError::Unavailable)?;
    let key = STANDARD.encode(t.public_key);
    // Consultation seulement : ne pas appeler le vérificateur d'admission avec
    // un faux registre positif pour contourner son exigence d'autorité globale.
    let grant = verified
        .provider_grants()
        .iter()
        .find(|g| {
            g.organization_id == t.organization
                && g.hub_id == t.hub_id
                && g.port_id == t.port_id
                && g.certificate_sha256 == certificate
                && g.provider_id == t.provider_id
                && g.protocol == ProviderProtocol::Wireguard
                && g.layer == ProviderLayer::L3
                && g.wireguard_public_key.as_deref() == Some(key.as_str())
                && g.routes == t.routes
                && g.dns == t.dns
                && g.policy_revision == t.policy_revision
                && g.policy_expires_at == state.policy.expires_at
        })
        .ok_or(BindingError::Denied)?
        .clone();
    let checked_at = crate::unix_now().ok_or(BindingError::Unavailable)?;
    if checked_at < now || checked_at < inventory.captured_at || checked_at >= inventory.expires_at
    {
        return Err(BindingError::Expired);
    }
    let store = state
        .revision_store
        .as_ref()
        .ok_or(BindingError::Unavailable)?
        .lock()
        .map_err(|_| BindingError::Unavailable)?;
    verified
        .check_current(checked_at, &store)
        .map_err(|_| BindingError::Unavailable)?;
    Ok(WireGuardBindingObservation {
        grant,
        generation: session.generation,
        checked_at,
        expires_at: inventory.expires_at,
    })
}
