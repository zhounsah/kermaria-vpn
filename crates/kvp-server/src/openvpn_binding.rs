//! Windows composition of the existing point-to-point Community lab and the
//! running mTLS server. This module is excluded from product builds.
use crate::{
    control::{AdmissionMode, CreateRequest},
    State,
};
use kvp_openvpn::engine_binding::{
    Attestation, Authority, FirstTlsSession, PolicyBinding, ProcessIdentity, Request,
    SessionIdentity, Stage,
};
use kvp_transport_quic::transport::CloseHandle;
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex, MutexGuard, TryLockError, Weak},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const STOP_ACTION: &str = "provider.openvpn-stop";

pub struct CommunityLab {
    engine: Weak<Mutex<State>>,
}

/// Operator-selected port of the independent mTLS session on this engine.
pub struct LabPort {
    pub hub: String,
    pub port: u32,
}

impl CommunityLab {
    pub(crate) fn new(engine: &Arc<Mutex<State>>) -> io::Result<Self> {
        let state = lock(engine, Instant::now() + Duration::from_millis(250))?;
        if !state.policy.lab_only || state.policy.organization_id != "LAB_ONLY" {
            return Err(refused());
        }
        Ok(Self {
            engine: Arc::downgrade(engine),
        })
    }

    /// The caller supplies existing protected lab inputs and the engine's live
    /// control token. Call on a dedicated blocking thread while the server runs.
    pub fn run_when_ready(
        &self,
        root: &Path,
        anchor: &Path,
        token: &str,
        target: LabPort,
    ) -> io::Result<()> {
        if !root.is_absolute()
            || !anchor.is_absolute()
            || !crate::valid_id(&target.hub)
            || target.port == 0
        {
            return Err(refused());
        }
        let engine = self.engine.upgrade().ok_or_else(unavailable)?;
        let token_hash = {
            let state = lock(&engine, Instant::now() + Duration::from_millis(250))?;
            let control = state.control.as_ref().ok_or_else(refused)?;
            if !control.healthy()
                || token.len() != control.token.len()
                || !bool::from(token.as_bytes().ct_eq(control.token.as_bytes()))
            {
                return Err(refused());
            }
            kvp_policy::fingerprint(control.token.as_bytes())
        };
        drop(engine);
        let key = ("LAB_ONLY".to_owned(), target.hub, target.port);
        let deadline = Instant::now() + Duration::from_secs(30);
        let generation = loop {
            let engine = self.engine.upgrade().ok_or_else(unavailable)?;
            let state = lock(&engine, deadline)?;
            if let Some(session) = state.sessions.get(&key).filter(|s| is_live_mtls(s)) {
                break session.generation;
            }
            drop(state);
            drop(engine);
            std::thread::sleep(
                Duration::from_millis(20).min(deadline.saturating_duration_since(Instant::now())),
            );
        };
        let mut authority = EngineBinding {
            engine: self.engine.clone(),
            token_hash,
            target: (key.1, key.2, generation),
            owner: None,
        };
        kvp_openvpn::windows_community_held::tunnel::run_policy_with_engine(
            "LAB_ONLY",
            root,
            anchor,
            &mut authority,
        )
    }
}

struct EngineBinding {
    engine: Weak<Mutex<State>>,
    token_hash: String,
    target: (String, u32, [u8; 16]),
    owner: Option<OwnedBinding>,
}
struct OwnedBinding {
    policy: PolicyBinding,
    identity: SessionIdentity,
    stage: Stage,
    process: Option<ProcessIdentity>,
    tls: Option<FirstTlsSession>,
    failed: bool,
}

impl EngineBinding {
    fn attest_current(&mut self, r: &Request, deadline: Instant) -> io::Result<Attestation> {
        let hash = request_hash(r)?;
        if r.policy.grant.hub_id != self.target.0 || r.policy.grant.port_id != self.target.1 {
            return Err(refused());
        }
        if let Some(owner) = self.owner.as_mut() {
            owner.advance(r)?;
        } else if r.stage != Stage::BeforeSpawn
            || r.session.is_some()
            || r.process.is_some()
            || r.tls.is_some()
        {
            return Err(refused());
        }
        let engine = self.engine.upgrade().ok_or_else(unavailable)?;
        let state = lock(&engine, deadline)?;
        let identity = inspect_live(&state, &self.token_hash, &r.policy, deadline)?;
        if identity.generation != self.target.2 {
            return Err(refused());
        }
        if let Some(owner) = self.owner.as_ref() {
            if owner.identity != identity {
                return Err(refused());
            }
        } else {
            self.owner = Some(OwnedBinding {
                policy: r.policy.clone(),
                identity: identity.clone(),
                stage: r.stage,
                process: None,
                tls: None,
                failed: false,
            });
        }
        Ok(Attestation {
            request_sha256: hash,
            identity,
        })
    }
}

impl OwnedBinding {
    fn same_scope(&self, r: &Request) -> bool {
        r.session.as_ref() == Some(&self.identity)
            && r.policy.organization == self.policy.organization
            && r.policy.grant == self.policy.grant
            && (r.policy.revision > self.policy.revision
                || (r.policy.revision == self.policy.revision
                    && r.policy.document_sha256 == self.policy.document_sha256))
    }

    fn advance(&mut self, r: &Request) -> io::Result<()> {
        if self.failed || !self.same_scope(r) {
            return Err(refused());
        }
        let process_valid = r.process.is_some_and(|p| p.pid > 0 && p.creation_time > 0);
        let allowed = match (self.stage, r.stage) {
            (previous, current) if previous == current => {
                self.process == r.process && self.tls == r.tls
            }
            (Stage::BeforeSpawn, Stage::Suspended) => process_valid && r.tls.is_none(),
            (Stage::Suspended, Stage::Held) | (Stage::Held, Stage::Released) => {
                self.process == r.process && r.tls.is_none()
            }
            (Stage::Released, Stage::TlsObserved) => {
                self.process == r.process
                    && r.tls.is_some_and(|t| {
                        t.barrier > 0
                            && t.tls >= t.barrier
                            && t.aes >= t.barrier
                            && t.connected >= t.tls
                    })
            }
            _ => false,
        };
        if !allowed {
            return Err(refused());
        }
        // Capture the process even if the following policy lookup detects a
        // revocation. The controller still owes teardown for this exact Job.
        self.process = r.process;
        self.tls = r.tls;
        self.policy = r.policy.clone();
        self.stage = r.stage;
        Ok(())
    }
}

impl Authority for EngineBinding {
    fn attest(&mut self, r: &Request, deadline: Instant) -> io::Result<Attestation> {
        let result = self.attest_current(r, deadline);
        if result.is_err() {
            if let Some(owner) = self.owner.as_mut() {
                owner.failed = true;
            }
        }
        result
    }

    fn record_teardown(
        &mut self,
        r: &Request,
        identity: &SessionIdentity,
        deadline: Instant,
    ) -> io::Result<String> {
        let hash = request_hash(r)?;
        let owner = self.owner.as_mut().ok_or_else(refused)?;
        if r.stage != Stage::Teardown
            || owner.stage == Stage::Teardown
            || !owner.same_scope(r)
            || identity != &owner.identity
            || owner.process.is_none()
            || r.process != owner.process
            || r.tls != owner.tls
        {
            return Err(refused());
        }
        owner.failed = true;
        let engine = self.engine.upgrade().ok_or_else(unavailable)?;
        let mut state = lock(&engine, deadline)?;
        let control = state.control.as_mut().ok_or_else(unavailable)?;
        if !control.healthy()
            || control.organization != owner.identity.organization
            || kvp_policy::fingerprint(control.token.as_bytes()) != self.token_hash
        {
            return Err(refused());
        }
        // The controller calls this only after confirming the Job is empty.
        // Persist an action bound to the signed nonce and the exact challenge,
        // without storing certificate material, the token or backend text.
        let nonce_hash = kvp_policy::fingerprint(
            format!("kermaria-openvpn-stop:{}", r.policy.grant.nonce).as_bytes(),
        );
        let entry = CreateRequest {
            organization: owner.identity.organization.clone(),
            id: owner.policy.grant.provider_id.clone(),
            name: hash.clone(),
            reason_hash: hash.clone(),
            key: format!(
                "{}-{}-{}-{}-{}",
                &nonce_hash[..8],
                &nonce_hash[8..12],
                &nonce_hash[12..16],
                &nonce_hash[16..20],
                &nonce_hash[20..32]
            ),
        };
        if control
            .inspect_action(&entry, STOP_ACTION)
            .map_err(|_| refused())?
        {
            return Err(refused());
        }
        before(deadline)?;
        control
            .commit_action(&entry, STOP_ACTION)
            .map_err(|_| unavailable())?;
        owner.stage = Stage::Teardown;
        before(deadline)?;
        Ok(hash)
    }
}

fn inspect_live(
    state: &State,
    token_hash: &str,
    policy: &PolicyBinding,
    deadline: Instant,
) -> io::Result<SessionIdentity> {
    let control = state.control.as_ref().ok_or_else(unavailable)?;
    let verified = state.verified_policy.as_ref().ok_or_else(unavailable)?;
    let now = crate::unix_now().ok_or_else(unavailable)?;
    if policy.organization != "LAB_ONLY"
        || !state.policy.lab_only
        || !control.healthy()
        || control.admission_mode() != AdmissionMode::Open
        || control.organization != policy.organization
        || kvp_policy::fingerprint(control.token.as_bytes()) != token_hash
        || state.policy.organization_id != policy.organization
        || state.policy.revision != policy.revision
        || verified.policy().revision != policy.revision
        || verified.policy().organization_id != policy.organization
        || !verified.policy().lab_only
        || verified.document() != state.policy_document
        || verified.signature() != state.policy_signature
        || kvp_policy::fingerprint(verified.document()) != policy.document_sha256
    {
        return Err(refused());
    }
    let grant = &policy.grant;
    let key = (
        policy.organization.clone(),
        grant.hub_id.clone(),
        grant.port_id,
    );
    let session = state.sessions.get(&key).ok_or_else(refused)?;
    // A configured certificate, a pending worker, a directory session and a
    // QUIC certificate cannot witness this Windows mTLS binding.
    if !is_live_mtls(session) {
        return Err(refused());
    }
    let cert = hex(&session.certificate_sha256.ok_or_else(refused)?);
    let binding = verified
        .policy()
        .bindings
        .iter()
        .find(|b| {
            b.organization_id == policy.organization
                && b.hub_id == grant.hub_id
                && b.port_id == grant.port_id
                && kvp_policy::fingerprint(&b.certificate_der) == cert
        })
        .ok_or_else(refused)?;
    let hub = state
        .fabric
        .hub(&policy.organization, &policy.organization, &grant.hub_id)
        .map_err(|_| refused())?;
    if cert != grant.certificate_sha256
        || !hub.port(grant.port_id).is_some_and(|p| {
            p.enabled
                && p.kind == kvp_switch::PortKind::Client
                && p.vlan == kvp_switch::VlanPolicy::Access(binding.vlan_id)
                && p.allowed_sources.as_ref().is_some_and(|sources| {
                    sources.len() == 1 && sources.contains(&binding.source_mac)
                })
        })
        || !hub.port(grant.peer_port_id).is_some_and(|p| p.enabled)
    {
        return Err(refused());
    }
    let store = lock(
        state.revision_store.as_ref().ok_or_else(unavailable)?,
        deadline,
    )?;
    let checked = crate::unix_now().ok_or_else(unavailable)?;
    if checked < now
        || verified
            .authorize_openvpn_tunnel(
                &grant.provider_id,
                &binding.certificate_der,
                checked,
                &store,
            )
            .map_err(|_| refused())?
            != grant
        || !session.is_admitted_now()
    {
        return Err(refused());
    }
    before(deadline)?;
    Ok(SessionIdentity {
        organization: policy.organization.clone(),
        principal: format!("x509:{cert}"),
        session: hex(&session.generation),
        generation: session.generation,
        certificate_sha256: cert,
        hub: grant.hub_id.clone(),
        port: grant.port_id,
    })
}

fn is_live_mtls(session: &crate::ActiveSession) -> bool {
    session.is_admitted_now()
        && !session.sender.is_closed()
        && session.generation != [0; 16]
        && matches!(session.identity, crate::SessionIdentity::Certificate)
        && session.transport == "tls_tcp"
        && matches!(session.closer.as_ref(), Some(CloseHandle::Tls(close))
            if !*close.borrow() && close.receiver_count() > 0)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn request_hash(r: &Request) -> io::Result<String> {
    if r.domain != "KERMARIA_OPENVPN_MTLS_BINDING_V1" || r.challenge == [0; 32] {
        return Err(refused());
    }
    r.digest()
}

fn before(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>, deadline: Instant) -> io::Result<MutexGuard<'_, T>> {
    loop {
        before(deadline)?;
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => return Err(unavailable()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(
                Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
            ),
        }
    }
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "OpenVPN engine binding refused",
    )
}

fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "OpenVPN engine unavailable")
}

#[cfg(test)]
#[path = "openvpn_binding_tests.rs"]
mod tests;
