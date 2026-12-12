//! LAB_ONLY : serveur QUIC et commutateur en mémoire, sans accès NIC.
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use kvp_switch::{Fabric, Limits, PeerQuotaBasis, Port, PortKind};
use kvp_transport_quic::transport::Session;
use kvp_transport_quic::{is_isolated_lab_ip, AdmissionBindingV3, AdmissionRequest, Grant};
use quinn::Endpoint;
use rustls::pki_types::CertificateDer;
use thiserror::Error;
use tokio::sync::mpsc;

mod control;
mod ethernet_bridge;
#[cfg(test)]
mod ipv6_p4_tests;
pub mod directory_broker;
mod identity_directory;
mod local_session_access;
mod password_network_grant;
#[cfg(test)]
mod password_network_transition_tests;
pub mod enrollment;
#[cfg(target_os = "linux")]
pub mod global_resource_owner_lab;
pub mod listeners;
#[cfg(target_os = "linux")]
pub mod machine_owner_lab;
pub mod policy_authority_lab;
#[cfg(all(windows, feature = "lab-tools"))]
pub mod openvpn_binding;
mod provider_authority;
pub mod provider_runtime;
mod rate_limit_audit;
mod router;
mod status;
#[cfg(any(test, feature = "lab-tools"))]
pub mod windows_host_port;
pub mod wireguard_binding;
pub use control::{ControlConfig, ControlJournalReview, verify_control_journal};
pub use status::{StatusConfig, StatusService};

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("signature de politique invalide")]
    InvalidSignature,
    #[error("politique invalide")]
    InvalidPolicy,
}

pub use kvp_policy::{Binding, Policy, Rule, VerifiedPolicy};

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn unix_now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

type Key = (String, String, u32);
#[derive(Clone, Debug)]
enum FrameOrigin {
    Session { key: Key, generation: [u8; 16], epoch: u64 },
    Bridge { key: Key, epoch: u64, channel: mpsc::Sender<ethernet_bridge::Frame> },
}
impl PartialEq for FrameOrigin {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Session { key: a, generation: ag, epoch: ae }, Self::Session { key: b, generation: bg, epoch: be }) => a == b && ag == bg && ae == be,
            (Self::Bridge { key: a, epoch: ae, channel: ac }, Self::Bridge { key: b, epoch: be, channel: bc }) => a == b && ae == be && ac.same_channel(bc),
            _ => false,
        }
    }
}
impl Eq for FrameOrigin {}
impl FrameOrigin {
    fn organization(&self) -> &str {
        match self { Self::Session { key, .. } | Self::Bridge { key, .. } => &key.0 }
    }
    fn is_current(&self, state: &State) -> bool {
        match self {
            Self::Session { key, generation, epoch } => state.epoch == *epoch && state.sessions.get(key)
                .is_some_and(|session| session.generation == *generation && session.is_admitted_now()),
            Self::Bridge { key, epoch, channel } => state.epoch == *epoch && state.bridge_senders.get(key).is_some_and(|current| current.same_channel(channel))
                && ethernet_bridge::fabric_port(state, key).is_some(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct QueuedFrame {
    bytes: Vec<u8>,
    origin: FrameOrigin,
}
impl QueuedFrame {
    fn source_send_decision(&self, state: &State, organization: &str, polled: bool) -> Result<bool, kvp_transport_quic::Error> {
        if self.origin.organization() == organization && self.origin.is_current(state) { return Ok(true); }
        // A pending write may already have emitted a partial framed packet.
        // Close that recipient stream rather than resume it out of alignment.
        if polled { Err(kvp_transport_quic::Error::Unauthorized) } else { Ok(false) }
    }
}
impl std::ops::Deref for QueuedFrame {
    type Target = [u8];
    fn deref(&self) -> &Self::Target { &self.bytes }
}
impl PartialEq<Vec<u8>> for QueuedFrame {
    fn eq(&self, other: &Vec<u8>) -> bool { self.bytes == *other }
}
#[derive(Clone)]
enum SessionIdentity {
    Certificate,
    CommercialCertificate { layer: u8, local_account_id: Option<String> },
    Directory { subject_hash: [u8; 32], sid: String, layer: u8, required_group_sid: Option<String>, session_epoch: Option<String>, local_access: Option<local_session_access::AuthorizationWindow> },
    #[cfg(any(test, feature = "lab-tools"))]
    Local,
}
struct ActiveSession {
    sender: mpsc::Sender<QueuedFrame>,
    // Identifiant aléatoire distinct à chaque admission, y compris après redémarrage.
    generation: [u8; 16],
    certificate_sha256: Option<[u8; 32]>,
    identity: SessionIdentity,
    admitted: bool,
    // Preserve the deadline advertised to this TLS peer across policy renewal.
    admission_expires_at: Option<u64>,
    closer: Option<kvp_transport_quic::transport::CloseHandle>,
    transport: &'static str,
    listener_id: String,
}
impl ActiveSession {
    fn access_is_current(&self, now: Instant) -> bool {
        if self.admission_expires_at.is_some_and(|expiry| unix_now().is_none_or(|now| now >= expiry))
        {
            return false;
        }
        match &self.identity {
            SessionIdentity::Directory { sid, required_group_sid, local_access, .. }
                if sid.starts_with("local:") || required_group_sid.is_some() || local_access.is_some() =>
                local_access.is_some_and(|window| window.is_current(now)),
            _ => true,
        }
    }

    fn is_admitted_now(&self) -> bool {
        self.admitted && self.access_is_current(Instant::now())
    }
}
impl Drop for ActiveSession {
    fn drop(&mut self) {
        if let Some(closer) = &self.closer {
            closer.close();
        }
    }
}
#[derive(Clone, Copy, Default)]
struct DeliveryRejections {
    full: u64,
    closed: u64,
}

pub(crate) struct State {
    pub(crate) fabric: Fabric,
    sessions: BTreeMap<Key, ActiveSession>,
    bridge_senders: BTreeMap<Key, mpsc::Sender<ethernet_bridge::Frame>>,
    bridge_counters: BTreeMap<Key, ethernet_bridge::Counters>,
    delivery_rejections: BTreeMap<Key, DeliveryRejections>,
    rate_limit_audit: rate_limit_audit::RateLimitAudit,
    certificate_authority_sha256: Option<String>,
    pub(crate) start: Instant,
    pub(crate) epoch: u64,
    pub(crate) policy: Policy,
    pub(crate) policy_document: Vec<u8>,
    pub(crate) policy_signature: Vec<u8>,
    pub(crate) verified_policy: Option<VerifiedPolicy>,
    pub(crate) revision_store: Option<Arc<Mutex<kvp_policy::RevisionStore>>>,
    pub(crate) control: Option<control::ControlStore>,
    pub(crate) router: Option<router::RouterEngine>,
    pub(crate) provider_runs: BTreeMap<String, provider_runtime::RuntimeObservation>,
    pub(crate) listeners: Option<listeners::ListenerController>,
    pub(crate) commercial_listener: Option<CommercialListener>,
}

impl State {
    fn record_delivery_rejection<T>(&mut self, mode: AuditMode, key: Key, bridge: bool, error: mpsc::error::TrySendError<T>) {
        use mpsc::error::TrySendError;
        let full = matches!(error, TrySendError::Full(_));
        let name = match (bridge, full) {
            (true, true) => "bridge_delivery_queue_full",
            (true, false) => "bridge_delivery_queue_closed",
            (false, true) => "delivery_queue_full",
            (false, false) => "delivery_queue_closed",
        };
        if !matches!(mode, AuditMode::Commercial) {
            event(mode, name, &key.0, &key.1, key.2);
            return;
        }
        // Only signed destination ports can reach this point. Keep exact
        // per-revision totals while bounding repeated stderr work under lock.
        let counts = self.delivery_rejections.entry(key.clone()).or_default();
        let count = if full { &mut counts.full } else { &mut counts.closed };
        *count = count.saturating_add(1);
        if count.is_power_of_two() {
            let mut record = event_record(mode, name, &key.0, &key.1, key.2);
            record["count"] = count.to_string().into();
            record["policy_revision"] = self.policy.revision.to_string().into();
            eprintln!("{record}");
        }
    }

    fn commercial_listener_id(&self, port: u16, transport: &str) -> Option<String> {
        let config = &self.commercial_listener.as_ref()?.config;
        let index = config.listeners.iter().position(|spec|
            spec.enabled && spec.port == port && spec.transport == transport)?;
        Some(if index == 0 { "commercial-tls".into() } else { config.listeners[index].id.clone() })
    }

    // A maintenance revision fences an admission that reserved its slot before
    // drain, even if the node reopens before that handshake completes.
    fn commercial_admission_epoch(&self) -> Option<u64> {
        match &self.control {
            Some(control) if control.healthy() && control.admission_mode() == control::AdmissionMode::Open =>
                Some(control.admission_revision()),
            Some(_) => None,
            None => Some(0),
        }
    }
}

#[derive(Clone)]
pub(crate) struct CommercialListener {
    config: listeners::ListenerConfig,
    append: Option<listeners::CommercialListenerAppend>,
    certificate_sha256: Option<String>,
    metrics: Arc<kvp_transport_quic::transport::Metrics>,
    live: Arc<std::sync::atomic::AtomicBool>,
    admission_loop: Arc<std::sync::atomic::AtomicBool>,
}
struct CommercialListenerGuard(Arc<std::sync::atomic::AtomicBool>);
impl CommercialListenerGuard {
    fn activate(flag: &Arc<std::sync::atomic::AtomicBool>) -> Self {
        flag.store(true, std::sync::atomic::Ordering::Release);
        Self(flag.clone())
    }
}
impl Drop for CommercialListenerGuard {
    fn drop(&mut self) { self.0.store(false, std::sync::atomic::Ordering::Release); }
}

// Doit être appelé sous le verrou moteur ; un ordre ancien ne retire jamais une nouvelle admission.
fn remove_session_generation(
    sessions: &mut BTreeMap<Key, ActiveSession>,
    key: &Key,
    generation: [u8; 16],
) -> bool {
    if sessions
        .get(key)
        .is_some_and(|entry| entry.generation == generation)
    {
        sessions.remove(key);
        true
    } else {
        false
    }
}

pub struct Server {
    endpoints: Vec<Endpoint>,
    policy: VerifiedPolicy,
    grants: Vec<Grant>,
    state: Arc<Mutex<State>>,
    allowed_lab_peers: Option<Vec<IpAddr>>,
    active_candidate: bool,
    source: Option<PolicySource>,
    listeners: Option<listeners::ListenerController>,
    #[cfg(any(test, feature = "lab-tools"))]
    host_port: Option<(windows_host_port::Spec, CertificateDer<'static>)>,
    windows_trust: bool,
    identity_directory: Option<PathBuf>,
}

#[derive(Clone, Copy)]
enum AuditMode {
    Lab,
    ActiveCandidate,
    Commercial,
}
impl AuditMode {
    fn from_verified(policy: &VerifiedPolicy) -> Self {
        if policy.policy().lab_only {
            Self::Lab
        } else {
            Self::ActiveCandidate
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Lab => "LAB_ONLY",
            Self::ActiveCandidate => "ACTIVE_CANDIDATE",
            Self::Commercial => "COMMERCIAL",
        }
    }
}
fn event_unix_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
}

fn event_record(mode: AuditMode, name: &str, org: &str, hub: &str, port: u32) -> serde_json::Value {
    let timestamp_unix_ms = event_unix_ms();
    serde_json::json!({"event":name,"organization_id":org,"hub_id":hub,"port_id":port,"mode":mode.label(),"timestamp_unix_ms":timestamp_unix_ms})
}

fn event(mode: AuditMode, name: &str, org: &str, hub: &str, port: u32) {
    eprintln!("{}", event_record(mode, name, org, hub, port));
}

// Opt-in only: digests can still identify repeated traffic. The bound applies to
// the whole process, and a queue event never asserts delivery to the peer.
fn frame_trace_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("KVPN_LAB_FRAME_TRACE").as_deref() == Ok("LAB_ONLY"))
}

fn frame_trace_record(
    mode: AuditMode,
    stage: &str,
    org: &str,
    hub: &str,
    port: u32,
    generation: [u8; 16],
    frame: &[u8],
) -> serde_json::Value {
    use std::fmt::Write;
    let digest = ring::digest::digest(&ring::digest::SHA256, frame);
    let mut sha256 = String::with_capacity(64);
    let mut session = String::with_capacity(32);
    for b in digest.as_ref() {
        write!(&mut sha256, "{b:02X}").expect("string write");
    }
    for b in generation {
        write!(&mut session, "{b:02X}").expect("string write");
    }
    let mut record = event_record(mode, "frame_trace", org, hub, port);
    record["stage"] = stage.into();
    record["session"] = session.into();
    record["bytes"] = frame.len().into();
    record["sha256"] = sha256.into();
    record["semantics"] = "local_stage_completion".into();
    record
}

fn trace_frame(
    mode: AuditMode,
    stage: &str,
    org: &str,
    hub: &str,
    port: u32,
    generation: [u8; 16],
    frame: &[u8],
) {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    if !frame_trace_enabled() {
        return;
    }
    let index = COUNT.fetch_add(1, Ordering::Relaxed);
    if index < 256 {
        eprintln!(
            "{}",
            frame_trace_record(mode, stage, org, hub, port, generation, frame)
        );
    } else if index == 256 {
        event(mode, "frame_trace_limit_reached", "", "", 0);
    }
}

fn build_fabric(policy: &Policy) -> Result<(Fabric, Vec<Grant>), ServerError> {
    build_fabric_with_subjects(policy, &[])
}
fn build_commercial_fabric(verified: &VerifiedPolicy) -> Result<(Fabric, Vec<Grant>), ServerError> {
    let policy = verified.policy();
    let subjects = verified.subject_bindings();
    let (mut fabric, grants) = build_fabric_with_subjects(policy, subjects)?;
    configure_ethernet_segments(&mut fabric, policy, subjects)?;
    configure_peer_quotas(&mut fabric, policy)?;
    Ok((fabric, grants))
}

fn configure_peer_quotas(fabric: &mut Fabric, policy: &Policy) -> Result<(), ServerError> {
    for quota in &policy.peer_unicast_quotas {
        let basis = match quota.authorization {
            kvp_policy::PeerQuotaAuthorization::Rule => PeerQuotaBasis::Learned,
            kvp_policy::PeerQuotaAuthorization::Segment => PeerQuotaBasis::Reserved,
        };
        fabric.hub_mut(&policy.organization_id, &policy.organization_id, &quota.hub_id)
            .map_err(|_| ServerError::InvalidPolicy)?
            .set_peer_unicast_quota(quota.from_port, quota.to_port, quota.max_frames_per_second, basis)
            .map_err(|_| ServerError::InvalidPolicy)?;
    }
    Ok(())
}

fn configure_ethernet_segments(
    fabric: &mut Fabric,
    policy: &Policy,
    subjects: &[kvp_policy::SubjectBinding],
) -> Result<(), ServerError> {
    let org = &policy.organization_id;
    let mut bridges = BTreeMap::new();
    for segment in &policy.ethernet_segments {
        if let Some(bridge) = &segment.bridge {
            let vlans = bridge.trunk.as_ref().map_or(std::slice::from_ref(&segment.vlan_id), |trunk| trunk.allowed_vlans.as_slice());
            for &vlan in vlans {
                bridges.insert((segment.hub_id.as_str(), vlan), bridge);
            }
        }
    }
    for segment in &policy.ethernet_segments {
        let clients = policy.bindings.iter()
            .filter(|b| b.hub_id == segment.hub_id && b.vlan_id == segment.vlan_id)
            .map(|b| (b.port_id, b.source_mac))
            .chain(subjects.iter()
                .filter(|b| b.hub_id == segment.hub_id && b.vlan_id == segment.vlan_id)
                .map(|b| (b.port_id, b.source_mac)));
        let mut clients = clients.peekable();
        // An empty bridge configuration has no forwarding port and cannot
        // start a physical capture worker until a later policy adds a member.
        if clients.peek().is_none() {
            continue;
        }
        let hub = fabric.hub_mut(org, org, &segment.hub_id)
            .map_err(|_| ServerError::InvalidPolicy)?;
        let mut ports = Vec::new();
        for (port, mac) in clients {
            hub.reserve_mac(segment.vlan_id, mac, port).map_err(|_| ServerError::InvalidPolicy)?;
            ports.push(port);
        }
        for interface in policy.router.iter().flat_map(|router| &router.interfaces)
            .filter(|interface| interface.hub_id == segment.hub_id && interface.vlan_id == segment.vlan_id)
        {
            hub.reserve_mac(segment.vlan_id, interface.mac, interface.port_id)
                .map_err(|_| ServerError::InvalidPolicy)?;
        }
        if let Some(bridge) = bridges.get(&(segment.hub_id.as_str(), segment.vlan_id)) {
            if hub.port(bridge.port_id).is_none() {
                let mut port = Port::access(PortKind::Bridge, segment.vlan_id);
                port.max_unicast_frames_per_second = bridge.max_unicast_frames_per_second;
                if let Some(trunk) = &bridge.trunk {
                    port.vlan = kvp_switch::VlanPolicy::Trunk {
                        allowed: trunk.allowed_vlans.iter().copied().collect(),
                        pvid: trunk.native_vlan,
                    };
                }
                hub.attach_port(bridge.port_id, port).map_err(|_| ServerError::InvalidPolicy)?;
            }
            ports.push(bridge.port_id);
        }
        for &from in &ports {
            for &to in &ports {
                if from != to {
                    hub.allow(from, to).map_err(|_| ServerError::InvalidPolicy)?;
                }
            }
        }
    }
    Ok(())
}
fn build_fabric_with_subjects(policy: &Policy, subjects: &[kvp_policy::SubjectBinding]) -> Result<(Fabric, Vec<Grant>), ServerError> {
    let mut fabric = Fabric::new(256);
    let mut hubs = BTreeSet::new();
    for b in &policy.bindings {
        if hubs.insert((b.organization_id.clone(), b.hub_id.clone())) {
            fabric
                .create_hub(
                    &b.organization_id,
                    &b.organization_id,
                    &b.hub_id,
                    Limits::default(),
                )
                .map_err(|_| ServerError::InvalidPolicy)?;
        }
        let hub = fabric
            .hub_mut(&b.organization_id, &b.organization_id, &b.hub_id)
            .map_err(|_| ServerError::InvalidPolicy)?;
        let mut port = Port::access(PortKind::Client, b.vlan_id);
        port.max_unicast_frames_per_second = b.max_unicast_frames_per_second;
        port.allowed_sources = Some([b.source_mac].into_iter().collect());
        hub.attach_port(b.port_id, port)
            .map_err(|_| ServerError::InvalidPolicy)?;
    }
    for b in subjects {
        if hubs.insert((b.organization_id.clone(), b.hub_id.clone())) {
            fabric.create_hub(&b.organization_id, &b.organization_id, &b.hub_id, Limits::default())
                .map_err(|_| ServerError::InvalidPolicy)?;
        }
        let hub = fabric.hub_mut(&b.organization_id, &b.organization_id, &b.hub_id)
            .map_err(|_| ServerError::InvalidPolicy)?;
        let mut port = Port::access(PortKind::Client, b.vlan_id);
        port.max_unicast_frames_per_second = b.max_unicast_frames_per_second;
        port.unicast_quota_bridge_only = true;
        port.allowed_sources = Some([b.source_mac].into_iter().collect());
        hub.attach_port(b.port_id, port).map_err(|_| ServerError::InvalidPolicy)?;
    }
    if let Some(router) = &policy.router {
        for interface in &router.interfaces {
            let hub = fabric
                .hub_mut(
                    &policy.organization_id,
                    &policy.organization_id,
                    &interface.hub_id,
                )
                .map_err(|_| ServerError::InvalidPolicy)?;
            let mut port = Port::access(PortKind::Router, interface.vlan_id);
            port.allowed_sources = Some([interface.mac].into_iter().collect());
            hub.attach_port(interface.port_id, port)
                .map_err(|_| ServerError::InvalidPolicy)?;
        }
    }
    for r in &policy.rules {
        fabric
            .hub_mut(&r.organization_id, &r.organization_id, &r.hub_id)
            .and_then(|hub| {
                hub.allow(r.from_port, r.to_port)
                    .map_err(|_| kvp_switch::FabricError::UnknownHub)
            })
            .map_err(|_| ServerError::InvalidPolicy)?;
    }
    let grants = policy
        .bindings
        .iter()
        .map(|b| Grant {
            certificate: CertificateDer::from(b.certificate_der.clone()),
            organization_id: b.organization_id.clone(),
            hub_id: b.hub_id.clone(),
        })
        .collect();
    Ok((fabric, grants))
}

pub fn prepare_policy(policy: &Policy) -> Result<(), kvp_policy::Error> {
    prepare_policy_with_control_hubs(policy, None)
}

fn prepare_policy_with_control_hubs(
    policy: &Policy,
    control_hubs: Option<&BTreeSet<String>>,
) -> Result<(), kvp_policy::Error> {
    prepare_policy_with_subjects(policy, &[], control_hubs)
}
fn prepare_policy_with_subjects(policy: &Policy, subjects: &[kvp_policy::SubjectBinding], control_hubs: Option<&BTreeSet<String>>) -> Result<(), kvp_policy::Error> {
    let (mut fabric, _) = build_fabric_with_subjects(policy, subjects).map_err(|_| kvp_policy::Error::Invalid)?;
    configure_ethernet_segments(&mut fabric, policy, subjects).map_err(|_| kvp_policy::Error::Invalid)?;
    configure_peer_quotas(&mut fabric, policy).map_err(|_| kvp_policy::Error::Invalid)?;
    router::RouterEngine::new_with_subjects(policy, subjects).map_err(|_| kvp_policy::Error::Invalid)?;
    if let Some(control_hubs) = control_hubs {
        merge_control_hubs(&mut fabric, &policy.organization_id, control_hubs)
            .map_err(|_| kvp_policy::Error::Invalid)?;
    }
    Ok(())
}

// The journal owns only the existence of an empty administrative hub. A hub
// with the same identity from verified policy already contains its signed ports;
// preserve it unchanged. This deterministic merge also works after a crash.
fn merge_control_hubs(
    fabric: &mut Fabric,
    organization: &str,
    hubs: &BTreeSet<String>,
) -> Result<(), ServerError> {
    for id in hubs {
        if fabric.hub(organization, organization, id).is_err() {
            fabric
                .create_hub(organization, organization, id, Limits::default())
                .map_err(|_| ServerError::InvalidPolicy)?;
        }
    }
    Ok(())
}

/// Source locale, lecture seulement. Le fichier d'état reste verrouillé jusqu'à l'arrêt.
pub struct PolicySource {
    document: PathBuf,
    signature: PathBuf,
    public_key: Vec<u8>,
    organization: String,
    store: Arc<Mutex<kvp_policy::RevisionStore>>,
    seen: String,
    verified_fingerprint: String,
    active_candidate: bool,
    production: Option<ProductionPolicySource>,
    local_withdrawal_reader: Option<LocalWithdrawalReader>,
    audit_mode: AuditMode,
}
struct PolicyUpdate {
    verified: VerifiedPolicy,
    local_withdrawal: bool,
}

type ProductionMaterialGuard = fn(
    &kvp_policy::production::ProductionPolicyFiles,
    &std::path::Path,
) -> Result<(), kvp_policy::production::Error>;

type LocalWithdrawalReader = Box<dyn FnMut(&kvp_policy::production::ProductionPolicyFiles, u64)
    -> Result<Option<(kvp_policy::production::ProductionPolicyFiles, VerifiedPolicy)>, kvp_policy::production::Error> + Send>;

struct ProductionPolicySource {
    files: kvp_policy::production::ProductionPolicyFiles,
    guard: Option<ProductionMaterialGuard>,
}
impl ProductionPolicySource {
    fn verify(&self, now: u64) -> Result<(kvp_policy::production::TrustAnchor, VerifiedPolicy), kvp_policy::production::Error> {
        self.verify_selected(now, None)
    }

    fn verify_selected(&self, now: u64, expected: Option<&std::path::Path>) -> Result<(kvp_policy::production::TrustAnchor, VerifiedPolicy), kvp_policy::production::Error> {
        self.files.verify_checked(now, |history| {
            if expected.is_some_and(|selected| selected != history) {
                return Err(kvp_policy::production::Error::Replay);
            }
            if let Some(guard) = self.guard {
                guard(&self.files, history)?;
            }
            Ok(())
        })
    }
}

impl PolicySource {
    /// New-installation PROD trust, independently pinned public checkpoint and
    /// the existing engine HMAC journal. Never loads the historical LAB signer.
    pub fn open_production(
        files: kvp_policy::production::ProductionPolicyFiles,
        state_path: PathBuf,
        journal_secret: &[u8],
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        Self::open_production_source(ProductionPolicySource { files, guard: None }, state_path, journal_secret, None)
    }

    /// Use the host's protected-storage check for the exact selected history
    /// both at startup and on each reload.
    pub fn open_production_guarded(
        files: kvp_policy::production::ProductionPolicyFiles,
        state_path: PathBuf,
        journal_secret: &[u8],
        guard: ProductionMaterialGuard,
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        Self::open_production_guarded_at_checkpoint(files, state_path, journal_secret, guard, None)
    }

    /// For a startup with an independently observed checkpoint, bind the
    /// first journal commit to the history selected by that exact checkpoint.
    pub fn open_production_guarded_at_checkpoint(
        files: kvp_policy::production::ProductionPolicyFiles,
        state_path: PathBuf,
        journal_secret: &[u8],
        guard: ProductionMaterialGuard,
        checkpoint: Option<&kvp_policy::production::Checkpoint>,
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        let expected = if let Some(checkpoint) = checkpoint {
            let directory = files.publication_directory.as_deref().ok_or(kvp_policy::Error::Invalid)?;
            Some(kvp_policy::production::publication_history_path(directory, checkpoint)
                .map_err(|_| kvp_policy::Error::Invalid)?)
        } else { None };
        Self::open_production_source(ProductionPolicySource { files, guard: Some(guard) },
            state_path, journal_secret, expected.as_deref())
    }

    fn open_production_source(
        production: ProductionPolicySource,
        state_path: PathBuf,
        journal_secret: &[u8],
        expected_history: Option<&std::path::Path>,
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        let (trust, policy) = production.verify_selected(unix_now().ok_or(kvp_policy::Error::Time)?, expected_history)
            .map_err(|_| kvp_policy::Error::Invalid)?;
        let mut store = kvp_policy::RevisionStore::open(&state_path, &trust.organization_id,
            &trust.issuer_public_key, journal_secret)?;
        let verified = VerifiedPolicy::verify_active_candidate_and_commit_checked_with_subjects(policy.document(), policy.signature(),
            &trust.issuer_public_key, &trust.organization_id, unix_now().ok_or(kvp_policy::Error::Time)?,
            &mut store, |policy, subjects| prepare_policy_with_subjects(policy, subjects, None))?;
        let seen = format!("{}:{}", kvp_policy::fingerprint(verified.document()), kvp_policy::fingerprint(verified.signature()));
        Ok((Self { document: PathBuf::new(), signature: PathBuf::new(), public_key: trust.issuer_public_key,
            organization: trust.organization_id, store: Arc::new(Mutex::new(store)), verified_fingerprint: seen.clone(), seen,
            active_candidate: true, production: Some(production), local_withdrawal_reader: None,
            audit_mode: AuditMode::from_verified(&verified) }, verified))
    }
    pub fn open(
        document: PathBuf,
        signature: PathBuf,
        public_key: Vec<u8>,
        organization: String,
        state_path: PathBuf,
        journal_secret: &[u8],
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        Self::open_mode(
            document,
            signature,
            public_key,
            organization,
            state_path,
            journal_secret,
            false,
        )
    }
    pub fn open_active_candidate(
        document: PathBuf,
        signature: PathBuf,
        public_key: Vec<u8>,
        organization: String,
        state_path: PathBuf,
        journal_secret: &[u8],
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        Self::open_mode(
            document,
            signature,
            public_key,
            organization,
            state_path,
            journal_secret,
            true,
        )
    }
    fn open_mode(
        document: PathBuf,
        signature: PathBuf,
        public_key: Vec<u8>,
        organization: String,
        state_path: PathBuf,
        journal_secret: &[u8],
        active_candidate: bool,
    ) -> Result<(Self, VerifiedPolicy), kvp_policy::Error> {
        let mut store = kvp_policy::RevisionStore::open(
            &state_path,
            &organization,
            &public_key,
            journal_secret,
        )?;
        let bytes = std::fs::read(&document).map_err(|_| kvp_policy::Error::Store)?;
        let sig = std::fs::read(&signature).map_err(|_| kvp_policy::Error::Store)?;
        let now = unix_now().ok_or(kvp_policy::Error::Time)?;
        let verify = if active_candidate {
            VerifiedPolicy::verify_active_candidate_and_commit_checked
        } else {
            VerifiedPolicy::verify_and_commit_checked
        };
        let verified = verify(
            &bytes,
            &sig,
            &public_key,
            &organization,
            now,
            &mut store,
            prepare_policy as fn(&kvp_policy::Policy) -> Result<(), kvp_policy::Error>,
        )?;
        let seen = format!(
            "{}:{}",
            kvp_policy::fingerprint(&bytes),
            kvp_policy::fingerprint(&sig)
        );
        Ok((
            Self {
                document,
                signature,
                public_key,
                organization,
                store: Arc::new(Mutex::new(store)),
                verified_fingerprint: seen.clone(),
                seen,
                active_candidate,
                production: None,
                local_withdrawal_reader: None,
                audit_mode: AuditMode::from_verified(&verified),
            },
            verified,
        ))
    }
    /// The commercial host supplies a protected reader for committed local
    /// withdrawals. Indexed custody keeps its existing checkpoint mechanism.
    pub fn set_local_withdrawal_reader(&mut self, reader: impl FnMut(
        &kvp_policy::production::ProductionPolicyFiles, u64,
    ) -> Result<Option<(kvp_policy::production::ProductionPolicyFiles, VerifiedPolicy)>,
        kvp_policy::production::Error> + Send + 'static) {
        self.local_withdrawal_reader = Some(Box::new(reader));
    }

    fn reload(
        &mut self,
        control_hubs: Option<&BTreeSet<String>>,
    ) -> Result<Option<PolicyUpdate>, kvp_policy::Error> {
        if let Some(production) = &mut self.production {
            let now = unix_now().ok_or(kvp_policy::Error::Time)?;
            // Recheck the independent floor even when the publication is unchanged.
            let (trust, previous) = production.verify(now).map_err(|_| kvp_policy::Error::Store)?;
            if trust.issuer_public_key != self.public_key || trust.organization_id != self.organization {
                return Err(kvp_policy::Error::Store);
            }
            let candidate = match &mut self.local_withdrawal_reader {
                Some(reader) => reader(&production.files, now).map_err(|_| {
                    event(self.audit_mode, "local_withdrawal_handoff_refused", &self.organization, "", 0);
                    kvp_policy::Error::Store
                })?,
                None => None,
            };
            let p = if let Some((_, policy)) = &candidate {
                if policy.local_l2_withdrawal_of(&previous, now).is_none()
                    && !policy.is_subject_network_only_successor(&previous, now) {
                    return Err(kvp_policy::Error::Denied);
                }
                policy
            } else { &previous };
            let seen = format!("{}:{}", kvp_policy::fingerprint(p.document()), kvp_policy::fingerprint(p.signature()));
            if seen == self.verified_fingerprint { self.seen = seen; return Ok(None); }
            let mut store = self.store.lock().map_err(|_| kvp_policy::Error::Store)?;
            let local_withdrawal = candidate.as_ref().is_some_and(|(_, next)| next.local_l2_withdrawal_of(&previous, now).is_some());
            if candidate.is_some() && !store.matches_current_policy(previous.policy().revision, previous.document()) {
                return Err(kvp_policy::Error::Store);
            }
            let verified = VerifiedPolicy::verify_active_candidate_and_commit_checked_with_subjects(p.document(), p.signature(),
                &self.public_key, &self.organization, unix_now().ok_or(kvp_policy::Error::Time)?,
                &mut store, |policy, subjects| prepare_policy_with_subjects(policy, subjects, control_hubs))?;
            if let Some((files, _)) = candidate { production.files = files; }
            self.verified_fingerprint = seen.clone();
            self.seen = seen;
            return Ok(Some(PolicyUpdate { verified, local_withdrawal }));
        }
        let bytes = match std::fs::read(&self.document) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let sig = match std::fs::read(&self.signature) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        let seen = format!(
            "{}:{}",
            kvp_policy::fingerprint(&bytes),
            kvp_policy::fingerprint(&sig)
        );
        if seen == self.seen {
            return Ok(None);
        }
        self.seen = seen.clone();
        if seen == self.verified_fingerprint {
            return Ok(None);
        }
        let prepare =
            |policy: &kvp_policy::Policy| prepare_policy_with_control_hubs(policy, control_hubs);
        let verify = if self.active_candidate {
            VerifiedPolicy::verify_active_candidate_and_commit_checked
        } else {
            VerifiedPolicy::verify_and_commit_checked
        };
        let result = verify(
            &bytes,
            &sig,
            &self.public_key,
            &self.organization,
            unix_now().ok_or(kvp_policy::Error::Time)?,
            &mut *self.store.lock().map_err(|_| kvp_policy::Error::Store)?,
            prepare,
        );
        match result {
            Ok(p) => {
                self.verified_fingerprint = seen;
                Ok(Some(PolicyUpdate { verified: p, local_withdrawal: false }))
            },
            Err(kvp_policy::Error::Store) => Err(kvp_policy::Error::Store),
            Err(_) => {
                event(self.audit_mode, "policy_update_refused", "", "", 0);
                Ok(None)
            }
        }
    }
}

// Chaque négociation inclut mTLS et la lecture KVP2/KVP3, avec délais transport.
// Un pair incomplet ne doit pas monopoliser l'écoute des deux clients. Ce pool
// reste borné indépendamment du quota signé de sessions effectivement admises.
const PENDING_ADMISSIONS_PER_ENDPOINT: usize = 4;

fn start_accepts(
    endpoints: &[listeners::BoundListener],
    grants: &[Grant],
    peers: &Option<Vec<IpAddr>>,
    active: bool,
) -> tokio::task::JoinSet<(
    usize,
    Result<kvp_transport_quic::transport::AuthenticatedSession, kvp_transport_quic::Error>,
)> {
    let mut accepting = tokio::task::JoinSet::new();
    for index in 0..endpoints.len() {
        for _ in 0..PENDING_ADMISSIONS_PER_ENDPOINT {
            restart_accept(&mut accepting, index, endpoints, grants, peers, active);
        }
    }
    accepting
}
fn restart_accept(
    accepting: &mut tokio::task::JoinSet<(
        usize,
        Result<kvp_transport_quic::transport::AuthenticatedSession, kvp_transport_quic::Error>,
    )>,
    index: usize,
    endpoints: &[listeners::BoundListener],
    grants: &[Grant],
    peers: &Option<Vec<IpAddr>>,
    active: bool,
) {
    let endpoint = endpoints[index].clone();
    let grants = grants.to_vec();
    let peers = peers.clone();
    accepting.spawn(async move {
        (
            index,
            endpoint.accept(&grants, peers.as_deref(), active).await,
        )
    });
}

fn valid_listener_addresses(addresses: &[std::net::SocketAddr], isolated: bool) -> bool {
    if addresses.is_empty() || addresses.len() > 2 {
        return false;
    }
    let mut ips = BTreeSet::new();
    addresses.iter().all(|address| {
        ips.insert(address.ip())
            && if isolated {
                is_isolated_lab_ip(address.ip())
            } else {
                address.ip().is_loopback()
            }
    })
}

impl Server {
    /// Separate commercial entry: endpoints are bound by the commercial TLS
    /// transport, never by the historical ACTIVE_CANDIDATE listener path.
    pub fn new_commercial(verified: VerifiedPolicy) -> Result<Self, ServerError> {
        if verified.policy().lab_only {
            return Err(ServerError::InvalidPolicy);
        }
        let (fabric, grants) = build_commercial_fabric(&verified)?;
        let router = router::RouterEngine::new_with_subjects(verified.policy(), verified.subject_bindings()).map_err(|_| ServerError::InvalidPolicy)?;
        Ok(Self {
            endpoints: vec![], policy: verified.clone(), grants,
            state: Arc::new(Mutex::new(State {
                fabric, sessions: BTreeMap::new(), start: Instant::now(), epoch: 0,
                bridge_senders: BTreeMap::new(),
                bridge_counters: BTreeMap::new(),
                delivery_rejections: BTreeMap::new(),
                rate_limit_audit: Default::default(),
                certificate_authority_sha256: None,
                policy: verified.policy().clone(), policy_document: verified.document().to_vec(),
                policy_signature: verified.signature().to_vec(), verified_policy: Some(verified),
                revision_store: None, control: None, router, provider_runs: BTreeMap::new(), listeners: None, commercial_listener: None,
            })),
            allowed_lab_peers: None, active_candidate: true, source: None, listeners: None,
            #[cfg(any(test, feature = "lab-tools"))]
            host_port: None,
            windows_trust: false, identity_directory: None,
        })
    }
    /// Record only an already-bound commercial socket and its exact persisted
    /// configuration. This path does not create or reconfigure a listener.
    pub fn register_commercial_listener(&mut self, config: listeners::ListenerConfig, address: std::net::SocketAddr) -> Result<(), ServerError> {
        self.register_commercial_listeners(config, &[address])
    }
    pub fn register_commercial_listeners(&mut self, config: listeners::ListenerConfig, addresses: &[std::net::SocketAddr]) -> Result<(), ServerError> {
        self.register_commercial_listeners_inner(config, addresses, None)
    }

    /// Record the leaf identity supplied to the TLS resolver for these bound sockets.
    pub fn register_commercial_tls_listeners(&mut self, config: listeners::ListenerConfig, addresses: &[std::net::SocketAddr],
        certificate: &CertificateDer<'_>) -> Result<(), ServerError> {
        self.register_commercial_listeners_inner(config, addresses, Some(kvp_policy::fingerprint(certificate.as_ref())))
    }

    fn register_commercial_listeners_inner(&mut self, config: listeners::ListenerConfig, addresses: &[std::net::SocketAddr],
        certificate_sha256: Option<String>) -> Result<(), ServerError> {
        if addresses.is_empty() || addresses.len() > kvp_transport_quic::MAX_TLS_LISTENERS ||
            addresses.iter().any(|a| a.port() == 0) ||
            addresses.iter().map(|a| a.port()).collect::<BTreeSet<_>>().len() != addresses.len() {
            return Err(ServerError::InvalidPolicy);
        }
        if !config.matches_commercial(addresses, 1) { return Err(ServerError::InvalidPolicy); }
        let mut state = self.state.lock().map_err(|_| ServerError::InvalidPolicy)?;
        if state.listeners.is_some() || state.commercial_listener.is_some() { return Err(ServerError::InvalidPolicy); }
        state.commercial_listener = Some(CommercialListener {
            config,
            append: None,
            certificate_sha256,
            metrics: Arc::new(Default::default()),
            live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            admission_loop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        Ok(())
    }

    /// Allow authenticated management to append sockets to the existing TLS
    /// endpoint. Configuration checks and TLS identity come from bootstrap.
    pub fn enable_commercial_listener_append(&mut self, path: PathBuf,
        sockets: Arc<kvp_transport_quic::TlsListeners>,
        validate: impl Fn(&listeners::ListenerConfig) -> bool + Send + Sync + 'static) -> Result<(), ServerError> {
        if !path.is_absolute() { return Err(ServerError::InvalidPolicy); }
        let mut state = self.state.lock().map_err(|_| ServerError::InvalidPolicy)?;
        let entry = state.commercial_listener.as_mut().ok_or(ServerError::InvalidPolicy)?;
        if entry.append.is_some() || !validate(&entry.config) { return Err(ServerError::InvalidPolicy); }
        entry.append = Some(listeners::CommercialListenerAppend { path, sockets, validate: Arc::new(validate) });
        Ok(())
    }
    /// Compose the existing Community controller with this engine in the Windows lab.
    #[cfg(all(windows, feature = "lab-tools"))]
    pub fn openvpn_community_lab(&self) -> std::io::Result<openvpn_binding::CommunityLab> {
        openvpn_binding::CommunityLab::new(&self.state)
    }

    /// Consultation Rust opt-in de la liaison WG/mTLS ; aucune admission ni
    /// modification OS. Aucune nouvelle route HTTP n'est exposée.
    pub fn wireguard_binding_monitor(
        &self,
        token: &str,
        target: wireguard_binding::WireGuardBindingTarget,
    ) -> Result<wireguard_binding::WireGuardBindingMonitor, wireguard_binding::BindingError> {
        wireguard_binding::WireGuardBindingMonitor::new(self.state.clone(), token, target)
    }

    /// Vue de supervision en lecture seule, liée à une seule organisation du labo.
    /// Contrôleur opt-in : aucun démarrage implicite, aucune admission positive.
    pub fn provider_runtime(&self) -> provider_runtime::ProviderRuntime {
        provider_runtime::ProviderRuntime::new(self.state.clone())
    }

    pub fn status_service(&self, config: StatusConfig) -> Result<StatusService, ServerError> {
        StatusService::new(
            config,
            self.policy.policy().clone(),
            self.state.clone(),
            self.active_candidate,
        )
    }
    pub fn status_service_commercial(&self, config: StatusConfig) -> Result<StatusService, ServerError> {
        StatusService::new_mode(config, self.policy.policy().clone(), self.state.clone(), true, true)
    }
    pub fn new(endpoint: Endpoint, verified: VerifiedPolicy) -> Result<Self, ServerError> {
        Self::new_inner(vec![endpoint], verified, None, false, None)
    }

    /// Uniquement dans un namespace/VM isolé, avec des pairs exacts 198.18/15.
    pub fn new_isolated_lab(
        endpoint: Endpoint,
        verified: VerifiedPolicy,
        allowed_peers: Vec<IpAddr>,
    ) -> Result<Self, ServerError> {
        if allowed_peers.is_empty()
            || allowed_peers.len() > 32
            || !allowed_peers.iter().all(|ip| is_isolated_lab_ip(*ip))
        {
            return Err(ServerError::InvalidPolicy);
        }
        Self::new_inner(vec![endpoint], verified, Some(allowed_peers), false, None)
    }

    /// Plusieurs points d'écoute explicites, partageant un seul commutateur LAB_ONLY.
    pub fn new_multi_lab(
        endpoints: Vec<Endpoint>,
        verified: VerifiedPolicy,
    ) -> Result<Self, ServerError> {
        Self::new_inner(endpoints, verified, None, false, None)
    }

    /// Variante isolée : chaque adresse et chaque pair doit appartenir à 198.18/15.
    pub fn new_isolated_multi_lab(
        endpoints: Vec<Endpoint>,
        verified: VerifiedPolicy,
        allowed_peers: Vec<IpAddr>,
    ) -> Result<Self, ServerError> {
        if allowed_peers.is_empty()
            || allowed_peers.len() > 32
            || !allowed_peers.iter().all(|ip| is_isolated_lab_ip(*ip))
        {
            return Err(ServerError::InvalidPolicy);
        }
        Self::new_inner(endpoints, verified, Some(allowed_peers), false, None)
    }

    pub fn new_active_candidate(
        endpoints: Vec<Endpoint>,
        verified: VerifiedPolicy,
        peers: Vec<IpAddr>,
    ) -> Result<Self, ServerError> {
        if verified.policy().lab_only
            || peers.is_empty()
            || peers.len() > 32
            || !peers
                .iter()
                .all(|ip| kvp_transport_quic::is_active_candidate_ip(*ip))
        {
            return Err(ServerError::InvalidPolicy);
        }
        Self::new_inner(endpoints, verified, Some(peers), true, None)
    }

    pub async fn with_listener_config(
        path: PathBuf,
        identity: listeners::Identity,
        verified: VerifiedPolicy,
        peers: Option<Vec<IpAddr>>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let active = identity.active;
        if peers.as_ref().is_some_and(|p| {
            p.is_empty()
                || p.len() > 32
                || !p.iter().all(|ip| {
                    if active {
                        kvp_transport_quic::is_active_candidate_ip(*ip)
                    } else {
                        is_isolated_lab_ip(*ip)
                    }
                })
        }) {
            return Err(ServerError::InvalidPolicy.into());
        }
        if active && peers.is_none() {
            return Err(ServerError::InvalidPolicy.into());
        }
        let controller = listeners::ListenerController::open(path, identity).await?;
        if controller
            .runtime()
            .config
            .listeners
            .iter()
            .any(|x| x.enabled && !x.bind.is_loopback())
            && peers.is_none()
        {
            return Err(ServerError::InvalidPolicy.into());
        }
        Self::new_inner(vec![], verified, peers, active, Some(controller)).map_err(Into::into)
    }
    fn new_inner(
        endpoints: Vec<Endpoint>,
        verified: VerifiedPolicy,
        allowed_lab_peers: Option<Vec<IpAddr>>,
        active_candidate: bool,
        listeners: Option<listeners::ListenerController>,
    ) -> Result<Self, ServerError> {
        let mut addresses = Vec::with_capacity(endpoints.len());
        for endpoint in &endpoints {
            let address = endpoint
                .local_addr()
                .map_err(|_| ServerError::InvalidPolicy)?;
            addresses.push(address);
        }
        if listeners.is_none()
            && if active_candidate {
                addresses.is_empty()
                    || addresses.len() > 2
                    || !addresses.iter().all(|a| {
                        a.port() != 0 && kvp_transport_quic::is_active_candidate_ip(a.ip())
                    })
            } else {
                !valid_listener_addresses(&addresses, allowed_lab_peers.is_some())
            }
        {
            return Err(ServerError::InvalidPolicy);
        }
        let policy = verified.policy();
        if policy.lab_only == active_candidate {
            return Err(ServerError::InvalidPolicy);
        }
        let (fabric, grants) = build_fabric(policy)?;
        let router = router::RouterEngine::new(policy).map_err(|_| ServerError::InvalidPolicy)?;
        Ok(Self {
            endpoints,
            policy: verified.clone(),
            grants,
            state: Arc::new(Mutex::new(State {
                fabric,
                sessions: BTreeMap::new(),
                start: Instant::now(),
                bridge_senders: BTreeMap::new(),
                bridge_counters: BTreeMap::new(),
                delivery_rejections: BTreeMap::new(),
                rate_limit_audit: Default::default(),
                certificate_authority_sha256: None,
                epoch: 0,
                policy: verified.policy().clone(),
                policy_document: verified.document().to_vec(),
                policy_signature: verified.signature().to_vec(),
                verified_policy: Some(verified.clone()),
                revision_store: None,
                control: None,
                router,
                provider_runs: BTreeMap::new(),
                listeners: listeners.clone(),
                commercial_listener: None,
            })),
            allowed_lab_peers,
            active_candidate,
            source: None,
            listeners,
            #[cfg(any(test, feature = "lab-tools"))]
            host_port: None,
            windows_trust: false,
            identity_directory: None,
        })
    }

    /// Configure le journal local de contrôle et reconstruit les hubs avant l'annonce READY.
    pub fn enable_control(&mut self, config: ControlConfig) -> std::io::Result<()> {
        let store = control::ControlStore::open(config)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| std::io::Error::other("verrou moteur"))?;
        if store.organization != state.policy.organization_id || state.control.is_some() {
            return Err(std::io::Error::other("organisation contrôle invalide"));
        }
        let subjects = state.verified_policy.as_ref().map(|p| p.subject_bindings()).unwrap_or(&[]);
        prepare_policy_with_subjects(&state.policy, subjects, Some(&store.hubs))
            .map_err(|_| std::io::Error::other("hubs du contrôle incompatibles"))?;
        merge_control_hubs(&mut state.fabric, &store.organization, &store.hubs)
            .map_err(|_| std::io::Error::other("limite hubs"))?;
        state.control = Some(store);
        Ok(())
    }

    pub fn listener_addresses(&self) -> Vec<std::net::SocketAddr> {
        if let Some(controller) = &self.listeners {
            controller
                .runtime()
                .live
                .iter()
                .map(|x| std::net::SocketAddr::new(x.spec.bind, x.spec.port))
                .collect()
        } else {
            self.endpoints
                .iter()
                .filter_map(|e| e.local_addr().ok())
                .collect()
        }
    }
    pub fn set_policy_source(&mut self, source: PolicySource) {
        if let Ok(mut state) = self.state.lock() {
            state.revision_store = Some(source.store.clone());
        }
        self.source = Some(source);
    }

    fn install_commercial_policy(
        &mut self,
        update: PolicyUpdate,
        observed: &CommercialListener,
    ) -> Result<(), ServerError> {
        let now = unix_now().ok_or(ServerError::InvalidPolicy)?;
        let next = update.verified;
        let withdrawal = if update.local_withdrawal {
            Some(next.local_l2_withdrawal_of(&self.policy, now).ok_or(ServerError::InvalidPolicy)?)
        } else { None };
        let network_only = next.is_subject_network_only_successor(&self.policy, now);
        let next_router = if network_only {
            Some(router::RouterEngine::new_with_subjects(next.policy(), next.subject_bindings())
                .map_err(|_| ServerError::InvalidPolicy)?.ok_or(ServerError::InvalidPolicy)?)
        } else { None };
        let preserve = withdrawal.is_some() || network_only || next.is_time_only_renewal_of(&self.policy, now);
        let replacement = if preserve {
            None
        } else {
            let (fabric, grants) = build_commercial_fabric(&next)?;
            let router = router::RouterEngine::new_with_subjects(next.policy(), next.subject_bindings())
                .map_err(|_| ServerError::InvalidPolicy)?;
            Some((fabric, grants, router))
        };
        let mut state = self.state.lock().expect("state lock");
        if let Some(removed) = withdrawal {
            let key = (removed.organization_id.clone(), removed.hub_id.clone(), removed.port_id);
            state.fabric.hub_mut(&key.0, &key.0, &key.1)
                .map_err(|_| ServerError::InvalidPolicy)?
                .detach_port(key.2)
                .map_err(|_| ServerError::InvalidPolicy)?;
            state.sessions.remove(&key);
            event(AuditMode::Commercial, "local_l2_port_withdrawn", &key.0, &key.1, key.2);
        }
        if preserve {
            // The signed network grant contains the exact policy revision.
            // Drain only these L3 admissions when an otherwise compatible
            // publication preserves the existing fabric and other sessions.
            let superseded: Vec<_> = state.sessions.iter().filter(|(key, session)| {
                matches!(session.identity, SessionIdentity::Directory { layer: 3, .. }) &&
                    (state.router.as_ref().is_some_and(|router| router.has_subject_network(&key.1, key.2)) ||
                        next_router.as_ref().is_some_and(|router| router.has_subject_network(&key.1, key.2)))
            }).map(|(key, session)| (key.clone(), session.generation)).collect();
            for (key, generation) in superseded {
                if remove_session_generation(&mut state.sessions, &key, generation) {
                    if let Ok(hub) = state.fabric.hub_mut(&key.0, &key.0, &key.1) { let _ = hub.forget_port(key.2); }
                    event(AuditMode::Commercial, "password_network_grant_superseded", &key.0, &key.1, key.2);
                }
            }
        }
        if let Some(router) = next_router {
            state.router = Some(router);
            event(AuditMode::Commercial, "password_network_policy_live_applied", &next.policy().organization_id, "", 0);
        }
        if let Some((mut fabric, grants, router)) = replacement {
            if let Some(control) = &state.control {
                merge_control_hubs(&mut fabric, &control.organization, &control.hubs)
                    .map_err(|_| ServerError::InvalidPolicy)?;
            }
            state.epoch = state.epoch.wrapping_add(1);
            state.sessions.clear();
            state.fabric = fabric;
            state.router = router;
            state.bridge_senders.clear();
            state.bridge_counters.clear();
            self.grants = grants;
        }
        state.delivery_rejections.clear();
        state.policy = next.policy().clone();
        state.policy_document = next.document().to_vec();
        state.policy_signature = next.signature().to_vec();
        state.verified_policy = Some(next.clone());
        self.policy = next;
        drop(state);
        if !preserve {
            ethernet_bridge::start(&self.state, &observed.live);
        }
        Ok(())
    }

    fn expire_commercial_admissions(&self, now: u64) {
        let mut state = self.state.lock().expect("state lock");
        let expired: Vec<_> = state.sessions.iter()
            .filter(|(_, session)| session.admission_expires_at.is_some_and(|expiry| now >= expiry))
            .map(|(key, session)| (key.clone(), session.generation))
            .collect();
        for (key, generation) in expired {
            if remove_session_generation(&mut state.sessions, &key, generation) {
                if let Ok(hub) = state.fabric.hub_mut(&key.0, &key.0, &key.1) {
                    let _ = hub.forget_port(key.2);
                }
                event(AuditMode::Commercial, "admission_expired", &key.0, &key.1, key.2);
            }
        }
    }

    /// Optional additional deny-only certificate restriction; never replaces signed policy.
    pub fn set_identity_directory(&mut self, path: PathBuf) -> Result<(), ServerError> {
        if !path.is_absolute() { return Err(ServerError::InvalidPolicy); }
        self.identity_directory = Some(path);
        Ok(())
    }

    /// LAB_ONLY : carte locale, séparée des sessions authentifiées distantes.
    /// Le certificat du serveur et le port/MAC doivent déjà être dans la politique signée.
    #[cfg(any(test, feature = "lab-tools"))]
    pub fn set_windows_host_port(
        &mut self,
        spec: windows_host_port::Spec,
        certificate: CertificateDer<'static>,
    ) -> Result<(), ServerError> {
        spec.validate().map_err(|_| ServerError::InvalidPolicy)?;
        if !self.policy.policy().lab_only
            || !self.policy.policy().bindings.iter().any(|b| {
                b.hub_id == spec.hub_id
                    && b.port_id == spec.port_id
                    && b.source_mac == spec.local_mac
                    && b.certificate_der.as_slice() == certificate.as_ref()
            })
        {
            return Err(ServerError::InvalidPolicy);
        }
        self.host_port = Some((spec, certificate));
        Ok(())
    }

    pub fn require_windows_trust(&mut self) {
        self.windows_trust = true;
    }

    /// Two independent TLS listeners sharing one signed policy, fabric and session map.
    pub async fn run_commercial_mixed(mut self, endpoint: kvp_transport_quic::directory_tls::Endpoint,
        certificate_endpoint: kvp_transport_quic::certificate_tls::Endpoint,
        broker: directory_broker::Broker, peers: Vec<IpAddr>, policy_organization: Option<String>, shutdown: impl Future<Output = ()>) {
        use kvp_transport_quic::directory_tls::Admission;
        use ring::rand::SecureRandom;
        let Some(observed) = self.state.lock().expect("state lock").commercial_listener.clone() else { return; };
        let listener_guard = CommercialListenerGuard(observed.live.clone());
        let Some(mut source) = self.source.take() else { return; };
        self.state.lock().expect("state lock").certificate_authority_sha256 = Some(certificate_endpoint.authority_sha256().to_owned());
        // Only the organization explicitly supplied by the caller and bound to
        // both the verified source and active policy may resolve an omitted ID.
        let policy_organization = scoped_directory_organization(
            policy_organization, &source.organization, &self.policy.policy().organization_id);
        let rate_audit = rate_limit_audit::start(&self.state);
        ethernet_bridge::start(&self.state, &observed.live);
        let mut pending = tokio::task::JoinSet::new();
        for _ in 0..PENDING_ADMISSIONS_PER_ENDPOINT {
            spawn_directory_accept(&mut pending, endpoint.clone(), broker.clone(), peers.clone(), policy_organization.clone(), self.state.clone());
        }
        let mut certificate_pending = tokio::task::JoinSet::new();
        for _ in 0..PENDING_ADMISSIONS_PER_ENDPOINT {
            spawn_certificate_accept(&mut certificate_pending, certificate_endpoint.clone(), peers.clone());
        }
        let admission_guard = CommercialListenerGuard::activate(&observed.admission_loop);
        let local_recheck_task = local_session_access::start(self.state.clone(), broker.clone());
        // Bounded process-local replay cache. A restart clears it: replay across
        // connections is still constrained by fresh TLS 1.3 keys, disabled
        // early data/resumption and a fresh session ID; this is not a durable journal.
        // Saturation refuses new admissions until an administrator performs a
        // controlled restart; entries are never purged during this process.
        let mut nonces = BTreeSet::<[u8; 16]>::new();
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        tokio::pin!(shutdown);
        loop {
            let result = tokio::select! {
                _ = &mut shutdown => break,
                _ = timer.tick() => {
                    local_session_access::expire(&mut self.state.lock().expect("state lock"), Instant::now());
                    let now = match unix_now() { Some(now) => now, None => break };
                    self.expire_commercial_admissions(now);
                    let control_hubs = self.state.lock().expect("state lock").control.as_ref().map(|c| c.hubs.clone());
                    let next = source.reload(control_hubs.as_ref());
                    match next {
                        Ok(Some(next)) => {
                            if self.install_commercial_policy(next, &observed).is_err() { break; }
                        }
                        Ok(None) => (),
                        Err(_) => break,
                    }
                    if now < self.policy.policy().issued_at || now >= self.policy.policy().expires_at {
                        let mut state = self.state.lock().expect("state lock");
                        state.epoch = state.epoch.wrapping_add(1); state.sessions.clear();
                    } else {
                        let mut state = self.state.lock().expect("state lock");
                        let revoked: Vec<_> = state.sessions.iter().filter_map(|(key, session)| {
                            if let SessionIdentity::Directory { subject_hash, .. } = &session.identity {
                                let hash: String = subject_hash.iter().map(|v| format!("{v:02x}")).collect();
                                state.policy.revoked_subjects.contains(&hash).then(|| (key.clone(), session.generation))
                            } else if let Some(subject_hash) = session.certificate_sha256 {
                                let hash: String = subject_hash.iter().map(|v| format!("{v:02x}")).collect();
                                state.policy.revoked_subjects.contains(&hash).then(|| (key.clone(), session.generation))
                            } else { None }
                        }).collect();
                        for (key, generation) in revoked {
                            if remove_session_generation(&mut state.sessions, &key, generation) {
                                if let Ok(hub) = state.fabric.hub_mut(&key.0, &key.0, &key.1) { let _ = hub.forget_port(key.2); }
                            }
                        }
                    }
                    continue;
                },
                result = pending.join_next() => (false, result, None),
                result = certificate_pending.join_next() => (true, None, result),
            };
            let (certificate, result, certificate_result) = result;
            if certificate {
                spawn_certificate_accept(&mut certificate_pending, certificate_endpoint.clone(), peers.clone());
                let result = certificate_result;
            let Some(Ok(Some(request))) = result else { continue };
            let Some(now) = unix_now() else { break };
            let mode = if request.layer == 2 { kvp_policy::SubjectMode::L2 } else { kvp_policy::SubjectMode::L3 };
            let Some((binding, local_account_id)) = commercial_certificate_binding(&self.policy, &request, mode, now) else { continue };
            let mut subject_hash = [0; 32];
            subject_hash.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, request.client_certificate.as_ref()).as_ref());
            if nonces.contains(&request.nonce) || nonces.len() >= 16384 { continue; }
            let mut generation = [0; 16];
            if ring::rand::SystemRandom::new().fill(&mut generation).is_err() || generation == [0; 16] { continue; }
            let key = (binding.organization_id.clone(), binding.hub_id.clone(), binding.port_id);
            let (sender, receiver) = mpsc::channel(self.policy.policy().queue_capacity);
            let close = request.close_handle();
            let (epoch, admission_epoch) = {
                let mut state = self.state.lock().expect("state lock");
                let Some(admission_epoch) = state.commercial_admission_epoch() else { continue; };
                let transport = request.transport();
                let Some(listener_id) = state.commercial_listener_id(request.listener_port, transport) else { continue; };
                if state.sessions.len() >= self.policy.policy().max_sessions || state.sessions.contains_key(&key) { continue; }
                state.sessions.insert(key.clone(), ActiveSession {
                    sender, generation, certificate_sha256: Some(subject_hash),
                    identity: SessionIdentity::CommercialCertificate { layer: request.layer, local_account_id },
                    admitted: false, admission_expires_at: Some(self.policy.policy().expires_at),
                    closer: Some(close), transport, listener_id,
                });
                (state.epoch, admission_epoch)
            };
            nonces.insert(request.nonce);
            let state = self.state.clone();
            let metrics = observed.metrics.clone();
            let revision = self.policy.policy().revision;
            let expires_at = self.policy.policy().expires_at;
            tokio::spawn(async move {
                let admission = kvp_transport_quic::certificate_tls::Admission { session_id: generation, policy_revision: revision,
                    expires_at, port: binding.port_id, vlan: binding.vlan_id,
                    source_mac: binding.source_mac, certificate_sha256: subject_hash, organization_id: &binding.organization_id,
                    hub_id: &binding.hub_id, layer: if mode == kvp_policy::SubjectMode::L2 { 2 } else { 3 } };
                let operation = request.admit(&admission);
                tokio::pin!(operation);
                // Serialize each write poll with policy replacement and revocation.
                let result = std::future::poll_fn(|cx| {
                    let shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch)
                        || unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at)
                        || shared.sessions.get(&key).is_none_or(|s| s.generation != generation || !s.access_is_current(Instant::now())) {
                        return std::task::Poll::Ready(Err(kvp_transport_quic::Error::Unauthorized));
                    }
                    operation.as_mut().poll(cx)
                }).await;
                let mut session = match result {
                    Ok(session) => session,
                    Err(_) => { let mut shared = state.lock().expect("state lock"); remove_session_generation(&mut shared.sessions, &key, generation); return; }
                };
                session.set_metrics(metrics);
                let current = {
                    let mut shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch) ||
                        unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at) { false }
                    else if let Some(active) = shared.sessions.get_mut(&key) {
                        if active.generation == generation && active.access_is_current(Instant::now()) { active.admitted = true; true } else { false }
                    } else { false }
                };
                if !current {
                    session.close();
                    let mut shared = state.lock().expect("state lock");
                    remove_session_generation(&mut shared.sessions, &key, generation);
                    return;
                }
                event(AuditMode::Commercial, "session_open", &key.0, &key.1, key.2);
                serve_session(session, AuditMode::Commercial, epoch, generation, key, state, receiver).await;
            });
                continue;
            }
            spawn_directory_accept(&mut pending, endpoint.clone(), broker.clone(), peers.clone(), policy_organization.clone(), self.state.clone());
            let Some(Ok(Some((request, sid, session_epoch, checked_at, directory_check)))) = result else { continue };
            let Some(now) = unix_now() else { break };
            let mode = if request.layer == 2 { kvp_policy::SubjectMode::L2 } else { kvp_policy::SubjectMode::L3 };
            let Ok(binding) = self.policy.authorize_subject(&request.organization_id, &request.hub_id, &sid, mode, now) else { continue };
            let binding = binding.clone();
            let local_access = if sid.starts_with("local:") {
                Some(local_session_access::AuthorizationWindow::new(checked_at, self.policy.local_account_max_stale_seconds(&binding.hub_id)))
            } else { directory_check.as_ref().map(|check| local_session_access::AuthorizationWindow::new(check.2, local_session_access::AD_MAX_STALE_SECONDS)) };
            if local_access.is_some_and(|window| !window.is_current(Instant::now())) { continue; }
            let Ok(subject_hash) = kvp_policy::subject_hash(&binding.organization_id, &sid) else { continue };
            if nonces.contains(&request.nonce) || nonces.len() >= 16384 { continue; }
            let mut generation = [0; 16];
            if ring::rand::SystemRandom::new().fill(&mut generation).is_err() || generation == [0; 16] { continue; }
            let Ok(network_grant) = password_network_grant::Request::for_session(&self.policy, &binding, &request,
                subject_hash, generation, now) else {
                event(AuditMode::Commercial, "password_network_grant_request_refused", &binding.organization_id, &binding.hub_id, binding.port_id);
                continue;
            };
            let expires_at = network_grant.as_ref().map_or(self.policy.policy().expires_at, |grant| grant.expires_at_unix_seconds);
            let key = (binding.organization_id.clone(), binding.hub_id.clone(), binding.port_id);
            let (sender, receiver) = mpsc::channel(self.policy.policy().queue_capacity);
            let close = request.close_handle();
            let (epoch, admission_epoch) = {
                let mut state = self.state.lock().expect("state lock");
                let Some(admission_epoch) = state.commercial_admission_epoch() else { continue; };
                let transport = request.transport();
                let Some(listener_id) = state.commercial_listener_id(request.listener_port, transport) else { continue; };
                if !directory_check_current(binding.requires_directory_check(), binding.required_group_sid.as_deref(), directory_check.as_ref(), state.epoch) { continue; }
                if state.sessions.len() >= self.policy.policy().max_sessions || state.sessions.contains_key(&key) { continue; }
                state.sessions.insert(key.clone(), ActiveSession {
                    sender, generation, certificate_sha256: None,
                    identity: SessionIdentity::Directory { subject_hash, sid, layer: request.layer, required_group_sid: binding.required_group_sid.clone(), session_epoch, local_access },
                    admitted: false, admission_expires_at: Some(expires_at),
                    closer: Some(close), transport, listener_id,
                });
                (state.epoch, admission_epoch)
            };
            nonces.insert(request.nonce);
            let state = self.state.clone();
            let metrics = observed.metrics.clone();
            let revision = self.policy.policy().revision;
            let broker = broker.clone();
            tokio::spawn(async move {
                let signed_grant = match password_network_grant::issue(&broker, network_grant.as_ref()).await {
                    Ok(grant) => grant,
                    Err(reason) => {
                        remove_session_generation(&mut state.lock().expect("state lock").sessions, &key, generation);
                        password_network_grant::report_issuance_refusal(&key, reason);
                        return;
                    }
                };
                let admission = Admission { session_id: generation, policy_revision: revision,
                    expires_at, port: binding.port_id, vlan: binding.vlan_id,
                    source_mac: binding.source_mac, subject_hash, organization_id: &binding.organization_id,
                    hub_id: &binding.hub_id, layer: if mode == kvp_policy::SubjectMode::L2 { 2 } else { 3 } };
                let operation = request.admit_with_network_grant(&admission, signed_grant.as_deref());
                tokio::pin!(operation);
                // Serialize each write poll with policy replacement and revocation.
                let result = std::future::poll_fn(|cx| {
                    let shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch)
                        || unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at)
                        || shared.sessions.get(&key).is_none_or(|s| s.generation != generation || !s.access_is_current(Instant::now())) {
                        return std::task::Poll::Ready(Err(kvp_transport_quic::Error::Unauthorized));
                    }
                    operation.as_mut().poll(cx)
                }).await;
                let mut session = match result {
                    Ok(session) => session,
                    Err(_) => { let mut shared = state.lock().expect("state lock"); remove_session_generation(&mut shared.sessions, &key, generation); return; }
                };
                session.set_metrics(metrics);
                let current = {
                    let mut shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch) ||
                        unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at) { false }
                    else if let Some(active) = shared.sessions.get_mut(&key) {
                        if active.generation == generation && active.access_is_current(Instant::now()) { active.admitted = true; true } else { false }
                    } else { false }
                };
                if !current {
                    session.close();
                    let mut shared = state.lock().expect("state lock");
                    remove_session_generation(&mut shared.sessions, &key, generation);
                    return;
                }
                if signed_grant.is_some() {
                    event(AuditMode::Commercial, "password_network_grant_admitted", &key.0, &key.1, key.2);
                }
                event(AuditMode::Commercial, "session_open", &key.0, &key.1, key.2);
                serve_session(session, AuditMode::Commercial, epoch, generation, key, state, receiver).await;
            });
        }
        local_recheck_task.abort();
        pending.abort_all();
        certificate_pending.abort_all();
        drop(admission_guard);
        drop(listener_guard);
        self.state.lock().expect("state lock").sessions.clear();
        rate_limit_audit::finish(rate_audit, &self.state).await;
    }

    /// Commercial KVP4. The broker authenticates only; an exact signed subject
    /// binding and selected layer are still required before any fabric access.
    pub async fn run_commercial(mut self, endpoint: kvp_transport_quic::directory_tls::Endpoint,
        broker: directory_broker::Broker, peers: Vec<IpAddr>, policy_organization: Option<String>, shutdown: impl Future<Output = ()>) {
        use kvp_transport_quic::directory_tls::Admission;
        use ring::rand::SecureRandom;
        let Some(observed) = self.state.lock().expect("state lock").commercial_listener.clone() else { return; };
        let listener_guard = CommercialListenerGuard(observed.live.clone());
        let Some(mut source) = self.source.take() else { return; };
        // Only the organization explicitly supplied by the caller and bound to
        // both the verified source and active policy may resolve an omitted ID.
        let policy_organization = scoped_directory_organization(
            policy_organization, &source.organization, &self.policy.policy().organization_id);
        let rate_audit = rate_limit_audit::start(&self.state);
        ethernet_bridge::start(&self.state, &observed.live);
        let mut pending = tokio::task::JoinSet::new();
        for _ in 0..PENDING_ADMISSIONS_PER_ENDPOINT {
            spawn_directory_accept(&mut pending, endpoint.clone(), broker.clone(), peers.clone(), policy_organization.clone(), self.state.clone());
        }
        let admission_guard = CommercialListenerGuard::activate(&observed.admission_loop);
        let local_recheck_task = local_session_access::start(self.state.clone(), broker.clone());
        // Bounded process-local replay cache. A restart clears it: replay across
        // connections is still constrained by fresh TLS 1.3 keys, disabled
        // early data/resumption and a fresh session ID; this is not a durable journal.
        // Saturation refuses new admissions until an administrator performs a
        // controlled restart; entries are never purged during this process.
        let mut nonces = BTreeSet::<[u8; 16]>::new();
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        tokio::pin!(shutdown);
        loop {
            let result = tokio::select! {
                _ = &mut shutdown => break,
                _ = timer.tick() => {
                    local_session_access::expire(&mut self.state.lock().expect("state lock"), Instant::now());
                    let now = match unix_now() { Some(now) => now, None => break };
                    self.expire_commercial_admissions(now);
                    let control_hubs = self.state.lock().expect("state lock").control.as_ref().map(|c| c.hubs.clone());
                    let next = source.reload(control_hubs.as_ref());
                    match next {
                        Ok(Some(next)) => {
                            if self.install_commercial_policy(next, &observed).is_err() { break; }
                        }
                        Ok(None) => (),
                        Err(_) => break,
                    }
                    if now < self.policy.policy().issued_at || now >= self.policy.policy().expires_at {
                        let mut state = self.state.lock().expect("state lock");
                        state.epoch = state.epoch.wrapping_add(1); state.sessions.clear();
                    } else {
                        let mut state = self.state.lock().expect("state lock");
                        let revoked: Vec<_> = state.sessions.iter().filter_map(|(key, session)| {
                            if let SessionIdentity::Directory { subject_hash, .. } = &session.identity {
                                let hash: String = subject_hash.iter().map(|v| format!("{v:02x}")).collect();
                                state.policy.revoked_subjects.contains(&hash).then(|| (key.clone(), session.generation))
                            } else { None }
                        }).collect();
                        for (key, generation) in revoked {
                            if remove_session_generation(&mut state.sessions, &key, generation) {
                                if let Ok(hub) = state.fabric.hub_mut(&key.0, &key.0, &key.1) { let _ = hub.forget_port(key.2); }
                            }
                        }
                    }
                    continue;
                },
                result = pending.join_next() => result,
            };
            spawn_directory_accept(&mut pending, endpoint.clone(), broker.clone(), peers.clone(), policy_organization.clone(), self.state.clone());
            let Some(Ok(Some((request, sid, session_epoch, checked_at, directory_check)))) = result else { continue };
            let Some(now) = unix_now() else { break };
            let mode = if request.layer == 2 { kvp_policy::SubjectMode::L2 } else { kvp_policy::SubjectMode::L3 };
            let Ok(binding) = self.policy.authorize_subject(&request.organization_id, &request.hub_id, &sid, mode, now) else { continue };
            let binding = binding.clone();
            let local_access = if sid.starts_with("local:") {
                Some(local_session_access::AuthorizationWindow::new(checked_at, self.policy.local_account_max_stale_seconds(&binding.hub_id)))
            } else { directory_check.as_ref().map(|check| local_session_access::AuthorizationWindow::new(check.2, local_session_access::AD_MAX_STALE_SECONDS)) };
            if local_access.is_some_and(|window| !window.is_current(Instant::now())) { continue; }
            let Ok(subject_hash) = kvp_policy::subject_hash(&binding.organization_id, &sid) else { continue };
            if nonces.contains(&request.nonce) || nonces.len() >= 16384 { continue; }
            let mut generation = [0; 16];
            if ring::rand::SystemRandom::new().fill(&mut generation).is_err() || generation == [0; 16] { continue; }
            let Ok(network_grant) = password_network_grant::Request::for_session(&self.policy, &binding, &request,
                subject_hash, generation, now) else {
                event(AuditMode::Commercial, "password_network_grant_request_refused", &binding.organization_id, &binding.hub_id, binding.port_id);
                continue;
            };
            let expires_at = network_grant.as_ref().map_or(self.policy.policy().expires_at, |grant| grant.expires_at_unix_seconds);
            let key = (binding.organization_id.clone(), binding.hub_id.clone(), binding.port_id);
            let (sender, receiver) = mpsc::channel(self.policy.policy().queue_capacity);
            let close = request.close_handle();
            let (epoch, admission_epoch) = {
                let mut state = self.state.lock().expect("state lock");
                let Some(admission_epoch) = state.commercial_admission_epoch() else { continue; };
                let transport = request.transport();
                let Some(listener_id) = state.commercial_listener_id(request.listener_port, transport) else { continue; };
                if !directory_check_current(binding.requires_directory_check(), binding.required_group_sid.as_deref(), directory_check.as_ref(), state.epoch) { continue; }
                if state.sessions.len() >= self.policy.policy().max_sessions || state.sessions.contains_key(&key) { continue; }
                state.sessions.insert(key.clone(), ActiveSession {
                    sender, generation, certificate_sha256: None,
                    identity: SessionIdentity::Directory { subject_hash, sid, layer: request.layer, required_group_sid: binding.required_group_sid.clone(), session_epoch, local_access },
                    admitted: false, admission_expires_at: Some(expires_at),
                    closer: Some(close), transport, listener_id,
                });
                (state.epoch, admission_epoch)
            };
            nonces.insert(request.nonce);
            let state = self.state.clone();
            let metrics = observed.metrics.clone();
            let revision = self.policy.policy().revision;
            let broker = broker.clone();
            tokio::spawn(async move {
                let signed_grant = match password_network_grant::issue(&broker, network_grant.as_ref()).await {
                    Ok(grant) => grant,
                    Err(reason) => {
                        remove_session_generation(&mut state.lock().expect("state lock").sessions, &key, generation);
                        password_network_grant::report_issuance_refusal(&key, reason);
                        return;
                    }
                };
                let admission = Admission { session_id: generation, policy_revision: revision,
                    expires_at, port: binding.port_id, vlan: binding.vlan_id,
                    source_mac: binding.source_mac, subject_hash, organization_id: &binding.organization_id,
                    hub_id: &binding.hub_id, layer: if mode == kvp_policy::SubjectMode::L2 { 2 } else { 3 } };
                let operation = request.admit_with_network_grant(&admission, signed_grant.as_deref());
                tokio::pin!(operation);
                // Serialize each write poll with policy replacement and revocation.
                let result = std::future::poll_fn(|cx| {
                    let shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch)
                        || unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at)
                        || shared.sessions.get(&key).is_none_or(|s| s.generation != generation || !s.access_is_current(Instant::now())) {
                        return std::task::Poll::Ready(Err(kvp_transport_quic::Error::Unauthorized));
                    }
                    operation.as_mut().poll(cx)
                }).await;
                let mut session = match result {
                    Ok(session) => session,
                    Err(_) => { let mut shared = state.lock().expect("state lock"); remove_session_generation(&mut shared.sessions, &key, generation); return; }
                };
                session.set_metrics(metrics);
                let current = {
                    let mut shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch) ||
                        unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at) { false }
                    else if let Some(active) = shared.sessions.get_mut(&key) {
                        if active.generation == generation && active.access_is_current(Instant::now()) { active.admitted = true; true } else { false }
                    } else { false }
                };
                if !current {
                    session.close();
                    let mut shared = state.lock().expect("state lock");
                    remove_session_generation(&mut shared.sessions, &key, generation);
                    return;
                }
                if signed_grant.is_some() {
                    event(AuditMode::Commercial, "password_network_grant_admitted", &key.0, &key.1, key.2);
                }
                event(AuditMode::Commercial, "session_open", &key.0, &key.1, key.2);
                serve_session(session, AuditMode::Commercial, epoch, generation, key, state, receiver).await;
            });
        }
        local_recheck_task.abort();
        pending.abort_all();
        drop(admission_guard);
        drop(listener_guard);
        self.state.lock().expect("state lock").sessions.clear();
        rate_limit_audit::finish(rate_audit, &self.state).await;
    }

    /// Certificate-only commercial KVP5. A verified TLS certificate and an explicit
    /// signed certificate/mode binding are both required.
    pub async fn run_commercial_certificate(mut self, endpoint: kvp_transport_quic::certificate_tls::Endpoint,
        peers: Vec<IpAddr>, shutdown: impl Future<Output = ()>) {
        use kvp_transport_quic::certificate_tls::Admission;
        use ring::rand::SecureRandom;
        let Some(observed) = self.state.lock().expect("state lock").commercial_listener.clone() else { return; };
        let listener_guard = CommercialListenerGuard(observed.live.clone());
        let Some(mut source) = self.source.take() else { return; };
        self.state.lock().expect("state lock").certificate_authority_sha256 = Some(endpoint.authority_sha256().to_owned());
        let rate_audit = rate_limit_audit::start(&self.state);
        ethernet_bridge::start(&self.state, &observed.live);
        let mut pending = tokio::task::JoinSet::new();
        for _ in 0..PENDING_ADMISSIONS_PER_ENDPOINT {
            spawn_certificate_accept(&mut pending, endpoint.clone(), peers.clone());
        }
        let admission_guard = CommercialListenerGuard::activate(&observed.admission_loop);
        // Bounded process-local replay cache. A restart clears it: replay across
        // connections is still constrained by fresh TLS 1.3 keys, disabled
        // early data/resumption and a fresh session ID; this is not a durable journal.
        // Saturation refuses new admissions until an administrator performs a
        // controlled restart; entries are never purged during this process.
        let mut nonces = BTreeSet::<[u8; 16]>::new();
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        tokio::pin!(shutdown);
        loop {
            let result = tokio::select! {
                _ = &mut shutdown => break,
                _ = timer.tick() => {
                    let now = match unix_now() { Some(now) => now, None => break };
                    self.expire_commercial_admissions(now);
                    let control_hubs = self.state.lock().expect("state lock").control.as_ref().map(|c| c.hubs.clone());
                    let next = source.reload(control_hubs.as_ref());
                    match next {
                        Ok(Some(next)) => {
                            if self.install_commercial_policy(next, &observed).is_err() { break; }
                        }
                        Ok(None) => (),
                        Err(_) => break,
                    }
                    if now < self.policy.policy().issued_at || now >= self.policy.policy().expires_at {
                        let mut state = self.state.lock().expect("state lock");
                        state.epoch = state.epoch.wrapping_add(1); state.sessions.clear();
                    } else {
                        let mut state = self.state.lock().expect("state lock");
                        let revoked: Vec<_> = state.sessions.iter().filter_map(|(key, session)| {
                            if let Some(subject_hash) = session.certificate_sha256 {
                                let hash: String = subject_hash.iter().map(|v| format!("{v:02x}")).collect();
                                state.policy.revoked_subjects.contains(&hash).then(|| (key.clone(), session.generation))
                            } else { None }
                        }).collect();
                        for (key, generation) in revoked {
                            if remove_session_generation(&mut state.sessions, &key, generation) {
                                if let Ok(hub) = state.fabric.hub_mut(&key.0, &key.0, &key.1) { let _ = hub.forget_port(key.2); }
                            }
                        }
                    }
                    continue;
                },
                result = pending.join_next() => result,
            };
            spawn_certificate_accept(&mut pending, endpoint.clone(), peers.clone());
            let Some(Ok(Some(request))) = result else { continue };
            let Some(now) = unix_now() else { break };
            let mode = if request.layer == 2 { kvp_policy::SubjectMode::L2 } else { kvp_policy::SubjectMode::L3 };
            let Some((binding, local_account_id)) = commercial_certificate_binding(&self.policy, &request, mode, now) else { continue };
            let mut subject_hash = [0; 32];
            subject_hash.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, request.client_certificate.as_ref()).as_ref());
            if nonces.contains(&request.nonce) || nonces.len() >= 16384 { continue; }
            let mut generation = [0; 16];
            if ring::rand::SystemRandom::new().fill(&mut generation).is_err() || generation == [0; 16] { continue; }
            let key = (binding.organization_id.clone(), binding.hub_id.clone(), binding.port_id);
            let (sender, receiver) = mpsc::channel(self.policy.policy().queue_capacity);
            let close = request.close_handle();
            let (epoch, admission_epoch) = {
                let mut state = self.state.lock().expect("state lock");
                let Some(admission_epoch) = state.commercial_admission_epoch() else { continue; };
                let transport = request.transport();
                let Some(listener_id) = state.commercial_listener_id(request.listener_port, transport) else { continue; };
                if state.sessions.len() >= self.policy.policy().max_sessions || state.sessions.contains_key(&key) { continue; }
                state.sessions.insert(key.clone(), ActiveSession {
                    sender, generation, certificate_sha256: Some(subject_hash),
                    identity: SessionIdentity::CommercialCertificate { layer: request.layer, local_account_id },
                    admitted: false, admission_expires_at: Some(self.policy.policy().expires_at),
                    closer: Some(close), transport, listener_id,
                });
                (state.epoch, admission_epoch)
            };
            nonces.insert(request.nonce);
            let state = self.state.clone();
            let metrics = observed.metrics.clone();
            let revision = self.policy.policy().revision;
            let expires_at = self.policy.policy().expires_at;
            tokio::spawn(async move {
                let admission = Admission { session_id: generation, policy_revision: revision,
                    expires_at, port: binding.port_id, vlan: binding.vlan_id,
                    source_mac: binding.source_mac, certificate_sha256: subject_hash, organization_id: &binding.organization_id,
                    hub_id: &binding.hub_id, layer: if mode == kvp_policy::SubjectMode::L2 { 2 } else { 3 } };
                let operation = request.admit(&admission);
                tokio::pin!(operation);
                // Serialize each write poll with policy replacement and revocation.
                let result = std::future::poll_fn(|cx| {
                    let shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch)
                        || unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at)
                        || shared.sessions.get(&key).is_none_or(|s| s.generation != generation || !s.access_is_current(Instant::now())) {
                        return std::task::Poll::Ready(Err(kvp_transport_quic::Error::Unauthorized));
                    }
                    operation.as_mut().poll(cx)
                }).await;
                let mut session = match result {
                    Ok(session) => session,
                    Err(_) => { let mut shared = state.lock().expect("state lock"); remove_session_generation(&mut shared.sessions, &key, generation); return; }
                };
                session.set_metrics(metrics);
                let current = {
                    let mut shared = state.lock().expect("state lock");
                    if shared.epoch != epoch || shared.policy.revision != revision
                        || shared.commercial_admission_epoch() != Some(admission_epoch) ||
                        unix_now().is_none_or(|n| n < shared.policy.issued_at || n >= shared.policy.expires_at) { false }
                    else if let Some(active) = shared.sessions.get_mut(&key) {
                        if active.generation == generation && active.access_is_current(Instant::now()) { active.admitted = true; true } else { false }
                    } else { false }
                };
                if !current {
                    session.close();
                    let mut shared = state.lock().expect("state lock");
                    remove_session_generation(&mut shared.sessions, &key, generation);
                    return;
                }
                event(AuditMode::Commercial, "session_open", &key.0, &key.1, key.2);
                serve_session(session, AuditMode::Commercial, epoch, generation, key, state, receiver).await;
            });
        }
        pending.abort_all();
        drop(admission_guard);
        drop(listener_guard);
        self.state.lock().expect("state lock").sessions.clear();
        rate_limit_audit::finish(rate_audit, &self.state).await;
    }

    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        let audit_mode = AuditMode::from_verified(&self.policy);
        tokio::pin!(shutdown);
        let mut timer = tokio::time::interval(Duration::from_secs(1));
        let mut configured = self.listeners.as_ref().map(|x| x.subscribe());
        let mut live = self
            .listeners
            .as_ref()
            .map(|x| x.runtime().live.clone())
            .unwrap_or_else(|| listeners::legacy(&self.endpoints));
        let mut accepting = start_accepts(
            &live,
            &self.grants,
            &self.allowed_lab_peers,
            self.active_candidate,
        );
        #[cfg(any(test, feature = "lab-tools"))]
        let mut host = self
            .host_port
            .as_ref()
            .map(|(spec, cert)| start_host_port(spec.clone(), cert.clone(), self.state.clone()));
        let mut trust_tick = 0u32;
        'server: loop {
            let (listener_index, mut authenticated) = tokio::select! {
                biased;
                _ = &mut shutdown => break,
                changed=async {
                    if let Some(receiver)=&mut configured {receiver.changed().await.is_ok()}
                    else {std::future::pending::<bool>().await}
                }=>{
                    if !changed {break}
                    let updated=configured.as_mut().expect("listener watch").borrow_and_update().live.clone();
                    if live.len()!=updated.len() || live.iter().zip(&updated).any(|(a,b)| a.instance_id!=b.instance_id) {
                        live=updated;
                        accepting.abort_all();
                        accepting=start_accepts(&live,&self.grants,&self.allowed_lab_peers,self.active_candidate);
                    }
                    continue;
                },
                _ = timer.tick() => {
                    #[cfg(windows)]
                    if self.windows_trust {
                        trust_tick = trust_tick.wrapping_add(1);
                        if trust_tick % 15 == 1 && self.policy.policy().bindings.iter().any(|b|
                            kvp_transport_quic::windows_chain::verify(&CertificateDer::from(b.certificate_der.clone())).is_err()) {
                            event(audit_mode, "windows_chain_revocation_failed", "", "", 0);
                            break;
                        }
                    }
                    #[cfg(any(test, feature = "lab-tools"))]
                    if host.as_ref().is_some_and(|(_, task)| task.is_finished()) {
                        event(audit_mode, "host_port_stopped", "", "", 0);
                        break;
                    }
                    if let Some(controller)=&self.listeners {
                        let active=self.state.lock().expect("state lock").sessions.values().map(|x|x.listener_id.clone()).collect();
                        controller.retire_idle(&active);
                    }
                    if let Some(source) = &mut self.source {
                        let next = match {
                            let state = self.state.lock().expect("state lock");
                            source.reload(state.control.as_ref().map(|c| &c.hubs))
                        } {
                            Ok(value) => value,
                            Err(_) => { event(audit_mode, "policy_store_failed", "", "", 0); break; }
                        };
                        if let Some(next) = next {
                            let next = next.verified;
                            #[cfg(any(test, feature = "lab-tools"))]
                            if let Some((stop, task)) = host.take() {
                                stop.send_replace(true);
                                if !matches!(task.await, Ok(Ok(()))) {
                                    event(audit_mode, "host_port_cleanup_failed", "", "", 0);
                                    break;
                                }
                            }
                            let mut state = self.state.lock().expect("state lock");
                            match (build_fabric(next.policy()), router::RouterEngine::new(next.policy())) {
                                (Ok((mut fabric, grants)), Ok(router)) => {
                                    if let Some(control) = &state.control {
                                        if merge_control_hubs(&mut fabric, &control.organization, &control.hubs).is_err() {
                                            event(audit_mode, "control_restore_failed", "", "", 0);
                                            break 'server;
                                        }
                                    }
                                    state.epoch = state.epoch.wrapping_add(1);
                                    state.sessions.clear();
                                    state.fabric = fabric;
                                    state.router = router;
                                    state.policy = next.policy().clone();
                                    state.policy_document = next.document().to_vec();
                                    state.policy_signature = next.signature().to_vec();
                                    state.verified_policy = Some(next.clone());
                                    self.grants = grants;
                                    self.policy = next;
                                    accepting.abort_all();
                                    accepting = start_accepts(&live, &self.grants, &self.allowed_lab_peers, self.active_candidate);
                                    event(audit_mode, "policy_applied", "", "", 0);
                                }
                                _ => { event(audit_mode, "policy_build_failed", "", "", 0); break; }
                            }
                            #[cfg(any(test, feature = "lab-tools"))]
                            if let Some((spec, cert)) = &self.host_port {
                                host = Some(start_host_port(spec.clone(), cert.clone(), self.state.clone()));
                            }
                        }
                    }
                    let p = self.policy.policy();
                    if unix_now().is_none_or(|now| now < p.issued_at || now >= p.expires_at) {
                        let mut state = self.state.lock().expect("state lock");
                        if !state.sessions.is_empty() { state.epoch = state.epoch.wrapping_add(1); state.sessions.clear(); event(audit_mode, "policy_expired", "", "", 0); }
                    }
                    if let Some(path) = &self.identity_directory {
                        let directory = identity_directory::Directory::load(path).ok();
                        let mut state = self.state.lock().expect("state lock");
                        let removed: Vec<_> = state.sessions.iter().filter_map(|(key, session)| {
                            session.certificate_sha256.as_ref().filter(|cert|
                                !directory.as_ref().is_some_and(|d| d.permits(&key.0, &key.1, cert)))
                                .map(|_| (key.clone(), session.generation))
                        }).collect();
                        for (key, generation) in removed {
                            if remove_session_generation(&mut state.sessions, &key, generation) {
                                let purged = state.fabric.hub_mut(&key.0, &key.0, &key.1)
                                    .map(|hub| hub.forget_port(key.2).unwrap_or(0)).unwrap_or(0);
                                let mut record = event_record(audit_mode, "identity_session_disconnected", &key.0, &key.1, key.2);
                                record["entries"] = purged.into();
                                eprintln!("{record}");
                            }
                        }
                    }
                    continue;
                },
                result = accepting.join_next(), if !accepting.is_empty() => {
                    match result {
                        Some(Ok((index, result))) => {
                            restart_accept(&mut accepting, index, &live, &self.grants, &self.allowed_lab_peers, self.active_candidate);
                            match result {
                                Ok(session) => (index,session),
                                Err(kvp_transport_quic::Error::Timeout) => continue,
                                _ => { event(audit_mode, "session_refused", "", "", 0); continue; }
                            }
                        }
                        _ => { event(audit_mode, "accept_failed", "", "", 0); break; }
                    }
                },
            };
            let binding = unix_now().and_then(|now| {
                self.policy
                    .authorize(
                        &authenticated.organization_id,
                        &authenticated.hub_id,
                        authenticated.certificate.as_ref(),
                        now,
                    )
                    .ok()
            });
            if let Some(binding) = binding {
                let key = (
                    binding.organization_id.clone(),
                    binding.hub_id.clone(),
                    binding.port_id,
                );
                let (tx, rx) = mpsc::channel(self.policy.policy().queue_capacity);
                // This leaf is the identity returned by the authenticated TLS
                // connection, not a lookup of the policy binding for the port.
                let digest =
                    ring::digest::digest(&ring::digest::SHA256, authenticated.certificate.as_ref());
                let mut certificate_sha256 = [0u8; 32];
                certificate_sha256.copy_from_slice(digest.as_ref());
                if self.identity_directory.as_ref().is_some_and(|path|
                    !identity_directory::Directory::load(path).is_ok_and(|d|
                        d.permits(&key.0, &key.1, &certificate_sha256))) {
                    event(audit_mode, "identity_session_refused", &key.0, &key.1, key.2);
                    authenticated.session.close();
                    continue;
                }
                let mut generation = [0u8; 16];
                use ring::rand::SecureRandom;
                if ring::rand::SystemRandom::new()
                    .fill(&mut generation)
                    .is_err()
                {
                    authenticated.session.close();
                    continue;
                }
                let admitted_epoch = {
                    let mut state = self.state.lock().expect("state lock");
                    if state.sessions.len() >= self.policy.policy().max_sessions
                        || state.sessions.contains_key(&key)
                    {
                        None
                    } else {
                        state.sessions.insert(
                            key.clone(),
                            ActiveSession {
                                sender: tx,
                                generation,
                                certificate_sha256: Some(certificate_sha256),
                                identity: SessionIdentity::Certificate,
                                admitted: false,
                                admission_expires_at: None,
                                closer: Some(authenticated.session.close_handle()),
                                transport: authenticated.session.kind().as_str(),
                                listener_id: live[listener_index].instance_id.clone(),
                            },
                        );
                        Some(state.epoch)
                    }
                };
                if let Some(epoch) = admitted_epoch {
                    let result = match authenticated.admission {
                        AdmissionRequest::V2 => authenticated.session.send_admission(true).await,
                        AdmissionRequest::V3 { nonce } => {
                            authenticated
                                .session
                                .send_admission_v3(&AdmissionBindingV3 {
                                    nonce,
                                    mac: binding.source_mac,
                                    vlan: binding.vlan_id,
                                    port: binding.port_id,
                                    revision: self.policy.policy().revision,
                                    expires_at: self.policy.policy().expires_at,
                                    session_id: generation,
                                    certificate_sha256,
                                    organization_id: &binding.organization_id,
                                    hub_id: &binding.hub_id,
                                })
                                .await
                        }
                    };
                    if result.is_err() {
                        let mut state = self.state.lock().expect("state lock");
                        remove_session_generation(&mut state.sessions, &key, generation);
                        authenticated.session.close();
                        continue;
                    }
                    let still_current = {
                        let mut state = self.state.lock().expect("state lock");
                        if state.epoch != epoch {
                            false
                        } else if let Some(session) = state.sessions.get_mut(&key) {
                            if session.generation == generation {
                                session.admitted = true;
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if !still_current {
                        authenticated.session.close();
                        continue;
                    }
                    let mut record =
                        event_record(audit_mode, "session_open", &key.0, &key.1, key.2);
                    record["transport"] = authenticated.session.kind().as_str().into();
                    record["listener_id"] = live[listener_index].instance_id.clone().into();
                    eprintln!("{record}");
                    tokio::spawn(serve_session(
                        authenticated.session,
                        audit_mode,
                        epoch,
                        generation,
                        key,
                        self.state.clone(),
                        rx,
                    ));
                } else {
                    event(
                        audit_mode,
                        "session_quota_or_duplicate",
                        &key.0,
                        &key.1,
                        key.2,
                    );
                    if authenticated.admission == AdmissionRequest::V2 {
                        let _ = authenticated.session.send_admission(false).await;
                    }
                    authenticated.session.close();
                }
            } else {
                authenticated.session.close();
            }
        }
        accepting.abort_all();
        self.state.lock().expect("state lock").sessions.clear();
        #[cfg(any(test, feature = "lab-tools"))]
        if let Some((stop, task)) = host {
            stop.send_replace(true);
            if !matches!(task.await, Ok(Ok(()))) {
                event(audit_mode, "host_port_cleanup_failed", "", "", 0);
            }
        }
        for endpoint in &self.endpoints {
            endpoint.close(0u8.into(), b"shutdown");
        }
    }
}

fn spawn_certificate_accept(pending: &mut tokio::task::JoinSet<Option<kvp_transport_quic::certificate_tls::Request>>,
    endpoint: kvp_transport_quic::certificate_tls::Endpoint, peers: Vec<IpAddr>) {
    pending.spawn(async move { endpoint.accept(&peers).await.ok() });
}

fn scoped_directory_organization(configured: Option<String>, source: &str, active: &str) -> Option<String> {
    configured.filter(|org| org == source && org == active)
}

#[cfg(test)]
mod directory_scope_tests {
    use super::{directory_check_current, scoped_directory_organization};
    #[test]
    fn group_check_must_match_policy_and_epoch_at_admission() {
        let group = "S-1-5-21-1-2-3-1234";
        let check = (Some(group.to_string()), 42, std::time::Instant::now());
        assert!(directory_check_current(true, Some(group), Some(&check), 42));
        assert!(!directory_check_current(true, Some(group), Some(&check), 43));
        assert!(!directory_check_current(true, Some("S-1-5-21-1-2-3-5678"), Some(&check), 42));
        assert!(!directory_check_current(true, Some(group), None, 42));
        assert!(!directory_check_current(true, None, Some(&check), 42));
        assert!(!directory_check_current(false, None, Some(&check), 42));
        assert!(directory_check_current(false, None, None, 42));
        assert!(!directory_check_current(true, None, None, 42));
        assert!(directory_check_current(true, None, Some(&(None, 42, check.2)), 42));
    }
    #[test]
    fn signed_ad_group_is_scoped_and_cannot_be_attached_to_local_or_certificate() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[43; 32]).unwrap();
        let mut document = serde_json::json!({
            "version":2,"lab_only":false,"organization_id":"org-a","revision":1,
            "issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
            "bindings":[],"rules":[],"revoked_subjects":[],
            "subject_bindings":[{"organization_id":"org-a","hub_id":"hub-a",
                "subject_sid":"S-1-5-21-1-2-3-1001","port_id":1,"vlan_id":2,
                "source_mac":[2,0,0,0,0,1],"allowed_modes":["l2"],
                "required_group_sid":"S-1-5-21-1-2-3-1234"}]
        });
        let verify = |value: &serde_json::Value| {
            let doc = serde_json::to_vec(value).unwrap();
            kvp_policy::VerifiedPolicy::verify_active_candidate_readonly(&doc, signer.sign(&doc).as_ref(),
                signer.public_key().as_ref(), "org-a", 20, |_| Ok(()))
        };
        let verified = verify(&document).unwrap();
        assert_eq!(verified.subject_bindings()[0].required_group_sid.as_deref(), Some("S-1-5-21-1-2-3-1234"));
        let signed = serde_json::to_vec(&document).unwrap();
        let signature = signer.sign(&signed);
        let mut tampered = document.clone();
        tampered["subject_bindings"][0]["required_group_sid"] = "S-1-5-21-1-2-3-5678".into();
        assert!(kvp_policy::VerifiedPolicy::verify_active_candidate_readonly(&serde_json::to_vec(&tampered).unwrap(),
            signature.as_ref(), signer.public_key().as_ref(), "org-a", 20, |_| Ok(())).is_err());
        let mut legacy = document.clone();
        legacy["subject_bindings"][0].as_object_mut().unwrap().remove("required_group_sid");
        let old_binding: kvp_policy::SubjectBinding = serde_json::from_value(legacy["subject_bindings"][0].clone()).unwrap();
        assert!(old_binding.required_group_sid.is_none());
        assert_eq!(serde_json::to_value(&old_binding).unwrap(), legacy["subject_bindings"][0]);
        let old_bytes = br#"{"organization_id":"org-a","subject_sid":"S-1-5-21-1-2-3-1001","hub_id":"hub-a","port_id":1,"vlan_id":2,"source_mac":[2,0,0,0,0,1],"allowed_modes":["l2"]}"#;
        let from_legacy: kvp_policy::SubjectBinding = serde_json::from_slice(old_bytes).unwrap();
        assert_eq!(serde_json::to_vec(&from_legacy).unwrap(), old_bytes);
        assert!(verify(&legacy).is_ok());
        assert!(!from_legacy.requires_directory_check());
        let mut direct = legacy.clone();
        direct["subject_bindings"][0]["require_directory_freshness"] = true.into();
        assert!(verify(&direct).unwrap().subject_bindings()[0].requires_directory_check());
        direct["subject_bindings"][0]["subject_sid"] = "local:0123456789abcdef0123456789abcdef".into();
        assert!(verify(&direct).is_err());
        for invalid in ["local:0123456789abcdef0123456789abcdef", "S-1-5-021-1-2", "bad"] {
            document["subject_bindings"][0]["required_group_sid"] = invalid.into();
            assert!(verify(&document).is_err());
        }
        document["subject_bindings"][0]["required_group_sid"] = serde_json::Value::Null;
        assert!(verify(&document).is_err());
        document["subject_bindings"][0]["required_group_sid"] = "S-1-5-21-1-2-3-1234".into();
        document["subject_bindings"][0]["subject_sid"] = "local:0123456789abcdef0123456789abcdef".into();
        assert!(verify(&document).is_err());
        document["subject_bindings"] = serde_json::json!([]);
        document["bindings"] = serde_json::json!([{"organization_id":"org-a","hub_id":"hub-a",
            "certificate_der":[1],"port_id":1,"vlan_id":2,"source_mac":[2,0,0,0,0,1],
            "required_group_sid":"S-1-5-21-1-2-3-1234"}]);
        assert!(verify(&document).is_err());
    }
    #[test]
    fn signed_subject_remains_bound_to_organization_hub_and_mode() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use kvp_policy::{SubjectMode, VerifiedPolicy};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[44; 32]).unwrap();
        let doc = serde_json::to_vec(&serde_json::json!({
            "version": 2, "lab_only": false, "organization_id": "org-a", "revision": 1,
            "issued_at": 10, "expires_at": 100, "max_sessions": 4, "queue_capacity": 4,
            "bindings": [], "rules": [], "revoked_subjects": [],
            "subject_bindings": [{"organization_id":"org-a", "hub_id":"hub-a",
                "subject_sid":"S-1-5-21-1-2-3-1001", "port_id":1, "vlan_id":2,
                "source_mac":[2,0,0,0,0,1], "allowed_modes":["l2"]}]
        })).unwrap();
        let policy = VerifiedPolicy::verify_active_candidate_readonly(&doc, signer.sign(&doc).as_ref(),
            signer.public_key().as_ref(), "org-a", 20, |_| Ok(())).unwrap();
        let sid = "S-1-5-21-1-2-3-1001";
        assert!(policy.authorize_subject("org-a", "hub-a", sid, SubjectMode::L2, 20).is_ok());
        assert!(policy.authorize_subject("org-b", "hub-a", sid, SubjectMode::L2, 20).is_err());
        assert!(policy.authorize_subject("org-a", "hub-b", sid, SubjectMode::L2, 20).is_err());
        assert!(policy.authorize_subject("org-a", "hub-a", sid, SubjectMode::L3, 20).is_err());
        assert!(policy.authorize_subject("org-a", "hub-a", "S-1-5-21-1-2-3-1002", SubjectMode::L2, 20).is_err());
    }
    #[test]
    fn local_subject_requires_exact_signed_scope_and_honors_revocation() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use kvp_policy::{subject_hash, SubjectMode, VerifiedPolicy};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[45; 32]).unwrap();
        let local = "local:0123456789abcdef0123456789abcdef";
        let mut doc = serde_json::json!({
            "version":2, "lab_only":false, "organization_id":"org-a", "revision":1,
            "issued_at":10, "expires_at":100, "max_sessions":4, "queue_capacity":4,
            "bindings":[], "rules":[], "revoked_subjects":[],
            "subject_bindings":[{"organization_id":"org-a", "hub_id":"hub-a", "subject_sid":local,
                "port_id":7, "vlan_id":2, "source_mac":[2,0,0,0,0,1], "allowed_modes":["l2"]}]
        });
        let verify = |doc: &serde_json::Value| {
            let bytes = serde_json::to_vec(doc).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(&bytes, signer.sign(&bytes).as_ref(),
                signer.public_key().as_ref(), "org-a", 20, |_| Ok(()))
        };
        let policy = verify(&doc).unwrap();
        assert_eq!(policy.authorize_subject("org-a", "hub-a", local, SubjectMode::L2, 20).unwrap().port_id, 7);
        assert!(policy.authorize_subject("org-b", "hub-a", local, SubjectMode::L2, 20).is_err());
        assert!(policy.authorize_subject("org-a", "hub-b", local, SubjectMode::L2, 20).is_err());
        assert!(policy.authorize_subject("org-a", "hub-a", local, SubjectMode::L3, 20).is_err());
        assert!(policy.authorize_subject("org-a", "hub-a", local, SubjectMode::L2, 100).is_err());
        let hash: String = subject_hash("org-a", local).unwrap().iter().map(|b| format!("{b:02x}")).collect();
        doc["revoked_subjects"] = serde_json::json!([hash]);
        assert!(verify(&doc).unwrap().authorize_subject("org-a", "hub-a", local, SubjectMode::L2, 20).is_err());
        doc["revoked_subjects"] = serde_json::json!([]);
        doc["subject_bindings"][0]["subject_sid"] = serde_json::json!("local:00000000000000000000000000000000");
        assert!(verify(&doc).is_err());
    }
    #[test]
    fn requires_explicit_matching_source_and_active_organization() {
        assert_eq!(scoped_directory_organization(Some("org-a".into()), "org-a", "org-a"), Some("org-a".into()));
        assert_eq!(scoped_directory_organization(None, "org-a", "org-a"), None);
        assert_eq!(scoped_directory_organization(Some("org-b".into()), "org-a", "org-a"), None);
        assert_eq!(scoped_directory_organization(Some("org-a".into()), "org-b", "org-a"), None);
        assert_eq!(scoped_directory_organization(Some("org-a".into()), "org-a", "org-b"), None);
    }
}

type DirectoryCheck = (Option<String>, u64, Instant);
fn directory_check_current(required: bool, group: Option<&str>, checked: Option<&DirectoryCheck>, epoch: u64) -> bool {
    match (required, checked) {
        (false, None) => true,
        (true, Some((actual, checked_epoch, _))) => group == actual.as_deref() && *checked_epoch == epoch,
        _ => false,
    }
}
fn commercial_certificate_binding(policy: &VerifiedPolicy, request: &kvp_transport_quic::certificate_tls::Request,
    mode: kvp_policy::SubjectMode, now: u64) -> Option<(Binding, Option<String>)> {
    let certificate = request.client_certificate.as_ref();
    if policy.policy().bindings.iter().any(|binding| binding.hub_id == request.hub_id && binding.certificate_der == certificate) {
        // An individually assigned certificate never falls through to another
        // account when a requested mode has been denied.
        return policy.authorize_commercial_certificate(&request.organization_id, &request.hub_id, certificate, mode, now)
            .ok().map(|binding| (binding.clone(), None));
    }
    let common_name = request.client_common_name()?;
    let binding = policy.authorize_signed_client_certificate(&request.organization_id, &request.hub_id, certificate,
        &request.client_authority_sha256, &common_name, mode, now).ok()?;
    Some((Binding { certificate_der: certificate.to_vec(), organization_id: binding.organization_id.clone(),
        hub_id: binding.hub_id.clone(), port_id: binding.port_id, vlan_id: binding.vlan_id, source_mac: binding.source_mac,
        max_unicast_frames_per_second: None }, Some(binding.subject_sid.clone())))
}

fn spawn_directory_accept(pending: &mut tokio::task::JoinSet<Option<(kvp_transport_quic::directory_tls::DirectoryRequest, String, Option<String>, Instant, Option<DirectoryCheck>)>>,
    endpoint: kvp_transport_quic::directory_tls::Endpoint, broker: directory_broker::Broker, peers: Vec<IpAddr>, organization: Option<String>, state: Arc<Mutex<State>>) {
    pending.spawn(async move {
        let request = endpoint.accept_with_organization(&peers, organization.as_deref()).await.ok()?;
        let certificate_sha256 = request.client_certificate.as_ref().map(|certificate|
            kvp_policy::fingerprint(certificate.as_ref()));
        let (sid, session_epoch, checked_at) = broker.verify_with_time(&request.organization_id, &request.hub_id, request.layer,
            &request.username, request.password.as_bytes(), certificate_sha256.as_deref()).await.ok()?;
        let (requires_check, group, epoch) = {
            let shared = state.lock().ok()?;
            let policy = shared.verified_policy.as_ref()?;
            let mode = match request.layer { 2 => kvp_policy::SubjectMode::L2, 3 => kvp_policy::SubjectMode::L3, _ => return None };
            let binding = policy.authorize_subject(&request.organization_id, &request.hub_id, &sid, mode, unix_now()?).ok()?;
            (binding.requires_directory_check(), binding.required_group_sid.clone(), shared.epoch)
        };
        let directory_check = if requires_check {
            let started = local_session_access::initial_directory_check(&request.organization_id, &request.hub_id, &sid, request.layer, group.as_deref(), |check| async {
                #[cfg(test)]
                if let Some(result) = broker.fixture_check(&request.organization_id, std::slice::from_ref(&check)) { return result; }
                let mut channel = broker.open_access_channel().await?;
                channel.check(&request.organization_id, &[check]).await
            }).await.ok()?;
            Some((group, epoch, started))
        } else { None };
        Some((request, sid, session_epoch, checked_at, directory_check))
    });
}

#[cfg(any(test, feature = "lab-tools"))]
fn start_host_port(
    spec: windows_host_port::Spec,
    certificate: CertificateDer<'static>,
    state: Arc<Mutex<State>>,
) -> (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), windows_host_port::Error>>,
) {
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        let (to_switch, mut frames) = mpsc::channel(128);
        let (to_host, from_switch) = mpsc::channel(128);
        let mut generation = [0u8; 16];
        use ring::rand::SecureRandom;
        ring::rand::SystemRandom::new()
            .fill(&mut generation)
            .map_err(|_| windows_host_port::Error::Invalid("aléa de génération"))?;
        let (key, epoch) = {
            let mut shared = state.lock().expect("state lock");
            let binding = shared
                .policy
                .bindings
                .iter()
                .find(|b| {
                    b.hub_id == spec.hub_id
                        && b.port_id == spec.port_id
                        && b.source_mac == spec.local_mac
                        && b.certificate_der.as_slice() == certificate.as_ref()
                })
                .ok_or(windows_host_port::Error::Invalid(
                    "port local absent de la politique",
                ))?;
            let key = (
                binding.organization_id.clone(),
                spec.hub_id.clone(),
                spec.port_id,
            );
            if shared.sessions.contains_key(&key) {
                return Err(windows_host_port::Error::Invalid("port occupé"));
            }
            shared.sessions.insert(
                key.clone(),
                ActiveSession {
                    sender: to_host,
                    generation,
                    certificate_sha256: None,
                    identity: SessionIdentity::Local,
                    admitted: false,
                    admission_expires_at: None,
                    closer: None,
                    transport: "local_wintun",
                    listener_id: "local-wintun".into(),
                },
            );
            (key, shared.epoch)
        };
        let pump = async {
            while let Some(frame) = frames.recv().await {
                let mut shared = state.lock().expect("state lock");
                if shared.epoch != epoch
                    || unix_now().is_none_or(|now| now < shared.policy.issued_at || now >= shared.policy.expires_at)
                    || shared
                        .sessions
                        .get(&key)
                        .is_none_or(|s| s.generation != generation)
                {
                    break;
                }
                let now = shared.start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                dispatch_frame(
                    &mut shared,
                    AuditMode::Lab,
                    &key.0,
                    &key.1,
                    key.2,
                    generation,
                    frame,
                    now,
                    "local_wintun",
                );
            }
        };
        let (ready, readiness) = tokio::sync::oneshot::channel();
        let backend =
            windows_host_port::run_guarded(spec, to_switch, from_switch, shutdown.clone(), Some(ready),
                state.clone(), key.clone(), epoch, generation);
        tokio::pin!(backend);
        tokio::pin!(pump);
        let result = tokio::select! {
            result = &mut backend => result,
            _ = &mut pump => backend.await,
            ready = readiness => {
                if ready.is_ok() {
                    let mut shared = state.lock().expect("state lock");
                    if shared.epoch == epoch {
                        if let Some(session) = shared.sessions.get_mut(&key) {
                            if session.generation == generation { session.admitted = true; }
                        }
                    }
                }
                tokio::select! { result = &mut backend => result, _ = &mut pump => backend.await }
            }
        };
        let mut shared = state.lock().expect("state lock");
        remove_session_generation(&mut shared.sessions, &key, generation);
        if let Err(error) = &result {
            eprintln!(
                "{}",
                serde_json::json!({"event":"host_port_error","mode":"LAB_ONLY","reason":error.to_string()})
            );
        }
        result
    });
    (stop, task)
}

fn dispatch_frame(
    shared: &mut State,
    audit_mode: AuditMode,
    org: &str,
    hub: &str,
    port: u32,
    generation: [u8; 16],
    frame: Vec<u8>,
    now: u64,
    transport: &'static str,
) {
    trace_frame(
        audit_mode,
        match transport {
            "tls_tcp" => "tls_read_local",
            "wss_data" => "wss_read_local",
            "physical_ethernet" => "bridge_read_local",
            _ => "quic_read_local",
        },
        org,
        hub,
        port,
        generation,
        &frame,
    );
    let key = (org.to_owned(), hub.to_owned(), port);
    let origin = if transport == "physical_ethernet" {
        let Some(channel) = shared.bridge_senders.get(&key).cloned() else { return };
        FrameOrigin::Bridge { key, epoch: shared.epoch, channel }
    } else {
        FrameOrigin::Session { key, generation, epoch: shared.epoch }
    };
    let mut queue = std::collections::VecDeque::from([(hub.to_owned(), port, frame, origin)]);
    let mut budget = 128usize;
    while let Some((hub, port, frame, origin)) = queue.pop_front() {
        if budget == 0 {
            event(audit_mode, "router_budget_exceeded", org, &hub, port);
            break;
        }
        budget -= 1;
        if origin.organization() != org || !origin.is_current(shared) { continue; }
        // Apply the signed ACL at every hub ingress, including physical bridge
        // ingress and router reinjection on the destination hub.
        if shared.policy.ip_access_rules.as_ref().is_some_and(|rules| rules.iter().any(|r| r.hub_id == hub)) {
            let allowed = kvp_switch::parse_frame(&frame).ok().is_some_and(|info| {
                let offset = if info.vlan.is_some() { 18 } else { 14 };
                kvp_policy::ip_access::permits(shared.policy.ip_access_rules.as_deref(), &hub, info.ether_type, &frame[offset..])
            });
            if !allowed {
                event(audit_mode, "ip_acl_refused", org, &hub, port);
                continue;
            }
        }
        let sender = shared.sessions.get(&(org.to_owned(), hub.clone(), port));
        let from_password_l3 = sender.is_some_and(|s| matches!(&s.identity, SessionIdentity::Directory { layer: 3, .. }));
        let from_l3 = from_password_l3 || sender.is_some_and(|s| matches!(&s.identity, SessionIdentity::CommercialCertificate { layer: 3, .. }));
        if from_password_l3 && !shared.router.as_ref().is_some_and(|router| router.subject_network_allows(&hub, port, &frame, true)) {
            event(audit_mode, "password_network_grant_refused", org, &hub, port);
            continue;
        }
        let from_router = shared.router.as_ref().is_some_and(|r| r.is_port(&hub, port));
        let bridge_key = match &origin {
            FrameOrigin::Bridge { key, .. } if key.1 == hub && key.2 == port => Some(key),
            _ => None,
        };
        let peer_generation = match &origin {
            FrameOrigin::Session { key, generation, .. } if !shared.policy.peer_unicast_quotas.is_empty()
                && key.1 == hub && key.2 == port && !from_l3 => Some(*generation),
            _ => None,
        };
        let sessions = &shared.sessions;
        let routed_peer = if matches!(audit_mode, AuditMode::Commercial) && bridge_key.is_none() {
            shared.router.as_mut().and_then(|router|
                router.routed_peer_budget(&hub, port, &frame, &origin, |key, sid, layer| {
                    sessions.get(key).is_some_and(|session| session.is_admitted_now()
                        && matches!(&session.identity, SessionIdentity::Directory { sid: admitted_sid, layer: admitted_layer, .. }
                            if admitted_sid == sid && *admitted_layer == layer))
                }))
        } else {
            None
        };
        let result = shared.fabric.hub_mut(org, org, &hub).map(|h| {
            if bridge_key.is_some() {
                h.forward_bridge(port, &frame, now, |target| {
                    sessions.get(&(org.to_owned(), hub.clone(), target)).is_some_and(|session|
                        session.is_admitted_now() && !matches!(&session.identity,
                            SessionIdentity::Directory { layer: 3, .. } |
                            SessionIdentity::CommercialCertificate { layer: 3, .. }))
                })
            } else if let Some((next_port, window)) = routed_peer {
                h.forward_routed_peer(port, &frame, now, from_l3, next_port, || window.charge(now))
            } else if from_l3 {
                h.forward_routed(port, &frame, now)
            } else if let Some(generation) = peer_generation {
                h.forward_peer(port, &frame, now, generation, |target| {
                    sessions.get(&(org.to_owned(), hub.clone(), target)).and_then(|session|
                        (session.is_admitted_now() && matches!(&session.identity,
                            SessionIdentity::Directory { layer: 2, .. } |
                            SessionIdentity::CommercialCertificate { layer: 2, .. })).then_some(session.generation))
                })
            } else {
                h.forward(port, &frame, now)
            }
        });
        let deliveries = match result {
            Ok(Ok(v)) => v,
            Ok(Err(kvp_switch::Error::RateLimited)) => {
                if let Some(counters) = bridge_key.and_then(|key| shared.bridge_counters.get_mut(key)) {
                    counters.ingress_rate_limit_rejections = counters.ingress_rate_limit_rejections.saturating_add(1);
                }
                if matches!(audit_mode, AuditMode::Commercial) {
                    shared.rate_limit_audit.record(
                        shared.policy.revision, (org.to_owned(), hub, port), event_unix_ms(),
                    );
                } else {
                    event(audit_mode, "frame_refused", org, &hub, port);
                }
                continue;
            }
            _ => {
                event(audit_mode, "frame_refused", org, &hub, port);
                continue;
            }
        };
        for delivery in deliveries {
            let to_router = shared
                .router
                .as_ref()
                .is_some_and(|r| r.is_port(&hub, delivery.port));
            let destination = (org.to_owned(), hub.clone(), delivery.port);
            let recipient = shared.sessions.get(&destination);
            let to_password_l3 = recipient.is_some_and(|s| matches!(&s.identity, SessionIdentity::Directory { layer: 3, .. }));
            let to_l3 = to_password_l3 || recipient.is_some_and(|s| matches!(&s.identity, SessionIdentity::CommercialCertificate { layer: 3, .. }));
            // L3 directory sessions may communicate only through an explicitly
            // configured router port, not as Ethernet peers on the fabric.
            if (from_l3 && !to_router) || (to_l3 && !from_router) { continue; }
            if to_password_l3 && !shared.router.as_ref().is_some_and(|router|
                router.subject_network_allows(&hub, delivery.port, &delivery.frame, false)) {
                event(audit_mode, "password_network_grant_refused", org, &hub, delivery.port);
                continue;
            }
            if to_router {
                if let Some(router) = &mut shared.router {
                    for injected in router.process_with_origin(&hub, delivery.port, &delivery.frame, now, origin.clone()) {
                        queue.push_back((injected.hub, injected.port, injected.frame, injected.origin));
                    }
                }
            } else if let Some(tx) = shared.bridge_senders.get(&destination) {
                // Preserve bridge egress policy: only admitted sessions inject.
                // In particular, never enqueue bridge-origin frames here.
                if !matches!(&origin, FrameOrigin::Session { .. }) { continue; }
                let queued = ethernet_bridge::Frame {
                    origin: origin.clone(), bytes: delivery.frame,
                };
                if let Err(error) = tx.try_send(queued) {
                    shared.record_delivery_rejection(audit_mode, destination, true, error);
                }
            } else if let Some(tx) = shared.sessions.get(&destination) {
                if matches!(audit_mode, AuditMode::Commercial) && !tx.is_admitted_now() {
                    continue;
                }
                // The optional copy is only for the bounded diagnostic trace.
                let trace = frame_trace_enabled().then(|| delivery.frame.clone());
                match tx.sender.try_send(QueuedFrame { bytes: delivery.frame, origin: origin.clone() }) {
                    Ok(()) => {
                        if let Some(frame) = trace {
                            trace_frame(
                                audit_mode,
                                "delivery_queued_local",
                                org,
                                &hub,
                                delivery.port,
                                tx.generation,
                                &frame,
                            );
                        }
                    }
                    Err(error) => shared.record_delivery_rejection(audit_mode, destination, false, error),
                }
            }
        }
    }
}

async fn serve_session(
    session: Session,
    audit_mode: AuditMode,
    epoch: u64,
    generation: [u8; 16],
    key: Key,
    state: Arc<Mutex<State>>,
    mut outgoing: mpsc::Receiver<QueuedFrame>,
) {
    let transport = session.kind().as_str();
    let (mut sender, mut receiver) = session.split();
    {
        let incoming = async {
            loop {
                let frame = match receiver.receive_frame().await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                let mut shared = state.lock().expect("state lock");
                if shared.epoch != epoch
                    || unix_now().is_none_or(|now| now < shared.policy.issued_at || now >= shared.policy.expires_at)
                    || shared
                        .sessions
                        .get(&key)
                        .is_none_or(|entry| entry.generation != generation || !entry.is_admitted_now())
                {
                    break;
                }
                let now = shared.start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                dispatch_frame(
                    &mut shared,
                    audit_mode,
                    &key.0,
                    &key.1,
                    key.2,
                    generation,
                    frame,
                    now,
                    transport,
                );
            }
        };
        let outgoing_task = async {
            while let Some(frame) = outgoing.recv().await {
                // Chaque poll de l'écriture est sérialisé avec l'application de
                // politique. Aucun nouvel octet ne peut être confié au transport
                // après le changement d'epoch, même si une file était pleine.
                // Les octets déjà transmis avant la barrière restent en vol.
                let sending = sender.send_frame(&frame.bytes);
                tokio::pin!(sending);
                let mut polled = false;
                let sent = std::future::poll_fn(|cx| {
                    let shared = state.lock().expect("state lock");
                    if shared.epoch != epoch
                        || unix_now().is_none_or(|now| now < shared.policy.issued_at || now >= shared.policy.expires_at)
                        || shared
                            .sessions
                            .get(&key)
                            .is_none_or(|entry| entry.generation != generation || !entry.is_admitted_now())
                    {
                        return std::task::Poll::Ready(Err(
                            kvp_transport_quic::Error::Unauthorized,
                        ));
                    }
                    match frame.source_send_decision(&shared, &key.0, polled) {
                        Ok(true) => {},
                        Ok(false) => return std::task::Poll::Ready(Ok(())),
                        Err(error) => return std::task::Poll::Ready(Err(error)),
                    }
                    polled = true;
                    sending.as_mut().poll(cx)
                })
                .await;
                if sent.is_err() {
                    outgoing.close();
                    break;
                }
            }
        };
        tokio::select! { _ = incoming => {}, _ = outgoing_task => {} }
    }
    sender.close();
    {
        let mut shared = state.lock().expect("state lock");
        if shared.epoch != epoch
            || !remove_session_generation(&mut shared.sessions, &key, generation)
        {
            return;
        }
        if let Ok(hub) = shared.fabric.hub_mut(&key.0, &key.0, &key.1) {
            let purged = hub.forget_port(key.2).unwrap_or(0);
            let mut record = event_record(audit_mode, "port_fdb_purged", &key.0, &key.1, key.2);
            record["entries"] = purged.into();
            eprintln!("{record}");
        }
    }
    event(audit_mode, "session_closed", &key.0, &key.1, key.2);
}

#[cfg(test)]
mod generation_tests {
    use super::*;

    #[tokio::test]
    async fn graceful_stop_emits_quota_window_before_first_periodic_report() {
        let server = Server::new_commercial(signed_bridge_quota_policy(None).unwrap()).unwrap();
        let (sent, received) = std::sync::mpsc::channel();
        let reporter = rate_limit_audit::start_writer(&server.state, Duration::from_secs(30), move |record| {
            sent.send(record).unwrap();
        }).unwrap();
        server.state.lock().unwrap().rate_limit_audit.record(5, ("org".into(), "hub".into(), 7), Some(42));
        rate_limit_audit::finish(Some(reporter), &server.state).await;
        drop(server);
        let final_window = received.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(final_window["policy_revision"], "5");
        assert_eq!(final_window["port_id"], 7);
        assert_eq!(final_window["window_refused_count"], "1");
        assert_eq!(final_window["last_refusal_unix_ms"], 42);
    }

    #[tokio::test]
    async fn graceful_stop_does_not_wait_indefinitely_for_a_stalled_audit_sink() {
        let server = Server::new_commercial(signed_bridge_quota_policy(None).unwrap()).unwrap();
        let (entered, observed) = std::sync::mpsc::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let reporter = rate_limit_audit::start_writer(&server.state, Duration::from_secs(30), move |_| {
            entered.send(()).unwrap();
            let _ = paused.recv_timeout(Duration::from_secs(5));
        }).unwrap();
        server.state.lock().unwrap().rate_limit_audit.record(5, ("org".into(), "hub".into(), 7), Some(42));
        tokio::time::timeout(Duration::from_secs(2),
            rate_limit_audit::finish(Some(reporter), &server.state))
            .await.expect("shutdown must not wait until a stalled writer is released");
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        resume.send(()).unwrap();
    }

    #[test]
    fn stalled_rate_audit_writer_preserves_other_ports_and_new_revisions() {
        let server = Server::new_commercial(signed_bridge_quota_policy(None).unwrap()).unwrap();
        let key = |port| ("org".into(), "hub".into(), port);
        {
            let mut state = server.state.lock().unwrap();
            for now in 1..=40_394 {
                state.rate_limit_audit.record(5, key(7), Some(now));
            }
        }
        let (entered, observed) = std::sync::mpsc::channel();
        let (resume, paused) = std::sync::mpsc::channel();
        let state = server.state.clone();
        let writer = std::thread::spawn(move || {
            let mut samples = Vec::new();
            rate_limit_audit::report(&state, |record| {
                entered.send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(5)).unwrap();
                samples.push(record);
            });
            samples
        });
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        {
            // While the sink is blocked, dispatch can still acquire the engine
            // lock and record first refusals on another port and revision.
            let mut state = server.state.try_lock().expect("audit writes must release the engine lock");
            state.rate_limit_audit.record(5, key(8), Some(41_000));
            state.rate_limit_audit.record(6, key(7), Some(42_000));
            let current: Vec<_> = state.rate_limit_audit.ports_for(6, "org", "hub").collect();
            assert_eq!(current.len(), 1);
            assert_eq!(current[0].0, 7);
            assert_eq!(current[0].1.refused, 1);
        }
        resume.send(()).unwrap();
        let first = writer.join().unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["reason"], "rate_limited");
        assert_eq!(first[0]["port_id"], 7);
        assert_eq!(first[0]["window_refused_count"], "40394");
        assert_eq!(first[0]["first_refusal_unix_ms"], 1);
        assert_eq!(first[0]["last_refusal_unix_ms"], 40_394);
        let mut next = Vec::new();
        rate_limit_audit::report(&server.state, |record| next.push(record));
        assert_eq!(next.len(), 2);
        assert_eq!(next[0]["port_id"], 8);
        assert_eq!(next[0]["policy_revision"], "5");
        assert_eq!(next[1]["port_id"], 7);
        assert_eq!(next[1]["policy_revision"], "6");
        assert!(next.iter().all(|record| record["window_refused_count"] == "1"
            && record["port_rate_limited_count"] == "1"));
    }

    #[test]
    fn signed_peer_quota_compares_dispatch_and_session_generations() {
        use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
        use serde_json::json;
        let signer = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref()).unwrap();
        let binding = |port: u8| json!({"certificate_der":[port], "organization_id":"org", "hub_id":"hub",
            "port_id":port, "vlan_id":7, "source_mac":[2,0,0,0,0,port]});
        let rule = |from: u8, to: u8| json!({"organization_id":"org", "hub_id":"hub", "from_port":from, "to_port":to});
        for segment in [false, true] {
            for mode in 0..=2 {
                let mut document = json!({"version":2,"lab_only":false,"organization_id":"org","revision":1,
                    "issued_at":10,"expires_at":100,"max_sessions":2,"queue_capacity":8,"revoked_subjects":[],
                    "bindings":[binding(1),binding(2)],"rules":if segment { json!([]) } else { json!([rule(1,2),rule(2,1)]) },
                    "certificate_mode_grants":[{"hub_id":"hub","certificate_sha256":kvp_policy::fingerprint(&[1]),"allowed_modes":["l2"]},
                        {"hub_id":"hub","certificate_sha256":kvp_policy::fingerprint(&[2]),"allowed_modes":["l2"]}]});
                if segment { document["ethernet_segments"] = json!([{"hub_id":"hub","vlan_id":7,"bridge":null}]); }
                if mode >= 1 { document["peer_unicast_quotas"] = json!([{"hub_id":"hub","from_port":1,"to_port":2,
                    "max_frames_per_second":1200,"authorization":if segment { "segment" } else { "rule" }}]); }
                if mode == 2 { document["peer_unicast_quotas"].as_array_mut().unwrap().push(json!({"hub_id":"hub","from_port":2,"to_port":1,
                    "max_frames_per_second":1200,"authorization":if segment { "segment" } else { "rule" }})); }
                let bytes = serde_json::to_vec(&document).unwrap();
                let verified = VerifiedPolicy::verify_active_candidate_readonly(&bytes, signer.sign(&bytes).as_ref(),
                    signer.public_key().as_ref(), "org", 20, |policy| prepare_policy_with_subjects(policy, &[], None)).unwrap();
                let server = Server::new_commercial(verified).unwrap();
                let mut state = server.state.lock().unwrap();
                assert_eq!(state.policy.revision, 1);
                assert_eq!(status::applied_policy_digest(&state, "org").unwrap(), kvp_policy::fingerprint(&bytes));
                state.policy.revision = 2;
                assert!(status::applied_policy_digest(&state, "org").is_err());
                state.policy.revision = 1;
                let mut receivers: BTreeMap<_, _> = (1..=2).map(|port| {
                    let (sender, receiver) = mpsc::channel(8);
                    state.sessions.insert(("org".into(),"hub".into(),port), ActiveSession {
                        sender, generation:[port as u8;16], certificate_sha256:None,
                        identity:SessionIdentity::CommercialCertificate { layer:2, local_account_id:None },
                        admitted:true, admission_expires_at:None, closer:None, transport:"tls_tcp", listener_id:"fixture".into(),
                    });
                    (port, receiver)
                }).collect();
                let frame = bridge_quota_frame([2,0,0,0,0,1], [2,0,0,0,0,2]);
                let learn = bridge_quota_frame([2,0,0,0,0,2], [2,0,0,0,0,1]);
                dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 2, [2;16], learn, 1, "tls_tcp");
                while receivers.get_mut(&1).unwrap().try_recv().is_ok() {}
                let expected = if mode >= 1 { 1200 } else { 1000 };
                for _ in 0..expected {
                    dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], frame.clone(), 2, "tls_tcp");
                    assert_eq!(receivers.get_mut(&2).unwrap().try_recv().unwrap(), frame);
                }
                dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], frame.clone(), 2, "tls_tcp");
                assert!(receivers.get_mut(&2).unwrap().try_recv().is_err());
                let reverse = bridge_quota_frame([2,0,0,0,0,2], [2,0,0,0,0,1]);
                // A reserved segment can use its pair quota on the initial frame;
                // a rule-based destination is unknown until it is learned.
                let reverse_expected = if mode == 2 && segment { 1199 } else if mode == 2 { 1200 } else { 999 };
                for _ in 0..reverse_expected {
                    dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 2, [2;16], reverse.clone(), 2, "tls_tcp");
                    assert_eq!(receivers.get_mut(&1).unwrap().try_recv().unwrap(), reverse);
                }
                dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 2, [2;16], reverse, 2, "tls_tcp");
                assert!(receivers.get_mut(&1).unwrap().try_recv().is_err());
                let target = ("org".into(),"hub".into(),2);
                state.sessions.get_mut(&target).unwrap().admitted = false;
                dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], frame.clone(), 1002, "tls_tcp");
                assert!(receivers.get_mut(&2).unwrap().try_recv().is_err());
                state.sessions.get_mut(&target).unwrap().admitted = true;
                state.sessions.get_mut(&target).unwrap().generation = [9;16];
                // A stale source generation cannot submit to the dispatcher.
                dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 2, [2;16],
                    bridge_quota_frame([2,0,0,0,0,2], [2,0,0,0,0,1]), 1002, "tls_tcp");
                assert!(receivers.get_mut(&1).unwrap().try_recv().is_err());
                dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], frame.clone(), 2002, "tls_tcp");
                let queued = receivers.get_mut(&2).unwrap().try_recv().unwrap();
                state.sessions.get_mut(&("org".into(),"hub".into(),1)).unwrap().generation = [8;16];
                assert!(matches!(queued.source_send_decision(&state, "org", false), Ok(false)));
                assert!(queued.source_send_decision(&state, "org", true).is_err());
            }
        }
    }

    fn signed_bridge_quota_policy(quota: Option<serde_json::Value>) -> Result<VerifiedPolicy, kvp_policy::Error> {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let signer = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let mut policy = serde_json::json!({
            "version": 2, "lab_only": false, "organization_id": "org",
            "revision": 1, "issued_at": 10, "expires_at": 100,
            "max_sessions": 2, "queue_capacity": 4, "revoked_subjects": [],
            "bindings": [{
                "certificate_der": [1], "organization_id": "org",
                "hub_id": "hub", "port_id": 1, "vlan_id": 7,
                "source_mac": [2, 0, 0, 0, 0, 1], "max_unicast_frames_per_second": 10_000
            }],
            "rules": [],
            "ethernet_segments": [{ "hub_id": "hub", "vlan_id": 7, "bridge": {
                "port_id": 9, "interface_id": "71d03153-a018-4273-b773-95c3db2df9e7"
            }}]
        });
        if let Some(quota) = quota {
            policy["ethernet_segments"][0]["bridge"]["max_unicast_frames_per_second"] = quota;
        }
        let document = serde_json::to_vec(&policy).unwrap();
        VerifiedPolicy::verify_active_candidate_readonly(
            &document, signer.sign(&document).as_ref(), signer.public_key().as_ref(),
            "org", 20, |_| Ok(()),
        )
    }

    fn bridge_quota_frame(source: [u8; 6], destination: [u8; 6]) -> Vec<u8> {
        let mut frame = vec![0; 1514];
        frame[..6].copy_from_slice(&destination);
        frame[6..12].copy_from_slice(&source);
        frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
        frame
    }

    #[test]
    fn p1_signed_client_unicast_quota_does_not_change_physical_bridge_ingress_quota() {
        let client_mac = [2, 0, 0, 0, 0, 1];
        let lan_mac = [2, 0, 0, 0, 0, 2];
        let verified = signed_bridge_quota_policy(None).unwrap();
        let (mut fabric, _) = build_commercial_fabric(&verified).unwrap();
        let hub = fabric.hub_mut("org", "org", "hub").unwrap();
        let from_lan = bridge_quota_frame(lan_mac, client_mac);
        let from_client = bridge_quota_frame(client_mac, lan_mac);

        for _ in 0..1000 {
            let delivery = hub.forward(9, &from_lan, 1).unwrap();
            assert_eq!(delivery.len(), 1);
            assert_eq!(delivery[0].port, 1);
        }
        assert!(matches!(hub.forward(9, &from_lan, 999), Err(kvp_switch::Error::RateLimited)));

        for _ in 0..1001 {
            let delivery = hub.forward(1, &from_client, 999).unwrap();
            assert_eq!(delivery.len(), 1);
            assert_eq!(delivery[0].port, 9);
        }
        assert_eq!(hub.stats().rate_limited, 1);
        assert_eq!(hub.forward(9, &from_lan, 1001).unwrap()[0].port, 1);
        println!("bridge ingress: 1000 forwarded, frame 1001 rate limited, next window forwarded; signed client ingress: 1001 forwarded");
    }

    #[test]
    fn bridge_quota_signed_opt_in_boosts_only_admitted_l2_unicast() {
        for invalid in [serde_json::json!(0), serde_json::json!(65537), serde_json::Value::Null] {
            assert!(signed_bridge_quota_policy(Some(invalid)).is_err());
        }
        let server = Server::new_commercial(signed_bridge_quota_policy(Some(serde_json::json!(1200))).unwrap()).unwrap();
        let mut state = server.state.lock().unwrap();
        let bridge_key = ("org".into(), "hub".into(), 9);
        let client_key = ("org".into(), "hub".into(), 1);
        let (bridge_tx, _bridge_rx) = mpsc::channel(4);
        state.bridge_senders.insert(bridge_key.clone(), bridge_tx);
        state.bridge_counters.entry(bridge_key.clone()).or_default();
        let (sender, mut received) = mpsc::channel(4);
        state.sessions.insert(client_key.clone(), ActiveSession {
            sender, generation: [1;16], certificate_sha256: None,
            identity: SessionIdentity::CommercialCertificate { layer: 2, local_account_id: None },
            admitted: true, admission_expires_at: None, closer: None,
            transport: "tls_tcp", listener_id: "fixture".into(),
        });
        let send = |state: &mut State, frame: &[u8], now| {
            dispatch_frame(state, AuditMode::Commercial, "org", "hub", 9, [0;16], frame.to_vec(), now,
                "physical_ethernet");
        };
        let lan = [2,0,0,0,0,2];
        let unicast = bridge_quota_frame(lan, [2,0,0,0,0,1]);
        for _ in 0..1200 {
            send(&mut state, &unicast, 1);
            assert_eq!(received.try_recv().unwrap(), unicast);
        }
        send(&mut state, &unicast, 1);
        assert!(received.try_recv().is_err());
        assert_eq!(state.bridge_counters[&bridge_key].ingress_rate_limit_rejections, 1);

        let ordinary = [
            bridge_quota_frame(lan, [255;6]),
            bridge_quota_frame(lan, [1,0,0,0,0,1]),
            bridge_quota_frame(lan, [2,0,0,0,0,3]),
        ];
        for index in 0..1000 {
            let frame = &ordinary[index % ordinary.len()];
            send(&mut state, frame, 1001);
            assert_eq!(received.try_recv().unwrap(), *frame);
        }
        for frame in &ordinary {
            send(&mut state, frame, 1001);
            assert!(received.try_recv().is_err());
        }
        assert_eq!(state.bridge_counters[&bridge_key].ingress_rate_limit_rejections, 4);
        let spoof = bridge_quota_frame([2,0,0,0,0,1], [255;6]);
        send(&mut state, &spoof, 1001);
        assert_eq!(state.bridge_counters[&bridge_key].ingress_rate_limit_rejections, 4);

        state.sessions.get_mut(&client_key).unwrap().admitted = false;
        send(&mut state, &unicast, 1001);
        assert!(received.try_recv().is_err());
        assert_eq!(state.bridge_counters[&bridge_key].ingress_rate_limit_rejections, 5);
        let session = state.sessions.get_mut(&client_key).unwrap();
        session.admitted = true;
        session.admission_expires_at = Some(0);
        send(&mut state, &unicast, 1001);
        assert!(received.try_recv().is_err());
        assert_eq!(state.bridge_counters[&bridge_key].ingress_rate_limit_rejections, 6);
        let session = state.sessions.get_mut(&client_key).unwrap();
        session.admission_expires_at = None;
        session.identity = SessionIdentity::CommercialCertificate { layer: 3, local_account_id: None };
        send(&mut state, &unicast, 1001);
        assert!(received.try_recv().is_err());
        assert_eq!(state.bridge_counters[&bridge_key].ingress_rate_limit_rejections, 7);
        state.sessions.get_mut(&client_key).unwrap().identity =
            SessionIdentity::CommercialCertificate { layer: 2, local_account_id: None };
        send(&mut state, &unicast, 1001);
        assert_eq!(received.try_recv().unwrap(), unicast);
    }

    #[test]
    fn commercial_wss_is_an_explicit_additional_listener() {
        let sockets: Vec<std::net::TcpListener> = (0..2)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addresses: Vec<_> = sockets.iter().map(|socket| socket.local_addr().unwrap()).collect();
        let mut config = listeners::ListenerConfig::ssl_tls(&addresses);
        let mut server = Server::new_commercial(signed_bridge_quota_policy(None).unwrap()).unwrap();
        config.listeners[0].transport = "wss_data".into();
        assert!(server.register_commercial_listeners(config.clone(), &addresses).is_err());
        config.listeners[0].transport = "tls_tcp".into();
        config.listeners[1].transport = "wss_data".into();
        let mut conflicting = config.clone();
        conflicting.listeners[1].port = addresses[0].port();
        assert!(server.register_commercial_listeners(conflicting, &addresses).is_err());
        assert!(config.matches_commercial(&addresses, 1));
        assert!(!config.matches_commercial(&addresses, 2));
        server.register_commercial_listeners(config, &addresses).unwrap();
        let state = server.state.lock().unwrap();
        assert_eq!(state.commercial_listener_id(addresses[1].port(), "wss_data").as_deref(), Some("ssl-tls-1"));
        assert!(state.commercial_listener_id(addresses[1].port(), "tls_tcp").is_none());
        assert!(state.commercial_listener_id(addresses[0].port(), "wss_data").is_none());
    }

    #[test]
    fn commercial_queues_distinguish_saturation_from_closed_receivers() {
        let server = Server::new_commercial(signed_bridge_quota_policy(None).unwrap()).unwrap();
        let mut state = server.state.lock().unwrap();
        let bridge = ("org".into(), "hub".into(), 9);
        let client = ("org".into(), "hub".into(), 1);
        let (bridge_tx, bridge_rx) = mpsc::channel(1);
        state.bridge_senders.insert(bridge.clone(), bridge_tx);
        let (sender, client_rx) = mpsc::channel(1);
        state.sessions.insert(client.clone(), ActiveSession {
            sender, generation: [1;16], certificate_sha256: None,
            identity: SessionIdentity::CommercialCertificate { layer: 2, local_account_id: None },
            admitted: true, admission_expires_at: None, closer: None,
            transport: "tls_tcp", listener_id: "fixture".into(),
        });
        let both_directions = |state: &mut State| {
            let a = [2,0,0,0,0,1];
            let b = [2,0,0,0,0,2];
            dispatch_frame(state, AuditMode::Commercial, "org", "hub", 9, [0;16],
                bridge_quota_frame(b, a), 1, "physical_ethernet");
            dispatch_frame(state, AuditMode::Commercial, "org", "hub", 1, [1;16],
                bridge_quota_frame(a, b), 1, "tls_tcp");
        };
        both_directions(&mut state);
        assert!(state.delivery_rejections.is_empty());
        for _ in 0..31 { both_directions(&mut state); }
        for key in [&bridge, &client] {
            let counters = state.delivery_rejections[key];
            assert_eq!((counters.full, counters.closed), (31, 0));
        }
        drop(bridge_rx);
        drop(client_rx);
        for _ in 0..7 { both_directions(&mut state); }
        for key in [&bridge, &client] {
            let counters = state.delivery_rejections[key];
            assert_eq!((counters.full, counters.closed), (31, 7));
        }
        state.delivery_rejections.get_mut(&bridge).unwrap().closed = u64::MAX;
        both_directions(&mut state);
        assert_eq!(state.delivery_rejections[&bridge].closed, u64::MAX);
    }

    #[test]
    fn signed_ip_acl_filters_both_bridge_directions() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let doc = serde_json::to_vec(&serde_json::json!({"version":2,"lab_only":false,"organization_id":"org",
            "revision":1,"issued_at":10,"expires_at":100,"max_sessions":2,"queue_capacity":8,
            "revoked_subjects":[],"bindings":[{"certificate_der":[1],"organization_id":"org",
                "hub_id":"hub","port_id":1,"vlan_id":7,"source_mac":[2,0,0,0,0,1]}],
            "rules":[], "ethernet_segments":[{"hub_id":"hub","vlan_id":7,"bridge":{
                "port_id":9,"interface_id":"b9612b15-de1c-47b3-9334-fdf681f7e2d0"}}],
            "ip_access_rules":[{"hub_id":"hub","action":"allow","protocol":"icmp",
                "source":"10.0.0.0/24","destination":"10.1.0.0/24"}]})).unwrap();
        let verified = VerifiedPolicy::verify_active_candidate_readonly(&doc, signer.sign(&doc).as_ref(),
            signer.public_key().as_ref(), "org", 20, |_| Ok(())).unwrap();
        let server = Server::new_commercial(verified).unwrap();
        let mut state = server.state.lock().unwrap();
        let (client_tx, mut client_rx) = mpsc::channel(8);
        state.sessions.insert(("org".into(), "hub".into(), 1), ActiveSession {
            sender:client_tx, generation:[1;16], certificate_sha256:None,
            identity:SessionIdentity::CommercialCertificate { layer:2, local_account_id:None }, admitted:true, admission_expires_at:None,
            closer:None, transport:"tls_tcp", listener_id:"listener".into(),
        });
        let (bridge_tx, mut bridge_rx) = mpsc::channel(8);
        state.bridge_senders.insert(("org".into(), "hub".into(), 9), bridge_tx);
        let frame = |from_bridge: bool, permitted: bool| {
            let mut f = vec![0u8; 60];
            if from_bridge { f[..6].copy_from_slice(&[2,0,0,0,0,1]); f[6..12].copy_from_slice(&[2,0,0,0,0,99]); }
            else { f[..6].fill(255); f[6..12].copy_from_slice(&[2,0,0,0,0,1]); }
            f[12..14].copy_from_slice(&[8,0]); f[14] = 0x45; f[16..18].copy_from_slice(&28u16.to_be_bytes());
            f[23] = 1; f[26..30].copy_from_slice(&[if permitted {10} else {11},0,0,1]);
            f[30..34].copy_from_slice(&[10,1,0,2]);
            let mut sum = f[14..34].chunks_exact(2).fold(0u32, |s,b| s + u32::from(u16::from_be_bytes([b[0],b[1]])));
            while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
            f[24..26].copy_from_slice(&(!(sum as u16)).to_be_bytes()); f
        };
        for allowed in [false, true] {
            let packet = frame(false, allowed);
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], packet.clone(), 1, "tls_tcp");
            if allowed { assert_eq!(bridge_rx.try_recv().unwrap().bytes, packet); } else { assert!(bridge_rx.try_recv().is_err()); }
            let packet = frame(true, allowed);
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 9, [0;16], packet.clone(), 2, "physical_ethernet");
            if allowed { assert_eq!(client_rx.try_recv().unwrap(), packet); } else { assert!(client_rx.try_recv().is_err()); }
        }
    }
    #[test]
    fn signed_ethernet_segment_forwards_to_bridge_and_only_admitted_l2_peers() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[39; 32]).unwrap();
        let binding = |hub: &str, port: u32, vlan: u16| {
            serde_json::json!({"certificate_der":[port],"organization_id":"org",
                "hub_id":hub,"port_id":port,"vlan_id":vlan,"source_mac":[2,0,0,0,0,port]})
        };
        let bridge = serde_json::json!({"port_id":9,
            "interface_id":"b9612b15-de1c-47b3-9334-fdf681f7e2d0"});
        let mut policy = serde_json::json!({"version":2,"lab_only":false,"organization_id":"org",
            "revision":1,"issued_at":10,"expires_at":100,"max_sessions":8,"queue_capacity":8,
            "revoked_subjects":[],"bindings":[binding("hub",1,7), binding("hub",2,7),
                binding("hub",3,7), binding("hub",4,8), binding("other",5,7), binding("hub",6,7)],
            "rules":[], "ethernet_segments":[{"hub_id":"hub","vlan_id":7,"bridge":bridge}]});
        let verify = |document: &serde_json::Value| {
            let bytes = serde_json::to_vec(document).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(
                &bytes, signer.sign(&bytes).as_ref(), signer.public_key().as_ref(), "org", 20, |_| Ok(()),
            )
        };
        let server = Server::new_commercial(verify(&policy).unwrap()).unwrap();
        let mut state = server.state.lock().unwrap();
        let mut receivers: BTreeMap<_, _> = (1..=6).map(|port| {
            let (sender, receiver) = mpsc::channel(8);
            state.sessions.insert(("org".into(), if port == 5 { "other" } else { "hub" }.into(), port), ActiveSession {
                sender, generation: [port as u8; 16], certificate_sha256: None,
                identity: SessionIdentity::CommercialCertificate { layer: if port == 3 { 3 } else { 2 }, local_account_id: None },
                admitted: port != 6, admission_expires_at: None, closer: None, transport: "tls_tcp", listener_id: "listener".into(),
            });
            (port, receiver)
        }).collect();
        let (bridge_tx, mut bridge_rx) = mpsc::channel(8);
        state.bridge_senders.insert(("org".into(), "hub".into(), 9), bridge_tx);
        let mut frame = vec![0; 60];
        frame[..6].fill(255);
        frame[6..12].copy_from_slice(&[2,0,0,0,0,1]);
        for (time, ether_type) in [[8, 6], [8, 0], [0x86, 0xdd]].into_iter().enumerate() {
            frame[12..14].copy_from_slice(&ether_type);
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16],
                frame.clone(), time as u64, "tls_tcp");
            let queued = bridge_rx.try_recv().unwrap();
            assert_eq!(queued.bytes, frame);
            assert!(queued.source_is_admitted(&state, &("org".into(), "hub".into(), 9)));
            assert_eq!(receivers.get_mut(&2).unwrap().try_recv().unwrap(), frame);
            assert!(receivers.values_mut().all(|receiver| receiver.try_recv().is_err()));
        }
        frame[..6].copy_from_slice(&[2,0,0,0,0,1]);
        frame[6..12].copy_from_slice(&[2,0,0,0,0,99]);
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 9, [0;16],
            frame.clone(), 3, "physical_ethernet");
        assert_eq!(receivers.get_mut(&1).unwrap().try_recv().unwrap(), frame);
        assert!(receivers.values_mut().all(|receiver| receiver.try_recv().is_err()));
        assert!(bridge_rx.try_recv().is_err());
        frame[6..12].copy_from_slice(&[2,0,0,0,0,2]);
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 9, [0;16],
            frame.clone(), 4, "physical_ethernet");
        assert!(receivers.values_mut().all(|receiver| receiver.try_recv().is_err()));
        frame[..6].fill(255);
        frame[6..12].copy_from_slice(&[2,0,0,0,0,3]);
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 3, [3;16],
            frame.clone(), 5, "tls_tcp");
        let hub = state.fabric.hub("org", "org", "hub").unwrap();
        assert!(hub.fdb().iter().all(|entry| entry.port != 3));
        assert!(bridge_rx.try_recv().is_err());
        frame[6..12].copy_from_slice(&[2,0,0,0,0,1]);
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16],
            frame, 6, "tls_tcp");
        let queued = bridge_rx.try_recv().unwrap();
        state.sessions.remove(&("org".into(), "hub".into(), 1));
        assert!(!queued.source_is_admitted(&state, &("org".into(), "hub".into(), 9)));

        policy["ethernet_segments"][0]["bridge"]["port_id"] = 1.into();
        assert!(verify(&policy).is_err(), "bridge cannot reuse a signed client port");
        policy["ethernet_segments"][0]["bridge"]["port_id"] = 9.into();
        policy["rules"] = serde_json::json!([{"organization_id":"org","hub_id":"hub","from_port":1,"to_port":2}]);
        assert!(verify(&policy).is_err(), "explicit client filter must not be bypassed");
        policy["rules"] = serde_json::json!([]);
        policy["ethernet_segments"] = serde_json::json!([]);
        let legacy = Server::new_commercial(verify(&policy).unwrap()).unwrap();
        assert!(legacy.state.lock().unwrap().fabric.hub("org", "org", "hub").unwrap().port(9).is_none());
    }
    #[test]
    fn signed_physical_trunk_carries_only_its_vlans_and_preserves_access_ports() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[44; 32]).unwrap();
        let binding = |port: u8, vlan| serde_json::json!({"certificate_der":[port],"organization_id":"org",
            "hub_id":"hub","port_id":port,"vlan_id":vlan,"source_mac":[2,0,0,0,0,port]});
        let policy = serde_json::json!({"version":2,"lab_only":false,"organization_id":"org","revision":1,
            "issued_at":10,"expires_at":100,"max_sessions":8,"queue_capacity":8,"revoked_subjects":[],"rules":[],
            "bindings":[binding(1,7),binding(2,8),binding(3,9)],
            "ethernet_segments":[{"hub_id":"hub","vlan_id":7,"bridge":{"port_id":9,
                "interface_id":"b9612b15-de1c-47b3-9334-fdf681f7e2d0","trunk":{"allowed_vlans":[7,8],"native_vlan":null}}},
                {"hub_id":"hub","vlan_id":8,"bridge":null},{"hub_id":"hub","vlan_id":9,"bridge":null}]});
        let verify = |value: &serde_json::Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(&bytes, signer.sign(&bytes).as_ref(),
                signer.public_key().as_ref(), "org", 20, |_| Ok(()))
        };
        let frame = |source: u8, vlan: Option<u16>| {
            let mut bytes = vec![255; 6];
            bytes.extend_from_slice(&[2, 0, 0, 0, 0, source]);
            if let Some(vlan) = vlan {
                bytes.extend_from_slice(&[0x81, 0]);
                bytes.extend_from_slice(&vlan.to_be_bytes());
            }
            bytes.extend_from_slice(&[0x88, 0xb5]);
            bytes.resize(60 + usize::from(vlan.is_some()) * 4, 0);
            bytes
        };
        for native in [None, Some(7)] {
            let mut document = policy.clone();
            document["ethernet_segments"][0]["bridge"]["trunk"]["native_vlan"] = serde_json::json!(native);
            let server = Server::new_commercial(verify(&document).unwrap()).unwrap();
            let mut state = server.state.lock().unwrap();
            let mut clients: BTreeMap<_, _> = (1..=3).map(|port| {
                let (sender, receiver) = mpsc::channel(8);
                state.sessions.insert(("org".into(), "hub".into(), port), ActiveSession {
                    sender, generation: [port as u8; 16], certificate_sha256: None,
                    identity: SessionIdentity::CommercialCertificate { layer: 2, local_account_id: None }, admitted: true,
                    admission_expires_at: None, closer: None, transport: "tls_tcp", listener_id: "listener".into(),
                });
                (port, receiver)
            }).collect();
            let (bridge_tx, mut bridge_rx) = mpsc::channel(8);
            state.bridge_senders.insert(("org".into(), "hub".into(), 9), bridge_tx);
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 9, [0;16], frame(99, Some(8)), 1, "physical_ethernet");
            assert_eq!(clients.get_mut(&2).unwrap().try_recv().unwrap(), frame(99, None));
            assert!(clients.values_mut().all(|receiver| receiver.try_recv().is_err()));
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 9, [0;16], frame(99, None), 2, "physical_ethernet");
            if native.is_some() { assert_eq!(clients.get_mut(&1).unwrap().try_recv().unwrap(), frame(99, None)); }
            assert!(clients.values_mut().all(|receiver| receiver.try_recv().is_err()));
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 9, [0;16], frame(99, Some(9)), 3, "physical_ethernet");
            assert!(clients.values_mut().all(|receiver| receiver.try_recv().is_err()));
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], frame(1, None), 4, "tls_tcp");
            let outgoing = bridge_rx.try_recv().unwrap().bytes;
            assert_eq!(outgoing, frame(1, if native.is_some() { None } else { Some(7) }));
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 2, [2;16], frame(2, None), 5, "tls_tcp");
            assert_eq!(bridge_rx.try_recv().unwrap().bytes, frame(2, Some(8)));
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "hub", 1, [1;16], frame(1, Some(8)), 6, "tls_tcp");
            assert!(bridge_rx.try_recv().is_err());
            assert!(clients.values_mut().all(|receiver| receiver.try_recv().is_err()));
        }

        let mut invalid = policy.clone();
        invalid["ethernet_segments"][0]["bridge"]["trunk"]["allowed_vlans"] = serde_json::json!([7,8,8]);
        assert!(verify(&invalid).is_err());
        invalid["ethernet_segments"][0]["bridge"]["trunk"]["allowed_vlans"] = serde_json::json!([7,10]);
        assert!(verify(&invalid).is_err());
        invalid["ethernet_segments"][0]["bridge"]["trunk"]["allowed_vlans"] = serde_json::json!([7,8]);
        invalid["ethernet_segments"][0]["bridge"]["trunk"]["native_vlan"] = 9.into();
        assert!(verify(&invalid).is_err());
        invalid["ethernet_segments"][0]["bridge"]["trunk"]["native_vlan"] = serde_json::Value::Null;
        invalid["ethernet_segments"][1]["bridge"] = serde_json::json!({"port_id":10,"interface_id":"36d6dc63-f889-45f7-b75c-a0c17c994781"});
        assert!(verify(&invalid).is_err());
        let mut widened = policy.clone();
        widened["ethernet_segments"][0]["bridge"]["trunk"]["allowed_vlans"] = serde_json::json!([7,8,9]);
        assert!(verify(&widened).is_ok());
        let signature = signer.sign(&serde_json::to_vec(&policy).unwrap());
        assert!(VerifiedPolicy::verify_active_candidate_readonly(&serde_json::to_vec(&widened).unwrap(),
            signature.as_ref(), signer.public_key().as_ref(), "org", 20, |_| Ok(())).is_err());

        let mut secondary_only = policy.clone();
        secondary_only["bindings"] = serde_json::json!([binding(2,8),binding(3,9)]);
        let server = Server::new_commercial(verify(&secondary_only).unwrap()).unwrap();
        let state = server.state.lock().unwrap();
        assert!(state.fabric.hub("org", "org", "hub").unwrap().port(9).is_some());
        let mut no_members = policy;
        no_members["bindings"] = serde_json::json!([binding(3,9)]);
        let server = Server::new_commercial(verify(&no_members).unwrap()).unwrap();
        assert!(server.state.lock().unwrap().fabric.hub("org", "org", "hub").unwrap().port(9).is_none());
    }

    #[test]
    fn verified_binding_quota_reaches_only_its_port_and_cannot_be_tampered() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let document = |quota: Option<u32>| {
            let mut binding = serde_json::json!({"certificate_der":[1],"organization_id":"org-a",
                "hub_id":"hub","port_id":1,"vlan_id":1,"source_mac":[2,0,0,0,0,1]});
            if let Some(n) = quota {
                binding["max_unicast_frames_per_second"] = n.into();
            }
            serde_json::to_vec(&serde_json::json!({"version":2,"lab_only":false,"organization_id":"org-a",
                "revision":1,"issued_at":10,"expires_at":100,"max_sessions":2,"queue_capacity":4,
                "revoked_subjects":[],"bindings":[binding,{"certificate_der":[2],"organization_id":"org-a",
                "hub_id":"hub","port_id":2,"vlan_id":1,"source_mac":[2,0,0,0,0,2]}],"rules":[]})).unwrap()
        };
        for quota in [None, Some(1), Some(10_000), Some(65_536)] {
            let bytes = document(quota);
            let verified = VerifiedPolicy::verify_active_candidate_readonly(
                &bytes,
                key.sign(&bytes).as_ref(),
                key.public_key().as_ref(),
                "org-a",
                20,
                |_| Ok(()),
            )
            .unwrap();
            let (fabric, _) = build_fabric(verified.policy()).unwrap();
            let hub = fabric.hub("org-a", "org-a", "hub").unwrap();
            assert_eq!(hub.port(1).unwrap().max_unicast_frames_per_second, quota);
            assert_eq!(hub.port(2).unwrap().max_unicast_frames_per_second, None);
            if quota.is_none() {
                let serialized = serde_json::to_value(&verified.policy().bindings[0]).unwrap();
                assert!(serialized.get("max_unicast_frames_per_second").is_none());
            }
        }
        for quota in [0, 65_537] {
            let bytes = document(Some(quota));
            assert!(matches!(
                VerifiedPolicy::verify_active_candidate_readonly(
                    &bytes,
                    key.sign(&bytes).as_ref(),
                    key.public_key().as_ref(),
                    "org-a",
                    20,
                    |_| Ok(())
                ),
                Err(kvp_policy::Error::Invalid)
            ));
        }
        let original = document(None);
        let modified = document(Some(10_000));
        assert!(matches!(
            VerifiedPolicy::verify_active_candidate_readonly(
                &modified,
                key.sign(&original).as_ref(),
                key.public_key().as_ref(),
                "org-a",
                20,
                |_| Ok(())
            ),
            Err(kvp_policy::Error::Signature)
        ));
    }
    #[test]
    fn event_has_usable_timestamp_and_context() {
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let record = event_record(AuditMode::Lab, "frame_refused", "org-a", "hub-a", 7);
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let time = u128::from(record["timestamp_unix_ms"].as_u64().unwrap());
        assert!((before..=after).contains(&time));
        assert_eq!(record["event"], "frame_refused");
        assert_eq!(record["organization_id"], "org-a");
        assert_eq!(record["hub_id"], "hub-a");
        assert_eq!(record["port_id"], 7);
        assert_eq!(record["mode"], "LAB_ONLY");
    }
    #[test]
    fn audit_mode_comes_from_verified_policy_for_all_event_types() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let document = |lab| {
            serde_json::to_vec(&serde_json::json!({
                "version":2,"lab_only":lab,"organization_id":"org-a","revision":1,
                "issued_at":10,"expires_at":100,"max_sessions":2,"queue_capacity":4,
                "revoked_subjects":[],"bindings":[{"certificate_der":[1],"organization_id":"org-a",
                "hub_id":"hub", "port_id":1,"vlan_id":1,"source_mac":[2,0,0,0,0,1]}],"rules":[]
            }))
            .unwrap()
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        std::fs::write(&path, []).unwrap();
        let mut store =
            kvp_policy::RevisionStore::open(&path, "org-a", key.public_key().as_ref(), &[4; 32])
                .unwrap();
        let lab = document(true);
        let verified_lab = VerifiedPolicy::verify_and_commit(
            &lab,
            key.sign(&lab).as_ref(),
            key.public_key().as_ref(),
            "org-a",
            20,
            &mut store,
        )
        .unwrap();
        let active = document(false);
        let verified_active = VerifiedPolicy::verify_active_candidate_readonly(
            &active,
            key.sign(&active).as_ref(),
            key.public_key().as_ref(),
            "org-a",
            20,
            |_| Ok(()),
        )
        .unwrap();
        for (verified, expected) in [
            (&verified_lab, "LAB_ONLY"),
            (&verified_active, "ACTIVE_CANDIDATE"),
        ] {
            let mode = AuditMode::from_verified(verified);
            for name in [
                "session_open",
                "session_refused",
                "session_closed",
                "port_fdb_purged",
                "frame_refused",
                "delivery_queue_full",
            ] {
                assert_eq!(
                    event_record(mode, name, "org-a", "hub", 1)["mode"],
                    expected
                );
            }
            assert_eq!(
                frame_trace_record(
                    mode,
                    "quic_read_local",
                    "org-a",
                    "hub",
                    1,
                    [1; 16],
                    b"frame"
                )["mode"],
                expected
            );
        }
    }

    #[test]
    fn frame_trace_identifies_local_stage_without_payload() {
        let frame = b"abc";
        let record = frame_trace_record(
            AuditMode::Lab,
            "delivery_queued_local",
            "org-a",
            "hub-a",
            7,
            [0xab; 16],
            frame,
        );
        assert_eq!(
            record["sha256"],
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
        assert_eq!(record["session"], "ABABABABABABABABABABABABABABABAB");
        assert_eq!(record["bytes"], 3);
        assert_eq!(record["semantics"], "local_stage_completion");
        assert!(!record.to_string().contains("abc"));
    }
    #[test]
    fn dual_listener_addresses_require_distinct_ips() {
        let addr = |s: &str| s.parse().unwrap();
        assert!(!valid_listener_addresses(
            &[addr("127.0.0.1:1000"), addr("127.0.0.1:2000")],
            false
        ));
        assert!(valid_listener_addresses(
            &[addr("127.0.0.1:1000"), addr("127.0.0.2:1000")],
            false
        ));
        assert!(valid_listener_addresses(
            &[addr("198.18.0.1:1000"), addr("198.18.0.2:1000")],
            true
        ));
        assert!(!valid_listener_addresses(&[addr("0.0.0.0:1000")], false));
        assert!(!valid_listener_addresses(
            &[addr("127.0.0.1:1000"), addr("198.18.0.2:1000")],
            false
        ));
    }
    #[test]
    fn stale_generation_cannot_remove_reconnected_session() {
        let key = ("org".into(), "hub".into(), 1);
        let mut sessions = BTreeMap::new();
        let (old_sender, mut old_rx) = mpsc::channel(1);
        sessions.insert(
            key.clone(),
            ActiveSession {
                sender: old_sender,
                generation: [1; 16],
                certificate_sha256: Some([1; 32]),
                identity: SessionIdentity::Certificate,
                admitted: true,
                admission_expires_at: None,
                closer: None,
                transport: "quic_udp",
                listener_id: "quic-0".into(),
            },
        );
        assert!(remove_session_generation(&mut sessions, &key, [1; 16]));
        assert!(matches!(
            old_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        let (new_sender, mut new_rx) = mpsc::channel(1);
        sessions.insert(
            key.clone(),
            ActiveSession {
                sender: new_sender,
                generation: [2; 16],
                certificate_sha256: Some([2; 32]),
                identity: SessionIdentity::Certificate,
                admitted: true,
                admission_expires_at: None,
                closer: None,
                transport: "quic_udp",
                listener_id: "quic-0".into(),
            },
        );
        assert!(!remove_session_generation(&mut sessions, &key, [1; 16]));
        assert_eq!(sessions[&key].certificate_sha256, Some([2; 32]));
        assert!(matches!(
            new_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(remove_session_generation(&mut sessions, &key, [2; 16]));
        assert!(matches!(
            new_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }
}

#[cfg(test)]
#[path = "../tests/support/production_fixture.rs"]
mod production_fixture;
#[cfg(test)]
mod production_source_tests {
    use super::*;
    #[test]
    fn production_reload_fails_closed_on_unavailable_or_replaced_external_trust() {
        let f = production_fixture::Fixture::new();
        let state = f.directory.path().join("fixture-only-state");
        std::fs::write(&state, b"").unwrap();
        let (mut source, _) = PolicySource::open_production(f.files.clone(), state, &[7; 32]).unwrap();
        assert!(source.reload(None).unwrap().is_none());
        let floor = std::fs::read(&f.files.checkpoint).unwrap();
        std::fs::remove_file(&f.files.checkpoint).unwrap();
        assert!(matches!(source.reload(None), Err(kvp_policy::Error::Store)));
        std::fs::write(&f.files.checkpoint, floor).unwrap();
        std::fs::write(&f.files.trust_anchor, b"{}").unwrap();
        assert!(matches!(source.reload(None), Err(kvp_policy::Error::Store)));
    }

    #[test]
    fn startup_checkpoint_selects_exact_history_before_committing_revision() {
        let f = production_fixture::Fixture::new();
        let mut files = f.files.clone();
        let directory = f.directory.path().join("indexed");
        std::fs::create_dir(&directory).unwrap();
        let checkpoint = kvp_policy::production::read_json(&files.checkpoint, 4096).unwrap();
        let history = kvp_policy::production::publication_history_path(&directory, &checkpoint).unwrap();
        std::fs::copy(&files.history, history).unwrap();
        files.publication_directory = Some(directory);
        let state = f.directory.path().join("fixture-only-state");
        std::fs::write(&state, b"").unwrap();

        let mut foreign = checkpoint.clone();
        foreign.publication_sha256 = "9".repeat(64);
        assert!(PolicySource::open_production_guarded_at_checkpoint(
            files.clone(), state.clone(), &[7; 32], |_, _| Ok(()), Some(&foreign),
        ).is_err());
        assert!(std::fs::read(&state).unwrap().is_empty());

        let (_, verified) = PolicySource::open_production_guarded_at_checkpoint(
            files, state, &[7; 32], |_, _| Ok(()), Some(&checkpoint),
        ).unwrap();
        assert_eq!(verified.document(), f.policy);
    }
}

#[cfg(test)]
mod commercial_empty_tests {
    use super::*;

    #[test]
    fn owner_empty_policy_constructs_no_hubs_or_grants() {
        let policy: Policy = serde_json::from_value(serde_json::json!({
            "version":2,"lab_only":false,"organization_id":"owner-org","revision":1,
            "issued_at":10,"expires_at":100,"max_sessions":4,"queue_capacity":4,
            "bindings":[],"rules":[],"revoked_subjects":[]
        })).unwrap();
        let (fabric, grants) = build_fabric(&policy).unwrap();
        assert!(grants.is_empty());
        assert!(fabric.hub("owner-org", "owner-org", "unconfigured-hub").is_err());
        prepare_policy(&policy).unwrap();
    }
}
