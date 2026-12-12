//! LAB_ONLY: état réel du moteur, exposé sur loopback et borné à une organisation.
use std::{
    collections::BTreeMap,
    io,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
};

use axum::{
    extract::{DefaultBodyLimit, Query, State as AxumState},
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

use crate::{Policy, ServerError, State};

/// Jeton séparé de l'API publique ; une instance ne sert qu'une organisation.
pub struct StatusConfig {
    pub organization_id: String,
    pub token: String,
    pub port: u16,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PortStatus {
    id: u32,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery_queue: Option<DeliveryQueueStatus>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DeliveryQueueStatus {
    policy_revision: String,
    full: String,
    closed: String,
}

impl DeliveryQueueStatus {
    fn read(engine: &State, key: &crate::Key) -> Self {
        let counts = engine.delivery_rejections.get(key).copied().unwrap_or_default();
        Self {
            policy_revision: engine.policy.revision.to_string(),
            full: counts.full.to_string(),
            closed: counts.closed.to_string(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HubStatus {
    id: String,
    ports: Vec<PortStatus>,
    counters: HubCounters,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rate_limited_ingress_ports: Vec<IngressRateLimitStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IngressRateLimitStatus {
    port_id: u32,
    policy_revision: String,
    refused_frames: String,
    last_refusal_unix_ms: Option<u64>,
}

// Chaînes décimales : aucune perte de précision JavaScript pour les compteurs u64.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HubCounters {
    received: String,
    received_bytes: String,
    forwarded: String,
    forwarded_bytes: String,
    dropped: String,
    rate_limited: String,
    mac_flaps: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionStatus {
    hub_id: String,
    port_id: u32,
    state: &'static str,
    transport: &'static str,
    listener_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalPortStatus {
    hub_id: String,
    port_id: u32,
    #[serde(rename = "type")]
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    version: u16,
    mode: &'static str,
    organization: String,
    engine_state: &'static str,
    hubs: Vec<HubStatus>,
    sessions: Vec<SessionStatus>,
    local_ports: Vec<LocalPortStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bridges: Option<Vec<BridgeStatus>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeStatus {
    hub_id: String,
    port_id: u32,
    vlan_id: u16,
    interface_id: String,
    state: &'static str,
    counters: Option<BridgeCounters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trunk: Option<BridgeTrunkStatus>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeTrunkStatus {
    allowed_vlans: Vec<u16>,
    native_vlan: Option<u16>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeCounters {
    policy_revision: String,
    captured_frames: String,
    injected_frames: String,
    oversized_capture_rejections: String,
    ingress_rate_limit_rejections: String,
    delivery_queue: DeliveryQueueStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProviderStatus {
    id: &'static str,
    state: &'static str,
    l2: bool,
    l3: bool,
}

#[derive(Deserialize)]
struct StatusQuery {
    organization: String,
}

#[derive(Deserialize)]
struct EffectiveSessionsQuery {
    organization: String,
    #[serde(default)]
    include_local_account: bool,
}

struct StatusState {
    mode: &'static str,
    active: bool,
    organization_id: String,
    token: String,
    ingress_key: Option<ring::hmac::Key>,
    engine: Arc<Mutex<State>>,
    authority: Arc<dyn PlanningAuthority>,
}

pub struct StatusService {
    state: Arc<StatusState>,
    port: u16,
}

impl StatusService {
    pub(crate) fn new(
        config: StatusConfig,
        policy: Policy,
        engine: Arc<Mutex<State>>,
        active: bool,
    ) -> Result<Self, ServerError> {
        Self::new_mode(config, policy, engine, active, false)
    }
    pub(crate) fn new_mode(
        config: StatusConfig, policy: Policy, engine: Arc<Mutex<State>>, active: bool, commercial: bool,
    ) -> Result<Self, ServerError> {
        if !super::valid_id(&config.organization_id)
            || (commercial && policy.organization_id != config.organization_id)
            || (!commercial && !policy
                .bindings
                .iter()
                .any(|binding| binding.organization_id == config.organization_id))
            || !(32..=256).contains(&config.token.len())
            || !config.token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(ServerError::InvalidPolicy);
        }
        {
            let state = engine.lock().map_err(|_| ServerError::InvalidPolicy)?;
            if state.control.as_ref().is_some_and(|control| {
                control.organization != config.organization_id || control.token == config.token
            }) {
                return Err(ServerError::InvalidPolicy);
            }
        }
        Ok(Self {
            state: Arc::new(StatusState {
                mode: if commercial {
                    "COMMERCIAL"
                } else if active {
                    "ACTIVE_CANDIDATE"
                } else {
                    "LAB_ONLY"
                },
                active,
                organization_id: config.organization_id,
                token: config.token,
                ingress_key: None,
                engine,
                authority: Arc::new(crate::provider_authority::EngineAuthority::new()?),
            }),
            port: config.port,
        })
    }

    /// Enable a separate loopback credential for authenticated ingress observations.
    pub fn enable_ingress_observation(&mut self, key: &[u8]) -> Result<(), ServerError> {
        let state = Arc::get_mut(&mut self.state).ok_or(ServerError::InvalidPolicy)?;
        if state.mode != "COMMERCIAL" || state.ingress_key.is_some() ||
            !(32..=256).contains(&key.len()) || !key.iter().all(u8::is_ascii_alphanumeric) ||
            key.ct_eq(state.token.as_bytes()).unwrap_u8() == 1
        {
            return Err(ServerError::InvalidPolicy);
        }
        state.ingress_key = Some(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key));
        Ok(())
    }

    pub async fn bind(&self) -> io::Result<TcpListener> {
        TcpListener::bind((Ipv4Addr::LOCALHOST, self.port)).await
    }

    pub async fn serve(self, listener: TcpListener) -> io::Result<()> {
        self.serve_with_shutdown(listener, std::future::pending())
            .await
    }

    pub async fn serve_with_shutdown(
        self,
        listener: TcpListener,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        if !listener.local_addr()?.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "status LAB_ONLY exige loopback",
            ));
        }
        let app = Router::new()
            .route(
                "/internal/v1/listeners",
                get(listener_status).put(update_listeners),
            )
            .route("/internal/v1/status", get(status))
            .route("/internal/v1/providers", get(providers))
            .route("/internal/v1/session-targets", get(session_targets))
            .route("/internal/v1/effective-sessions", get(effective_sessions))
            .route("/internal/v1/sessions/disconnect", post(disconnect_session));
        let app = if self.state.mode == "COMMERCIAL" {
            app.route("/internal/v1/hubs", post(create_hub))
                .route("/internal/v1/hubs/delete", post(delete_hub))
                .route("/internal/v1/hub-local-policy", get(hub_local_policy))
                .route("/internal/v1/server-certificate", get(server_certificate_status))
                .route("/internal/v1/admission-observation", get(admission_observation))
                .route("/internal/v1/admission-maintenance", get(admission_maintenance).put(change_admission_maintenance))
        } else if self.state.active {
            app
        } else {
            app.route(
                "/internal/v1/provider-planning-evidence",
                get(provider_planning_evidence),
            )
            .route("/internal/v1/providers/plan", post(provider_plan))
            .route("/internal/v1/provider-authority", get(provider_authority))
            .route("/internal/v1/provider-runtime", get(provider_runtime))
            .route("/internal/v1/hubs", post(create_hub))
            .route("/internal/v1/enrollments", post(request_enrollment))
            .route("/internal/v1/enrollments/pending", get(pending_enrollment))
            .route("/internal/v1/enrollments/apply", post(confirm_enrollment))
            .route("/internal/v1/port-changes/base", get(port_change_base))
            .route("/internal/v1/port-changes", post(request_port_change))
            .route(
                "/internal/v1/port-changes/pending",
                get(pending_port_change),
            )
            .route("/internal/v1/port-changes/apply", post(confirm_port_change))
            .route("/internal/v1/hubs/delete", post(delete_hub))
            .route("/internal/v1/effective-l3", get(effective_l3))
            .route("/internal/v1/owned-resources", get(owned_resources))
        };
        let app = if self.state.ingress_key.is_some() {
            app.route("/internal/v1/ingress-observation", get(ingress_observation))
        } else {
            app
        };
        let app = app
            .layer(DefaultBodyLimit::max(16384))
            .with_state(self.state);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
    }
}

// The installed source observes resources held by this engine. A machine-wide
// snapshot is a separate prerequisite, never inferred from this local scope.
trait PlanningAuthority: Send + Sync {
    fn snapshot(
        &self,
        engine: &State,
    ) -> Option<(
        kvp_core::provider_selection::ResourceSnapshot,
        Vec<kvp_core::provider_selection::Provider>,
    )>;
    fn current_epoch(&self, engine: &State) -> Option<(String, u64)>;
    fn inventory(&self, _engine: &State) -> Option<crate::provider_authority::EngineInventory> {
        None
    }
}

impl PlanningAuthority for crate::provider_authority::EngineAuthority {
    fn snapshot(
        &self,
        _engine: &State,
    ) -> Option<(
        kvp_core::provider_selection::ResourceSnapshot,
        Vec<kvp_core::provider_selection::Provider>,
    )> {
        // The opt-in Linux namespace owner is LAB-scoped, not a machine-wide
        // authority. Signed client routes are permissions, not OS ownership.
        None
    }
    fn current_epoch(&self, engine: &State) -> Option<(String, u64)> {
        let inventory = self.inventory(engine)?;
        Some((inventory.provenance, inventory.epoch))
    }
    fn inventory(&self, engine: &State) -> Option<crate::provider_authority::EngineInventory> {
        crate::provider_authority::EngineAuthority::inventory(self, engine)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProviderPlanRequest {
    organization: String,
    hub_id: String,
    port_id: u32,
    generation: String,
    policy_revision: u64,
    policy_sha256: String,
    provider_id: String,
    protocol: kvp_policy::ProviderProtocol,
    layer: kvp_policy::ProviderLayer,
    routes: Vec<kvp_policy::ClientRoute>,
    dns: Vec<kvp_policy::ClientDns>,
    idempotency_key: String,
    reason_hash: String,
    // Serialization is used only for the durable intent fingerprint.
    // Keep transport metadata out of that pre-existing canonical format.
    #[serde(skip_serializing)]
    correlation_id: String,
}

fn valid_plan_correlation(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

async fn provider_plan(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(HeaderMap, Json<serde_json::Value>), StatusCode> {
    let mut correlation_id = None;
    let mut blocker = None;
    let result = provider_plan_inner(
        AxumState(source.clone()),
        headers,
        body,
        &mut correlation_id,
        &mut blocker,
    )
    .await;
    let status = result.as_ref().map_or_else(|code| code.as_u16(), |_| 200);
    eprintln!(
        "{}",
        serde_json::json!({"event":"provider_plan", "mode":"LAB_ONLY",
        "organization":source.organization_id, "correlation_id":correlation_id, "status":status,
        "blocker":blocker, "timestamp_unix_seconds":super::unix_now()})
    );
    result
}

async fn provider_plan_inner(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
    correlation_id: &mut Option<String>,
    blocker: &mut Option<&'static str>,
) -> Result<(HeaderMap, Json<serde_json::Value>), StatusCode> {
    use kvp_core::provider_selection::{
        self as selection, Layer, SelectionPolicy, SelectionRequest,
    };
    use kvp_policy::{ProviderLayer as L, ProviderProtocol as P};
    use kvp_protocol::v2::AccessProtocol;
    let mut engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &source.organization_id)?;
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let input: ProviderPlanRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if input.organization != source.organization_id
        || input.organization != engine.policy.organization_id
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if !valid_plan_correlation(&input.correlation_id)
        || !super::valid_id(&input.provider_id)
        || !super::valid_id(&input.hub_id)
        || input.port_id == 0
        || input.generation.len() != 32
        || !input
            .generation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || !crate::control::hex_hash(&input.policy_sha256)
        || !crate::control::hex_hash(&input.reason_hash)
        || !crate::control::valid_key(&input.idempotency_key)
        || input.routes.len() > 32
        || input.dns.len() > 16
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Only publish authenticated, parsed and validated bounded correlation text.
    *correlation_id = Some(input.correlation_id.clone());
    // Correlation is transport metadata, not intent: retries use a fresh ID.
    // Preserve the existing canonical intent (and durable replay fingerprints).
    let canonical = serde_json::to_vec(&input).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let intent = crate::control::CreateRequest {
        organization: source.organization_id.clone(),
        id: input.provider_id.clone(),
        name: kvp_policy::fingerprint(&canonical),
        reason_hash: input.reason_hash.clone(),
        key: input.idempotency_key.clone(),
    };
    let replay = engine
        .control
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .inspect_action(&intent, "provider.plan")
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    if replay {
        return Err(StatusCode::CONFLICT);
    }
    let now = super::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if input.policy_revision != engine.policy.revision
        || input.policy_sha256 != applied_policy_digest(&engine, &source.organization_id)?
    {
        return Err(StatusCode::CONFLICT);
    }
    let verified = engine
        .verified_policy
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let store = engine
        .revision_store
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let session = engine
        .sessions
        .get(&(
            source.organization_id.clone(),
            input.hub_id.clone(),
            input.port_id,
        ))
        .filter(|s| s.is_admitted_now() && s.certificate_sha256.is_some())
        .ok_or(StatusCode::FORBIDDEN)?;
    let generation: String = session
        .generation
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if generation != input.generation {
        return Err(StatusCode::FORBIDDEN);
    }
    let certificate = session
        .certificate_sha256
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let binding = verified
        .policy()
        .bindings
        .iter()
        .find(|b| {
            b.organization_id == source.organization_id
                && b.hub_id == input.hub_id
                && b.port_id == input.port_id
                && kvp_policy::fingerprint(&b.certificate_der) == certificate
        })
        .ok_or(StatusCode::FORBIDDEN)?;
    verified
        .authorize_provider(
            &kvp_policy::ProviderRequest {
                organization_id: &source.organization_id,
                certificate_der: &binding.certificate_der,
                hub_id: &input.hub_id,
                port_id: input.port_id,
                provider_id: &input.provider_id,
                protocol: input.protocol,
                layer: input.layer,
                routes: &input.routes,
                dns: &input.dns,
            },
            now,
            &store,
        )
        .map_err(|_| StatusCode::FORBIDDEN)?;
    // The real authority validates this same journal. Never recursively lock
    // RevisionStore while collecting under the engine lock.
    drop(store);
    let authority = &source.authority;
    *blocker = Some(if authority.inventory(&engine).is_some() {
        "machine_ownership_unavailable"
    } else {
        "engine_inventory_unavailable"
    });
    let (snapshot, providers) = authority
        .snapshot(&engine)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    *blocker = Some("resource_snapshot_rejected");
    let (provenance, current_epoch) = authority
        .current_epoch(&engine)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let protocol = match input.protocol {
        P::Quic => AccessProtocol::Quic,
        P::TlsTcp => AccessProtocol::TlsTcp,
        P::Wireguard => AccessProtocol::Wireguard,
        P::Openvpn => AccessProtocol::OpenVpn,
        P::Ikev2 => AccessProtocol::Ikev2,
        P::Sstp => AccessProtocol::Sstp,
    };
    let layer = match input.layer {
        L::L2 => Layer::L2,
        L::L3 => Layer::L3,
    };
    let policy = SelectionPolicy {
        organization_id: source.organization_id.clone(),
        provider_id: input.provider_id.clone(),
        protocol,
        l2: layer == Layer::L2,
        l3: layer == Layer::L3,
    };
    let request = SelectionRequest {
        organization_id: source.organization_id.clone(),
        provider_id: input.provider_id.clone(),
        protocol,
        layer,
        routes: input.routes.iter().map(|r| r.prefix.clone()).collect(),
        dns_suffixes: input.dns.iter().map(|d| d.suffix.clone()).collect(),
    };
    let current = selection::ResourceSnapshotContext {
        provenance,
        current_epoch,
        now,
    };
    let candidate = selection::plan(
        &source.organization_id,
        &policy,
        &request,
        &providers,
        &snapshot,
        &current,
    )
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    // Long-running source reads must not extend the signed policy or snapshot lifetime.
    let after = super::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if after < now
        || after >= verified.policy().expires_at
        || after >= candidate.resource_expires_at
        || authority.current_epoch(&engine)
            != Some((
                candidate.resource_provenance.clone(),
                candidate.resource_epoch,
            ))
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    // Persist the acceptance and exact request fingerprint before any 200.
    // All replays, including identical ones, are refused instead of caching a
    // candidate whose session, policy or resource epoch may have changed.
    let policy_expires_at = verified.policy().expires_at;
    let store = engine
        .revision_store
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    verified
        .check_current(after, &store)
        .map_err(|_| StatusCode::FORBIDDEN)?;
    drop(store);
    *blocker = Some("candidate_journal_unavailable");
    let control = engine
        .control
        .as_mut()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    control
        .commit_action(&intent, "provider.plan")
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    let committed_at = super::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let revision_current = {
        let store = engine
            .revision_store
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        engine
            .verified_policy
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .check_current(committed_at, &store)
            .is_ok()
    };
    if committed_at < after
        || !revision_current
        || committed_at >= policy_expires_at
        || committed_at >= candidate.resource_expires_at
        || authority.current_epoch(&engine)
            != Some((
                candidate.resource_provenance.clone(),
                candidate.resource_epoch,
            ))
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    *blocker = None;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        axum::http::header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    Ok((
        response_headers,
        Json(
            serde_json::json!({"version":1,"mode":"LAB_ONLY", "organization":source.organization_id,
        "result":"candidate", "fallback":false, "providerId":candidate.provider_id, "protocol":input.protocol,
        "layer":input.layer, "routes":input.routes, "dns":input.dns, "policyRevision":input.policy_revision,
        "policySha256":input.policy_sha256, "generation":generation, "resourceProvenance":candidate.resource_provenance,
        "resourceEpoch":candidate.resource_epoch, "resourceExpiresAt":candidate.resource_expires_at}),
        ),
    ))
}

// This endpoint intentionally has its own schema: the existing .NET evidence
// reader requires exactly ten fields and must not silently accept new authority.
async fn provider_authority(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<serde_json::Value>), StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id
        || query.organization != engine.policy.organization_id
    {
        return Err(StatusCode::FORBIDDEN);
    }
    applied_policy_digest(&engine, &query.organization)?;
    let inventory = source
        .authority
        .inventory(&engine)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    Ok((
        headers,
        Json(serde_json::json!({
            "version":1, "mode":"LAB_ONLY", "organization":query.organization,
        "source":"engine", "scope":"engine_virtual_resources",
        "coverage":"configured_resources_only", "inventory":inventory,
            "machineOwnership":"unavailable", "activation":"unavailable", "fallback":false,
            "blockers":["machine_provider_inventory_missing", "os_route_ownership_missing",
                "os_dns_ownership_missing", "atomic_resource_reservation_missing",
                "continuous_certificate_revocation_missing", "independent_revision_anchor_missing"]
        })),
    ))
}

// Distinct schema: never changes provider-authority or upgrades a plan candidate.
async fn provider_runtime(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<serde_json::Value>), StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id
        || query.organization != engine.policy.organization_id
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    Ok((
        headers,
        Json(serde_json::json!({
            "version":1, "mode":"LAB_ONLY", "organization":query.organization,
            "source":"engine", "scope":"provider_held_lifecycle", "activation":"unavailable",
            "fallback":false, "capturedAt":super::unix_now(), "runs":engine.provider_runs.values().collect::<Vec<_>>()
        })),
    ))
}

// Read-only planning evidence, under the control credential and engine lock.
// Server::new_inner and policy reload install document/signature exclusively from
// VerifiedPolicy; this handler itself does not verify the signature again.
// There is no complete OS/provider ownership snapshot, so no candidate is made.
async fn provider_planning_evidence(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id
        || query.organization != engine.policy.organization_id
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let policy_sha256 = applied_policy_digest(&engine, &query.organization)?;
    Ok(Json(serde_json::json!({
        "version":1, "mode":"LAB_ONLY", "organization":query.organization,
        "source":"engine", "policyRevision":engine.policy.revision.to_string(),
        "policyExpiresAt":engine.policy.expires_at.to_string(),
        "policySha256":policy_sha256,
        "ownershipSnapshot":"unavailable", "candidate":"unavailable", "fallback":false
    })))
}

// The caller holds the engine lock and has already authorized organization/time.
// Policy bytes and signature are installed together from VerifiedPolicy.
pub(super) fn applied_policy_digest(engine: &State, organization: &str) -> Result<String, StatusCode> {
    applied_policy_digest_with_limit(engine, organization, 131_072)
}

fn applied_policy_digest_with_limit(engine: &State, organization: &str, max_document_bytes: usize) -> Result<String, StatusCode> {
    if engine.policy.revision == 0
        || engine.policy_document.is_empty()
        || engine.policy_document.len() > max_document_bytes
        || engine.policy_signature.len() != 64
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if let Some(verified) = &engine.verified_policy {
        if verified.document() != engine.policy_document
            || verified.signature() != engine.policy_signature
            || serde_json::to_value(verified.policy())
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                != serde_json::to_value(&engine.policy)
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            || verified.policy().organization_id != organization
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        return Ok(kvp_policy::fingerprint(verified.document()));
    }
    let document: Policy = serde_json::from_slice(&engine.policy_document)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if document.organization_id != organization
        || document.revision != engine.policy.revision
        || document.issued_at != engine.policy.issued_at
        || document.expires_at != engine.policy.expires_at
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if serde_json::to_value(&document).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        != serde_json::to_value(&engine.policy).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(kvp_policy::fingerprint(&engine.policy_document))
}

// The status endpoint authenticates, checks the organization and current policy,
// and counts admitted sessions. It does not measure listener readiness.
async fn providers(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let Json(snapshot) = status(AxumState(source), Query(query), headers).await?;
    let providers = [
        ProviderStatus {
            id: "quic",
            state: "unavailable",
            l2: true,
            l3: true,
        },
        ProviderStatus {
            id: "ikev2",
            state: "unsupported",
            l2: false,
            l3: false,
        },
        ProviderStatus {
            id: "openvpn",
            state: "unsupported",
            l2: false,
            l3: false,
        },
        ProviderStatus {
            id: "sstp",
            state: "unsupported",
            l2: false,
            l3: false,
        },
        ProviderStatus {
            id: "wireguard",
            state: "unsupported",
            l2: false,
            l3: false,
        },
    ];
    Ok(Json(
        serde_json::json!({"version":1, "mode":snapshot.mode, "organization":snapshot.organization,
        "source":"engine", "fallback":false, "quicObservedSessions":snapshot.sessions.len(), "providers":providers}),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PendingQuery {
    organization: String,
    client_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortChangeQuery {
    organization: String,
    idempotency_key: String,
}

async fn port_change_base(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    use base64::Engine as _;
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    let verified = engine
        .verified_policy
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(
        serde_json::json!({"mode":"LAB_ONLY", "organization":query.organization,
        "revision":verified.policy().revision, "policySha256":kvp_policy::fingerprint(verified.document()),
        "policyDocumentBase64":base64::engine::general_purpose::STANDARD.encode(verified.document()),
        "policySignatureBase64":base64::engine::general_purpose::STANDARD.encode(verified.signature())}),
    ))
}

async fn pending_port_change(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<PortChangeQuery>,
    headers: HeaderMap,
) -> Result<Json<crate::enrollment::PortChangeRequest>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let control = authorize_control(&engine, &headers, &query.organization)?;
    if !crate::control::valid_key(&query.idempotency_key) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(
        control
            .port_changes
            .get(&query.idempotency_key)
            .ok_or(StatusCode::NOT_FOUND)?
            .clone(),
    ))
}

fn port_change_body(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<crate::enrollment::PortChangeRequest, StatusCode> {
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let request: crate::enrollment::PortChangeRequest =
        serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    request.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(request)
}

async fn request_port_change(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), StatusCode> {
    let mut engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &source.organization_id)?;
    let request = port_change_body(&headers, &body)?;
    if request.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let replay = engine
        .control
        .as_ref()
        .unwrap()
        .inspect_port_change(&request)
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    if !replay {
        let policy = engine
            .verified_policy
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let now = super::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        request
            .propose(policy, now, policy.policy().expires_at)
            .map_err(|e| match e {
                kvp_policy::Error::Denied => StatusCode::FORBIDDEN,
                kvp_policy::Error::Replay => StatusCode::CONFLICT,
                kvp_policy::Error::Time => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_REQUEST,
            })?;
        engine
            .control
            .as_mut()
            .unwrap()
            .commit_port_change(&request)
            .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    }
    Ok((
        if replay {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(serde_json::json!({
        "mode":"LAB_ONLY", "organization":request.organization, "idempotencyKey":request.idempotency_key,
        "state":"requested", "revision":request.base_revision })),
    ))
}

async fn confirm_port_change(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &source.organization_id)?;
    let request = port_change_body(&headers, &body)?;
    if request.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    if !engine
        .control
        .as_ref()
        .unwrap()
        .inspect_port_change(&request)
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?
    {
        return Err(StatusCode::CONFLICT);
    }
    let verified = engine
        .verified_policy
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !request.matches_applied(verified) {
        return Err(StatusCode::CONFLICT);
    }
    if matches!(
        request.change,
        crate::enrollment::PortChange::RevokeCertificate
    ) && engine.sessions.values().any(|s| {
        s.certificate_sha256.is_some_and(|hash| {
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
                == request.certificate_thumbprint
        })
    }) {
        return Err(StatusCode::CONFLICT);
    }
    Ok(Json(
        serde_json::json!({"mode":"LAB_ONLY", "organization":request.organization,
        "idempotencyKey":request.idempotency_key, "state":"applied", "revision":verified.policy().revision,
        "policySha256":kvp_policy::fingerprint(verified.document())}),
    ))
}

async fn pending_enrollment(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<PendingQuery>,
    headers: HeaderMap,
) -> Result<Json<crate::enrollment::EnrollmentRequest>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let control = authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let entry = control
        .enrollments
        .get(&query.client_id)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(entry.request.clone()))
}

// Confirmation only: PolicySource is the single verifier and publisher. This
// handler never creates grants or mutates the switch itself.
async fn confirm_enrollment(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &source.organization_id)?;
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let request: crate::enrollment::EnrollmentRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let (cert, mac) = request
        .certificate_and_mac()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let record = engine
        .control
        .as_ref()
        .unwrap()
        .inspect_enrollment(&request)
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?
        .ok_or(StatusCode::CONFLICT)?;
    let p = &engine.policy;
    if p.revision <= record.revision
        || !p.bindings.iter().any(|b| {
            b.organization_id == request.organization
                && b.hub_id == request.hub_id
                && b.port_id == request.port_id
                && b.vlan_id == request.vlan_id
                && b.source_mac == mac
                && b.certificate_der == cert
        })
        || p.revoked_subjects.contains(&request.certificate_thumbprint)
    {
        return Err(StatusCode::CONFLICT);
    }
    let expected: std::collections::BTreeSet<_> = request
        .acl
        .iter()
        .map(|r| (r.from_port, r.to_port))
        .collect();
    let actual: std::collections::BTreeSet<_> = p
        .rules
        .iter()
        .filter(|r| {
            r.organization_id == request.organization
                && r.hub_id == request.hub_id
                && (r.from_port == request.port_id || r.to_port == request.port_id)
        })
        .map(|r| (r.from_port, r.to_port))
        .collect();
    if actual != expected {
        return Err(StatusCode::CONFLICT);
    }
    Ok(Json(
        serde_json::json!({"mode":"LAB_ONLY", "organization":request.organization,
        "clientId":request.client_id, "state":"applied", "revision":p.revision}),
    ))
}

async fn request_enrollment(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), StatusCode> {
    let mut engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &source.organization_id)?;
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let request: crate::enrollment::EnrollmentRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let (cert, mac) = request
        .certificate_and_mac()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let control = engine
        .control
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let replay = control
        .inspect_enrollment(&request)
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?
        .map(|record| record.revision);
    let revision = if let Some(revision) = replay {
        revision
    } else {
        if control.enrollments.values().any(|entry| {
            let other = &entry.request;
            (other.hub_id == request.hub_id
                && (other.port_id == request.port_id || other.mac == request.mac))
                || other.certificate_thumbprint == request.certificate_thumbprint
        }) {
            return Err(StatusCode::CONFLICT);
        }
        let policy = &engine.policy;
        let bindings: Vec<_> = policy
            .bindings
            .iter()
            .filter(|b| b.hub_id == request.hub_id)
            .collect();
        if (bindings.is_empty()
            && (!control.hubs.contains(&request.hub_id) || !request.acl.is_empty()))
            || (!bindings.is_empty() && request.acl.is_empty())
            || bindings.iter().any(|b| b.vlan_id != request.vlan_id)
            || bindings.iter().any(|b| {
                b.port_id == request.port_id || b.source_mac == mac || b.certificate_der == cert
            })
            || policy
                .revoked_subjects
                .contains(&request.certificate_thumbprint)
            || policy.router.as_ref().is_some_and(|r| {
                r.interfaces.iter().any(|i| {
                    i.hub_id == request.hub_id
                        && (i.port_id == request.port_id
                            || (i.vlan_id == request.vlan_id && i.mac == mac))
                })
            })
        {
            return Err(StatusCode::CONFLICT);
        }
        let mut pairs = std::collections::BTreeSet::new();
        for rule in &request.acl {
            let other = if rule.from_port == request.port_id {
                rule.to_port
            } else if rule.to_port == request.port_id {
                rule.from_port
            } else {
                return Err(StatusCode::BAD_REQUEST);
            };
            if other == request.port_id
                || !bindings.iter().any(|b| b.port_id == other)
                || !pairs.insert((rule.from_port, rule.to_port))
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        let revision = policy.revision;
        if revision == 0 {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        engine
            .control
            .as_mut()
            .unwrap()
            .commit_enrollment(&request, revision)
            .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
        revision
    };
    Ok((
        if replay.is_some() {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(serde_json::json!({
            "mode":"LAB_ONLY", "organization":request.organization, "clientId":request.client_id,
            "state":"requested", "revision":revision
        })),
    ))
}

fn listener_read_authorized(
    source: &StatusState,
    query: &StatusQuery,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.strip_prefix("Bearer "))
        .unwrap_or("");
    if token.as_bytes().ct_eq(source.token.as_bytes()).unwrap_u8() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn server_certificate_status(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    use std::sync::atomic::Ordering;
    listener_read_authorized(&source, &query, &headers)?;
    let engine = source.engine.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let now = super::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let certificate = engine.commercial_listener.as_ref()
        .filter(|entry| entry.live.load(Ordering::Acquire) && entry.admission_loop.load(Ordering::Acquire))
        .and_then(|entry| entry.certificate_sha256.as_deref())
        .filter(|_| engine.policy.issued_at <= now && now < engine.policy.expires_at)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(serde_json::json!({
        "version": 1, "mode": source.mode, "organization": source.organization_id,
        "certificateSha256": certificate
    })))
}

// These are local engine observations for a future HA readiness decision.
// In particular, an active loop does not prove a client grant or end-to-end traffic.
async fn admission_observation(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    listener_read_authorized(&source, &query, &headers)?;
    Ok(Json(read_admission_observation(&source)?.0))
}

fn read_admission_observation(source: &StatusState) -> Result<(serde_json::Value, Option<std::net::SocketAddr>), StatusCode> {
    use std::sync::atomic::Ordering;
    let engine = source.engine.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let now = super::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let verified = engine.verified_policy.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let listener = engine.commercial_listener.as_ref();
    let listener_bound = listener.is_some_and(|value| value.live.load(Ordering::Acquire));
    let admission_loop_running = listener_bound
        && listener.is_some_and(|value| value.admission_loop.load(Ordering::Acquire))
        && engine.commercial_admission_epoch().is_some();
    let policy = verified.policy();
    let address = listener.filter(|_| listener_bound)
        .and_then(|value| value.config.listeners.first())
        .map(|spec| std::net::SocketAddr::new(spec.bind, spec.port));
    Ok((serde_json::json!({
        "version": 1,
        "mode": "COMMERCIAL",
        "organization": source.organization_id,
        "observedAtUnix": now.to_string(),
        "listenerBound": listener_bound,
        "admissionLoopRunning": admission_loop_running,
        "policyTimeValid": policy.issued_at <= now && now < policy.expires_at,
        "policyExpiresAtUnix": policy.expires_at.to_string(),
        "policyRevision": policy.revision.to_string(),
        "policySha256": kvp_policy::fingerprint(verified.document()),
        "controlHealthy": engine.control.as_ref().is_some_and(|control| control.healthy())
    }), address))
}

fn maintenance_listener_running(engine: &State) -> bool {
    use std::sync::atomic::Ordering;
    engine.commercial_listener.as_ref().is_some_and(|listener|
        listener.live.load(Ordering::Acquire) && listener.admission_loop.load(Ordering::Acquire))
}

fn maintenance_snapshot(source: &StatusState, engine: &State, control: &crate::control::ControlStore) -> Json<serde_json::Value> {
    let mut active = 0;
    let mut pending = 0;
    for session in engine.sessions.values().filter(|session|
        matches!(&session.identity, crate::SessionIdentity::Directory { .. } | crate::SessionIdentity::CommercialCertificate { .. }))
    {
        if session.admitted { active += 1; } else { pending += 1; }
    }
    Json(serde_json::json!({
        "version": 1, "mode": source.mode, "organization": source.organization_id,
        "revision": control.admission_revision(), "admission": control.admission_mode(),
        "activeSessions": active, "pendingSessions": pending
    }))
}

async fn admission_maintenance(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source.engine.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let control = authorize_control(&engine, &headers, &query.organization)?;
    if !maintenance_listener_running(&engine) { return Err(StatusCode::SERVICE_UNAVAILABLE); }
    Ok(maintenance_snapshot(&source, &engine, control))
}

async fn change_admission_maintenance(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
    Json(request): Json<crate::control::AdmissionMaintenanceRequest>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let mut engine = source.engine.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if !maintenance_listener_running(&engine) { return Err(StatusCode::SERVICE_UNAVAILABLE); }
    if !request.valid_options() { return Err(StatusCode::BAD_REQUEST); }
    if let Some(expected) = &request.expected_policy {
        let now = crate::unix_now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if engine.policy.revision != expected.revision || now < engine.policy.issued_at || now >= engine.policy.expires_at ||
            kvp_policy::fingerprint(&engine.policy_document) != expected.sha256 {
            return Err(StatusCode::CONFLICT);
        }
    }
    let control = engine.control.as_mut().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    control.change_admission(&request)
        .map_err(|code| StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    if request.disconnect_existing {
        let keys: Vec<_> = engine.sessions.iter()
            .filter(|(_, session)| matches!(&session.identity, crate::SessionIdentity::Directory { .. } | crate::SessionIdentity::CommercialCertificate { .. }))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            // Dropping the session closes its transport while the engine lock is held.
            engine.sessions.remove(&key);
            if let Ok(hub) = engine.fabric.hub_mut(&key.0, &key.0, &key.1) {
                let purged = hub.forget_port(key.2).unwrap_or(0);
                eprintln!("{}", serde_json::json!({"event":"admin_session_disconnected", "organization_id":key.0, "hub_id":key.1, "port_id":key.2, "entries":purged, "mode":source.mode}));
            }
        }
    }
    let control = engine.control.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(maintenance_snapshot(&source, &engine, control))
}

fn ingress_header(headers: &HeaderMap, name: &'static str) -> Result<[u8; 32], StatusCode> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().ok_or(StatusCode::UNAUTHORIZED)?;
    if values.next().is_some() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let bytes = value.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut decoded = [0; 32];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let digit = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => b - b'A' + 10,
        };
        decoded[index] = (digit(pair[0]) << 4) | digit(pair[1]);
    }
    Ok(decoded)
}

async fn ingress_observation(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<impl axum::response::IntoResponse, StatusCode> {
    let nonce = ingress_header(&headers, "x-kvp-ingress-nonce")?;
    let proof = ingress_header(&headers, "x-kvp-ingress-proof")?;
    let key = source.ingress_key.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    let mut request = ring::hmac::Context::with_key(key);
    request.update(b"KVP ingress request v1\0");
    request.update(&nonce);
    request.update(query.organization.as_bytes());
    if request.sign().as_ref().ct_eq(&proof).unwrap_u8() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let (mut observation, address) = read_admission_observation(&source)?;
    observation["backendAddress"] = address.map(|value| value.ip().to_string()).into();
    observation["backendPort"] = address.map(|value| value.port()).into();
    let body = serde_json::to_vec(&observation).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut response = ring::hmac::Context::with_key(key);
    response.update(b"KVP ingress response v1\0");
    response.update(&nonce);
    response.update(&body);
    let proof: String = response.sign().as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
    let mut response_headers = HeaderMap::new();
    response_headers.insert(axum::http::header::CONTENT_TYPE, "application/json".parse().unwrap());
    response_headers.insert(axum::http::header::CACHE_CONTROL, "no-store".parse().unwrap());
    response_headers.insert("x-kvp-ingress-proof", proof.parse().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?);
    Ok((response_headers, body))
}

async fn listener_status(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    listener_read_authorized(&source, &query, &headers)?;
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if super::unix_now()
        .is_none_or(|now| now < engine.policy.issued_at || now >= engine.policy.expires_at)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if let Some(entry) = &engine.commercial_listener {
        if entry.config.listeners.len() > 1 {
            let listening = entry.live.load(std::sync::atomic::Ordering::Acquire);
            let draining = engine.control.as_ref().is_some_and(|control| control.admission_mode() == crate::control::AdmissionMode::Draining);
            let listeners: Vec<_> = entry.config.listeners.iter().enumerate().map(|(index, spec)| serde_json::json!({
                "id":spec.id,"instance_id":if index == 0 { "commercial-tls" } else { spec.id.as_str() },"type":spec.transport,"bind":spec.bind,"port":spec.port,
                "state":if !listening {"stopped"} else if draining {"draining"} else {"listening"},"last_error":null,
                "active_sessions":null,"frames_sent":null,"frames_received":null,"bytes_sent":null,"bytes_received":null,
                "metrics_unavailable":["active_sessions","frames_sent","frames_received","bytes_sent","bytes_received","connections_accepted","admissions_rejected","connections_dropped"]
            })).collect();
            return Ok(Json(serde_json::json!({"version":1,"mode":source.mode,"organization_id":source.organization_id,
                "revision":entry.config.revision,"configuration":entry.config,"last_attempts":[],"audit_error":null,"listeners":listeners,
                "hot_add_available":entry.append.is_some()})));
        }
        let spec = &entry.config.listeners[0];
        let counts = entry.metrics.snapshot();
        let active = engine.sessions.values().filter(|x| x.is_admitted_now() && x.listener_id == "commercial-tls" && x.transport == "tls_tcp").count();
        let listening = entry.live.load(std::sync::atomic::Ordering::Acquire);
        let draining = engine.control.as_ref().is_some_and(|control| control.admission_mode() == crate::control::AdmissionMode::Draining);
        return Ok(Json(serde_json::json!({"version":1,"mode":source.mode,"organization_id":source.organization_id,
            "revision":entry.config.revision,"configuration":entry.config,"last_attempts":[],"audit_error":null,
            "hot_add_available":entry.append.is_some(),
            "listeners":[{"id":spec.id,"instance_id":"commercial-tls","type":spec.transport,"bind":spec.bind,"port":spec.port,
                "state":if !listening {"stopped"} else if draining {"draining"} else {"listening"},"last_error":null,"active_sessions":active,
                "metrics_unavailable":["connections_accepted","admissions_rejected","connections_dropped"],
                "frames_sent":counts[0],"frames_received":counts[1],"bytes_sent":counts[2],"bytes_received":counts[3]}]})));
    }
    let controller = engine
        .listeners
        .as_ref()
        .ok_or(StatusCode::NOT_IMPLEMENTED)?;
    let runtime = controller.runtime();
    let listeners:Vec<_>=runtime.live.iter().map(|x|(x,"listening")).chain(runtime.draining.iter().map(|x|(x,"draining"))).map(|(entry,state)|{
        let counts=entry.metrics.snapshot();
        let active=engine.sessions.values().filter(|x|x.is_admitted_now()&&x.listener_id==entry.instance_id&&x.transport==entry.spec.transport).count();
        serde_json::json!({"id":entry.spec.id,"instance_id":entry.instance_id,"type":entry.spec.transport,"bind":entry.spec.bind,"port":entry.spec.port,"state":state,"last_error":null,"active_sessions":active,"frames_sent":counts[0],"frames_received":counts[1],"bytes_sent":counts[2],"bytes_received":counts[3]})
    }).chain(runtime.config.listeners.iter().filter(|x|!x.enabled).map(|x|serde_json::json!({"id":x.id,"instance_id":format!("disabled-{}",x.id),"type":x.transport,"bind":x.bind,"port":x.port,"state":"disabled","last_error":null,"active_sessions":0,"frames_sent":0,"frames_received":0,"bytes_sent":0,"bytes_received":0}))).collect();
    Ok(Json(
        serde_json::json!({"version":1,"mode":source.mode,"organization_id":source.organization_id,"revision":runtime.config.revision,"listeners":listeners,"configuration":runtime.config,"last_attempts":runtime.attempts,"audit_error":runtime.audit_error}),
    ))
}
async fn update_listeners(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
    Json(config): Json<crate::listeners::ListenerConfig>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let controller = {
        let mut engine = source.engine.lock().map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error":"engine_unavailable"})),
            )
        })?;
        authorize_control(&engine, &headers, &query.organization).map_err(|code| {
            (
                code,
                Json(serde_json::json!({"error":"authorization_denied"})),
            )
        })?;
        if query.organization != source.organization_id {
            return Err((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({"error":"organization_denied"})),
            ));
        }
        if let Some(entry) = engine.commercial_listener.as_mut().filter(|entry| entry.append.is_some()) {
            use std::sync::atomic::Ordering;
            if !entry.live.load(Ordering::Acquire) || !entry.admission_loop.load(Ordering::Acquire) {
                return Err((StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({"error":"listener_engine_unavailable"}))));
            }
            let append = entry.append.as_ref().expect("checked commercial append support");
            append.apply(&entry.config, &config).map_err(|error| {
                (StatusCode::CONFLICT, Json(serde_json::json!({"error":error})))
            })?;
            entry.config = config;
            return Ok(Json(serde_json::json!({"version":1,"mode":source.mode,"organization_id":source.organization_id,
                "revision":entry.config.revision,"configuration":entry.config})));
        }
        engine.listeners.clone().ok_or((
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({"error":"listeners_not_configured"})),
        ))?
    };
    let runtime = controller.apply(config).await.map_err(|error| {
        (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error":"listener_configuration_rejected","detail":error})),
        )
    })?;
    Ok(Json(
        serde_json::json!({"version":1,"mode":source.mode,"organization_id":source.organization_id,"revision":runtime.config.revision,"configuration":runtime.config}),
    ))
}

async fn status(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<Snapshot>, StatusCode> {
    let candidate = headers
        .get(AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.strip_prefix("Bearer "))
        .unwrap_or("");
    if candidate
        .as_bytes()
        .ct_eq(source.token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if engine
        .control
        .as_ref()
        .is_some_and(|control| !control.healthy())
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if super::unix_now()
        .is_none_or(|now| now < engine.policy.issued_at || now >= engine.policy.expires_at)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut hubs: BTreeMap<String, Vec<PortStatus>> = BTreeMap::new();
    let mut add_port = |organization: &str, hub: &str, id: u32| {
        if organization != source.organization_id {
            return;
        }
        let key = (organization.to_owned(), hub.to_owned(), id);
        let connected = engine.sessions.get(&key).is_some_and(|session| session.is_admitted_now());
        let delivery_queue = (source.mode == "COMMERCIAL").then(|| DeliveryQueueStatus::read(&engine, &key));
        hubs.entry(key.1).or_default().push(PortStatus {
            id,
            delivery_queue,
            state: if connected { "connected" } else { "disconnected" },
        });
    };
    for binding in &engine.policy.bindings {
        add_port(&binding.organization_id, &binding.hub_id, binding.port_id);
    }
    if source.mode == "COMMERCIAL" {
        if let Some(policy) = &engine.verified_policy {
            for binding in policy.subject_bindings() {
                add_port(&binding.organization_id, &binding.hub_id, binding.port_id);
            }
        }
    }
    if let Some(control) = &engine.control {
        if control.organization == source.organization_id {
            for id in &control.hubs {
                hubs.entry(id.clone()).or_default();
            }
        }
    }
    let hubs = hubs
        .into_iter()
        .map(|(id, mut ports)| {
            ports.sort_by_key(|port| port.id);
            let stats = engine
                .fabric
                .hub(&source.organization_id, &source.organization_id, &id)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                .stats();
            let counters = HubCounters {
                received: stats.received.to_string(),
                received_bytes: stats.received_bytes.to_string(),
                forwarded: stats.forwarded.to_string(),
                forwarded_bytes: stats.forwarded_bytes.to_string(),
                dropped: stats.dropped.to_string(),
                rate_limited: stats.rate_limited.to_string(),
                mac_flaps: stats.mac_flaps.to_string(),
            };
            let rate_limited_ingress_ports = engine.rate_limit_audit
                .ports_for(engine.policy.revision, &source.organization_id, &id)
                .map(|(port_id, count)| IngressRateLimitStatus {
                    port_id,
                    policy_revision: engine.policy.revision.to_string(),
                    refused_frames: count.refused.to_string(),
                    last_refusal_unix_ms: count.last_unix_ms,
                })
                .collect();
            Ok(HubStatus {
                id,
                ports,
                counters,
                rate_limited_ingress_ports,
            })
        })
        .collect::<Result<Vec<_>, StatusCode>>()?;
    let sessions = engine
        .sessions
        .iter()
        .filter(|((organization, _, _), session)| {
            organization == &source.organization_id
                && session.is_admitted_now()
                && session.transport != "local_wintun"
        })
        .map(|((_, hub_id, port_id), session)| SessionStatus {
            hub_id: hub_id.clone(),
            port_id: *port_id,
            state: if matches!(&session.identity, crate::SessionIdentity::Directory { .. } | crate::SessionIdentity::CommercialCertificate { .. }) { "admitted" } else { "connected" },
            transport: session.transport,
            listener_id: session.listener_id.clone(),
        })
        .collect();
    let local_ports = engine
        .sessions
        .iter()
        .filter(|((organization, _, _), session)| {
            organization == &source.organization_id
                && session.is_admitted_now()
                && session.transport == "local_wintun"
        })
        .map(|((_, hub_id, port_id), _)| LocalPortStatus {
            hub_id: hub_id.clone(),
            port_id: *port_id,
            kind: "local_wintun",
        })
        .collect();
    let bridges = (source.mode == "COMMERCIAL").then(|| {
        engine.policy.ethernet_segments.iter().filter_map(|segment| {
            let bridge = segment.bridge.as_ref()?;
            let key = (source.organization_id.clone(), segment.hub_id.clone(), bridge.port_id);
            let opened = engine.commercial_listener.as_ref().is_some_and(|listener|
                listener.live.load(std::sync::atomic::Ordering::Acquire))
                && engine.bridge_senders.get(&key).is_some_and(|sender| !sender.is_closed());
            let port = crate::ethernet_bridge::fabric_port(&engine, &key);
            let counters = port.and_then(|_| engine.bridge_counters.get(&key)).map(|counters| BridgeCounters {
                policy_revision: engine.policy.revision.to_string(),
                captured_frames: counters.captured_frames.to_string(),
                injected_frames: counters.injected_frames.to_string(),
                oversized_capture_rejections: counters.oversized_capture_rejections.to_string(),
                ingress_rate_limit_rejections: counters.ingress_rate_limit_rejections.to_string(),
                delivery_queue: DeliveryQueueStatus::read(&engine, &key),
            });
            Some(BridgeStatus {
                hub_id: key.1, port_id: key.2, vlan_id: segment.vlan_id, interface_id: bridge.interface_id.clone(),
                state: match port {
                    None => "idle",
                    Some(_) if !opened => "unavailable",
                    Some(port) if !port.enabled => "blocked",
                    Some(_) => "open",
                },
                counters,
                trunk: bridge.trunk.as_ref().map(|trunk| BridgeTrunkStatus {
                    allowed_vlans: trunk.allowed_vlans.clone(), native_vlan: trunk.native_vlan,
                }),
            })
        }).collect()
    });
    Ok(Json(Snapshot {
        version: 2,
        mode: source.mode,
        organization: source.organization_id.clone(),
        engine_state: "available",
        hubs,
        sessions,
        local_ports,
        bridges,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EffectiveL3Query {
    organization: String,
    hub_id: String,
    port_id: u32,
    certificate_sha256: String,
    revision: String,
    generation: String,
}

// A policy grant is not OS ownership. The server has no complete snapshot of
// routes/DNS owned by clients or other local providers, so this endpoint never
// exposes an empty list as evidence of absence and never returns a candidate.
async fn owned_resources(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<EffectiveL3Query>,
    headers: HeaderMap,
) -> Result<(HeaderMap, Json<serde_json::Value>), StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id
        || query.organization != engine.policy.organization_id
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let digest = applied_policy_digest(&engine, &query.organization)?;
    let session = engine
        .sessions
        .get(&(
            query.organization.clone(),
            query.hub_id.clone(),
            query.port_id,
        ))
        .filter(|session| session.is_admitted_now() && session.certificate_sha256.is_some())
        .ok_or(StatusCode::FORBIDDEN)?;
    let certificate = session
        .certificate_sha256
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let generation = session
        .generation
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if query.certificate_sha256 != certificate
        || query.generation != generation
        || query.revision != engine.policy.revision.to_string()
        || engine.policy.revoked_subjects.contains(&certificate)
        || !engine.policy.bindings.iter().any(|binding| {
            binding.organization_id == query.organization
                && binding.hub_id == query.hub_id
                && binding.port_id == query.port_id
                && kvp_policy::fingerprint(&binding.certificate_der) == certificate
        })
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if super::unix_now()
        .is_none_or(|now| now < engine.policy.issued_at || now >= engine.policy.expires_at)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        axum::http::header::CACHE_CONTROL,
        "no-store".parse().expect("static header"),
    );
    Ok((
        response_headers,
        Json(serde_json::json!({
            "version":1, "mode":"LAB_ONLY", "organization":query.organization,
            "hubId":query.hub_id, "portId":query.port_id, "generation":generation,
            "policyRevision":engine.policy.revision.to_string(), "policySha256":digest,
            "policyExpiresAt":engine.policy.expires_at.to_string(),
            "availability":"unavailable", "reason":"ownership_not_observable"
        })),
    ))
}

async fn effective_l3(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<EffectiveL3Query>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    use base64::Engine as _;
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let session = engine
        .sessions
        .get(&(
            query.organization.clone(),
            query.hub_id.clone(),
            query.port_id,
        ))
        .filter(|s| s.is_admitted_now() && s.certificate_sha256.is_some())
        .ok_or(StatusCode::FORBIDDEN)?;
    let certificate = session
        .certificate_sha256
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let generation = session
        .generation
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if query.certificate_sha256 != certificate
        || query.generation != generation
        || query.revision != engine.policy.revision.to_string()
        || engine.policy_document.is_empty()
        || engine.policy_signature.is_empty()
        || engine.policy.revoked_subjects.contains(&certificate)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let grant = engine
        .policy
        .router
        .as_ref()
        .and_then(|r| {
            r.client_networks.iter().find(|g| {
                g.hub_id == query.hub_id
                    && g.port_id == query.port_id
                    && g.certificate_sha256 == certificate
            })
        })
        .ok_or(StatusCode::FORBIDDEN)?;
    Ok(Json(serde_json::json!({
        "mode":"LAB_ONLY", "organization":query.organization, "hubId":query.hub_id,
        "portId":query.port_id, "certificateSha256":certificate,
        "revision":engine.policy.revision.to_string(), "generation":generation,
        "policySha256":kvp_policy::fingerprint(&engine.policy_document),
        "policyDocumentBase64":base64::engine::general_purpose::STANDARD.encode(&engine.policy_document),
        "policySignatureBase64":base64::engine::general_purpose::STANDARD.encode(&engine.policy_signature),
        "routes":grant.routes, "dns":grant.dns
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HubLocalPolicyQuery {
    organization: String,
    hub: Option<String>,
}

async fn hub_local_policy(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<HubLocalPolicyQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source.engine.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if source.mode != "COMMERCIAL" || query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    if query.hub.as_ref().is_some_and(|hub| hub.is_empty() || hub.len() > 64 ||
        !hub.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let verified = engine.verified_policy.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let policy_sha256 = applied_policy_digest_with_limit(&engine, &query.organization, 1_048_576)?;
    let mut grants = Vec::new();
    for binding in verified.subject_bindings().iter().filter(|binding|
        binding.organization_id == query.organization && Some(binding.hub_id.as_str()) == query.hub.as_deref() &&
        binding.subject_sid.starts_with("local:") && binding.signed_certificate.as_ref().is_none_or(|identity|
            engine.certificate_authority_sha256.as_deref() == Some(identity.authority_sha256.as_str()) &&
            engine.commercial_listener.as_ref().is_some_and(|listener|
                listener.live.load(std::sync::atomic::Ordering::Acquire))))
    {
        let hash = kvp_policy::subject_hash(&query.organization, &binding.subject_sid)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let hash: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        if engine.policy.revoked_subjects.contains(&hash) {
            continue;
        }
        grants.push(serde_json::json!({
            "subjectId": binding.subject_sid,
            "allowedModes": binding.allowed_modes,
        }));
    }
    Ok(Json(serde_json::json!({
        "version": 1,
        "mode": "COMMERCIAL",
        "source": "engine",
        "organization": query.organization,
        "hub": query.hub,
        "policyRevision": engine.policy.revision.to_string(),
        "policySha256": policy_sha256,
        "grants": grants,
    })))
}

async fn effective_sessions(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<EffectiveSessionsQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let sessions: Vec<_> = engine.sessions.iter()
        .filter(|(key, session)| {
            key.0 == query.organization
                && session.is_admitted_now()
                && (source.mode == "COMMERCIAL" || matches!(&session.identity, crate::SessionIdentity::Certificate))
                && match &session.identity {
                    crate::SessionIdentity::Certificate | crate::SessionIdentity::CommercialCertificate { .. } => {
                        let certificate_current = session.certificate_sha256.is_some_and(|hash| {
                            let hash = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
                            !engine.policy.revoked_subjects.contains(&hash)
                        });
                        certificate_current && match &session.identity {
                            crate::SessionIdentity::CommercialCertificate { local_account_id: Some(account), .. } =>
                                kvp_policy::subject_hash(&key.0, account).is_ok_and(|hash| {
                                    let hash = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
                                    !engine.policy.revoked_subjects.contains(&hash)
                                }),
                            _ => true,
                        }
                    },
                    crate::SessionIdentity::Directory { subject_hash, .. } => {
                        let hash = subject_hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
                        !engine.policy.revoked_subjects.contains(&hash)
                    },
                    #[cfg(any(test, feature = "lab-tools"))]
                    crate::SessionIdentity::Local => false,
                }
        })
        .map(|(key, session)| {
            if source.mode != "COMMERCIAL" {
                return serde_json::json!({
                    "hubId": key.1,
                    "portId": key.2,
                    "generation": session.generation.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    "certificateThumbprint": session.certificate_sha256.map(|hash| hash.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    "state": "connected"
                });
            }
            let mut result = serde_json::json!({
            "hubId": key.1,
            "portId": key.2,
            "generation": session.generation.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "certificateThumbprint": session.certificate_sha256.map(|hash| hash.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            "identity_type": match &session.identity { crate::SessionIdentity::Directory { .. } => "directory", _ => "certificate" },
            "directory_subject_id": match &session.identity { crate::SessionIdentity::Directory { sid, .. } => Some(sid.as_str()), _ => None },
            "certificate_sha256": session.certificate_sha256.map(|hash| hash.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            "layer": match &session.identity { crate::SessionIdentity::Directory { layer: 2, .. } | crate::SessionIdentity::CommercialCertificate { layer: 2, .. } => Some("L2"), crate::SessionIdentity::Directory { layer: 3, .. } | crate::SessionIdentity::CommercialCertificate { layer: 3, .. } => Some("L3"), _ => None },
            "state": match &session.identity { crate::SessionIdentity::Directory { .. } | crate::SessionIdentity::CommercialCertificate { .. } => "admitted", _ => "connected" }
            });
            if query.include_local_account {
                if let crate::SessionIdentity::CommercialCertificate { local_account_id: Some(account), .. } = &session.identity {
                    result["local_account_id"] = serde_json::json!(account);
                }
            }
            result
        }).collect();
    Ok(Json(
        serde_json::json!({"mode":source.mode, "organization":query.organization,
        "revision":engine.policy.revision.to_string(), "sessions":sessions}),
    ))
}

fn authorize_control<'a>(
    engine: &'a State,
    headers: &HeaderMap,
    organization: &str,
) -> Result<&'a crate::control::ControlStore, StatusCode> {
    let control = engine
        .control
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let candidate = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if candidate
        .as_bytes()
        .ct_eq(control.token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if organization != control.organization {
        return Err(StatusCode::FORBIDDEN);
    }
    if !control.healthy()
        || super::unix_now()
            .is_none_or(|now| now < engine.policy.issued_at || now >= engine.policy.expires_at)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(control)
}

async fn session_targets(
    AxumState(source): AxumState<Arc<StatusState>>,
    Query(query): Query<StatusQuery>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &query.organization)?;
    if query.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let sessions: Vec<_> = engine
        .sessions
        .iter()
        .filter(|(key, session)| {
            key.0 == query.organization && session.is_admitted_now() && session.transport != "local_wintun"
        })
        .map(|(key, value)| {
            let generation: String = value
                .generation
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            serde_json::json!({"hubId": key.1, "portId": key.2, "generation": generation})
        })
        .collect();
    Ok(Json(
        serde_json::json!({"mode":source.mode, "organization":query.organization, "sessions":sessions}),
    ))
}

async fn disconnect_session(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let mut engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    authorize_control(&engine, &headers, &source.organization_id)?;
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let request: crate::control::CreateRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.organization != source.organization_id {
        return Err(StatusCode::FORBIDDEN);
    }
    let (port, generation) = request
        .name
        .split_once('-')
        .ok_or(StatusCode::BAD_REQUEST)?;
    let port: u32 = port.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    if port == 0
        || generation.len() != 32
        || !generation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let generation: [u8; 16] = (0..16)
        .map(|i| u8::from_str_radix(&generation[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let replay = engine
        .control
        .as_ref()
        .unwrap()
        .inspect_action(&request, "session.disconnect")
        .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    if !replay {
        let key = (source.organization_id.clone(), request.id.clone(), port);
        if engine.sessions.get(&key).is_none_or(|session| {
            session.generation != generation || session.transport == "local_wintun"
        }) {
            return Err(StatusCode::CONFLICT);
        }
        engine
            .control
            .as_mut()
            .unwrap()
            .commit_action(&request, "session.disconnect")
            .map_err(|c| StatusCode::from_u16(c).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
        // La suppression ferme immédiatement la connexion QUIC et ne peut toucher une autre génération.
        if !super::remove_session_generation(&mut engine.sessions, &key, generation) {
            engine.control.as_mut().unwrap().poison();
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if let Ok(hub) = engine.fabric.hub_mut(&key.0, &key.0, &key.1) {
            let purged = hub.forget_port(port).unwrap_or(0);
            eprintln!(
                "{}",
                serde_json::json!({"event":"admin_session_disconnected", "organization_id":key.0, "hub_id":key.1, "port_id":port, "entries":purged, "mode":source.mode})
            );
        }
    }
    Ok(Json(
        serde_json::json!({"mode":source.mode, "organization":source.organization_id, "id":request.id, "result":if replay {"replayed"} else {"disconnected"}}),
    ))
}

// Le jeton de commande est une permission distincte ; l'organisation est fixée au démarrage.
async fn create_hub(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), StatusCode> {
    change_hub(source, headers, body, false).await
}

async fn delete_hub(
    AxumState(source): AxumState<Arc<StatusState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), StatusCode> {
    change_hub(source, headers, body, true).await
}

async fn change_hub(
    source: Arc<StatusState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
    delete: bool,
) -> Result<(StatusCode, Json<serde_json::Value>), StatusCode> {
    let mut engine = source
        .engine
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let control = engine
        .control
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let candidate = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if candidate
        .as_bytes()
        .ct_eq(control.token.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let request: crate::control::CreateRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.organization != source.organization_id
        || control.organization != source.organization_id
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if super::unix_now()
        .is_none_or(|now| now < engine.policy.issued_at || now >= engine.policy.expires_at)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let action = if delete { "hub.delete" } else { "hub.create" };
    let replay = control
        .inspect_action(&request, action)
        .map_err(|code| StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE))?;
    if !replay {
        let existing = engine.fabric.hub(
            &source.organization_id,
            &source.organization_id,
            &request.id,
        );
        if delete {
            // A durable enrollment references this hub identity. Prevent
            // delete/recreate from turning an old signed intention into a
            // binding for a different incarnation of the same name.
            if control
                .enrollments
                .values()
                .any(|entry| entry.request.hub_id == request.id)
                || !existing.is_ok_and(|hub| hub.is_empty())
            {
                return Err(StatusCode::CONFLICT);
            }
        } else {
            if existing.is_ok() {
                return Err(StatusCode::CONFLICT);
            }
            if engine.fabric.hub_count() >= 256 {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
        }
        engine
            .control
            .as_mut()
            .unwrap()
            .commit_action(&request, action)
            .map_err(|code| {
                StatusCode::from_u16(code).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
            })?;
        let applied = if delete {
            engine.fabric.remove_empty_hub(
                &source.organization_id,
                &source.organization_id,
                &request.id,
            )
        } else {
            engine.fabric.create_hub(
                &source.organization_id,
                &source.organization_id,
                &request.id,
                kvp_switch::Limits::default(),
            )
        };
        if applied.is_err() {
            engine.control.as_mut().unwrap().poison();
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    Ok((
        if replay || delete {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(
            serde_json::json!({"mode":"LAB_ONLY","organization":source.organization_id,"id":request.id,"result":if replay {"replayed"} else if delete {"deleted"} else {"created"}}),
        ),
    ))
}

#[cfg(all(test, windows))]
#[path = "status/commercial_wss_cross.rs"]
mod commercial_wss_cross;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Binding, Rule};
    use std::time::Instant;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
    };

    #[test]
    fn ingress_headers_require_one_valid_hex_value() {
        let mut headers = HeaderMap::new();
        assert!(ingress_header(&headers, "x-kvp-ingress-nonce").is_err());
        for bad in ["0".repeat(63), "g".repeat(64), format!("{},{}", "00".repeat(32), "00".repeat(32))] {
            headers.insert("x-kvp-ingress-nonce", bad.parse().unwrap());
            assert!(ingress_header(&headers, "x-kvp-ingress-nonce").is_err());
        }
        headers.insert("x-kvp-ingress-nonce", "AB".repeat(32).parse().unwrap());
        assert_eq!(ingress_header(&headers, "x-kvp-ingress-nonce").unwrap(), [0xab; 32]);
        headers.append("x-kvp-ingress-nonce", "ab".repeat(32).parse().unwrap());
        assert!(ingress_header(&headers, "x-kvp-ingress-nonce").is_err());
        assert!(ingress_header(&headers, "x-kvp-ingress-proof").is_err());
    }

    #[tokio::test]
    async fn local_policy_observation_reports_exact_signed_hub_rights() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        // Independent fixture. The status listener observes the signed policy
        // on loopback; a VPN listener and external authority are not involved.
        let now = super::super::unix_now().unwrap();
        let local = "local:0123456789abcdef0123456789abcdef";
        let revoked = "local:abcdef0123456789abcdef0123456789";
        let revoked_hash: String = kvp_policy::subject_hash("org-a", revoked)
            .unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
        let document = serde_json::to_vec(&serde_json::json!({
            "version": 2, "lab_only": false, "organization_id": "org-a", "revision": 3,
            "issued_at": now - 1, "expires_at": now + 600, "max_sessions": 4, "queue_capacity": 4,
            "bindings": [], "rules": [], "revoked_subjects": [revoked_hash],
            "subject_bindings": [
                {"organization_id":"org-a","hub_id":"hub-a","subject_sid":local,
                    "port_id":7,"vlan_id":2,"source_mac":[2,0,0,0,0,1],"allowed_modes":["l2"]},
                {"organization_id":"org-a","hub_id":"hub-a","subject_sid":revoked,
                    "port_id":8,"vlan_id":2,"source_mac":[2,0,0,0,0,2],"allowed_modes":["l2"]}
            ]
        })).unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[46; 32]).unwrap();
        let signature = signer.sign(&document);
        let verified = crate::VerifiedPolicy::verify_active_candidate_readonly(
            &document, signature.as_ref(), signer.public_key().as_ref(), "org-a", now, |_| Ok(())
        ).unwrap();
        let mut server = crate::Server::new_commercial(verified).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("control.log");
        #[cfg(windows)]
        std::fs::File::create(&journal).unwrap();
        let token = "b".repeat(32);
        server.enable_control(crate::ControlConfig {
            organization_id: "org-a".into(), token: token.clone(), journal_path: journal
        }).unwrap();
        let mut service = server.status_service_commercial(StatusConfig {
            organization_id: "org-a".into(), token: "a".repeat(32), port: 0
        }).unwrap();
        service.enable_ingress_observation(&[b'c'; 32]).unwrap();
        let listener = service.bind().await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(service.serve(listener));

        let ingress = ingress_request(address, "org-a", &"c".repeat(32), &"01".repeat(32), "").await;
        let (head, body) = ingress.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert!(value["backendAddress"].is_null());
        assert!(value["backendPort"].is_null());

        let query = "/internal/v1/hub-local-policy?organization=org-a&hub=hub-a";
        let response = get_request(address, &token, query).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{:?}", response.lines().next());
        let value: serde_json::Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(value["source"], "engine");
        assert_eq!(value["organization"], "org-a");
        assert_eq!(value["hub"], "hub-a");
        assert_eq!(value["policyRevision"], "3");
        assert_eq!(value["policySha256"], kvp_policy::fingerprint(&document));
        assert_eq!(value["grants"], serde_json::json!([{ "subjectId": local, "allowedModes": ["l2"] }]));

        let unscoped = get_request(address, &token, "/internal/v1/hub-local-policy?organization=org-a").await;
        assert!(unscoped.starts_with("HTTP/1.1 200"));
        let metadata: serde_json::Value = serde_json::from_str(unscoped.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(metadata["policySha256"], value["policySha256"]);
        assert!(metadata["hub"].is_null());
        assert_eq!(metadata["grants"], serde_json::json!([]));
        assert!(get_request(address, &"a".repeat(32), query).await.starts_with("HTTP/1.1 401"));
        assert!(get_request(address, &token, "/internal/v1/hub-local-policy?organization=org-b&hub=hub-a")
            .await.starts_with("HTTP/1.1 403"));
        task.abort();
    }

    #[tokio::test]
    async fn signed_bridge_without_members_is_idle_and_exposes_no_port() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let now = crate::unix_now().unwrap();
        let mut policy = serde_json::json!({
            "version":2, "lab_only":false, "organization_id":"org-a", "revision":2,
            "issued_at":now-1, "expires_at":now+600, "max_sessions":4, "queue_capacity":4,
            "bindings":[], "rules":[], "revoked_subjects":[], "subject_bindings":[],
            "ethernet_segments":[{"hub_id":"hub-a","vlan_id":7,"bridge":{
                "port_id":9,"interface_id":"11111111-1111-4111-8111-111111111111"}}]
        });
        let signer = Ed25519KeyPair::from_seed_unchecked(&[51; 32]).unwrap();
        let verify = |policy: &serde_json::Value| {
            let document = serde_json::to_vec(policy).unwrap();
            crate::VerifiedPolicy::verify_active_candidate_readonly(
                &document, signer.sign(&document).as_ref(), signer.public_key().as_ref(), "org-a", now, |_| Ok(())
            )
        };
        let revoked = verify(&policy).unwrap();
        policy["ethernet_segments"][0]["vlan_id"] = 4095.into();
        assert!(verify(&policy).is_err());
        policy["ethernet_segments"][0]["vlan_id"] = 7.into();
        policy["ethernet_segments"][0]["hub_id"] = "wrong/hub".into();
        assert!(verify(&policy).is_err());
        policy["ethernet_segments"][0]["hub_id"] = "hub-a".into();
        let bridge = policy["ethernet_segments"][0]["bridge"].take();
        assert!(verify(&policy).is_err(), "empty unbridged segments are still invalid");
        policy["ethernet_segments"][0]["bridge"] = bridge;
        policy["revision"] = 1.into();
        policy["subject_bindings"] = serde_json::json!([{"organization_id":"org-a","hub_id":"hub-a",
            "subject_sid":"local:0123456789abcdef0123456789abcdef","port_id":1,"vlan_id":7,
            "source_mac":[2,0,0,0,0,1],"allowed_modes":["l2"]}]);
        let mut server = crate::Server::new_commercial(verify(&policy).unwrap()).unwrap();
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        server.register_commercial_listener(crate::listeners::ListenerConfig::ssl_tls(&[address]), address).unwrap();
        let bridge_key = ("org-a".into(), "hub-a".into(), 9);
        let observed = {
            let mut state = server.state.lock().unwrap();
            assert!(crate::ethernet_bridge::fabric_port(&state, &bridge_key).is_some());
            state.bridge_counters.insert(bridge_key, crate::ethernet_bridge::Counters {
                captured_frames: 8,
                injected_frames: 3,
                oversized_capture_rejections: u64::MAX,
                ingress_rate_limit_rejections: 7,
            });
            state.rate_limit_audit.record(1, ("org-a".into(), "hub-a".into(), 1), Some(10));
            state.rate_limit_audit.record(1, ("org-a".into(), "hub-a".into(), 1), Some(20));
            state.commercial_listener.clone().unwrap()
        };
        let token = "a".repeat(32);
        let service = server.status_service_commercial(StatusConfig {
            organization_id: "org-a".into(), token: token.clone(), port: 0
        }).unwrap();
        let listener = service.bind().await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(service.serve(listener));
        let response = get_request(address, &token, "/internal/v1/status?organization=org-a").await;
        assert!(response.starts_with("HTTP/1.1 200"), "{:?}", response.lines().next());
        let value: serde_json::Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        // A Password/AD binding is as much a real fabric port as a certificate binding.
        assert_eq!(value["hubs"][0]["id"], "hub-a");
        assert_eq!(value["hubs"][0]["ports"][0]["id"], 1);
        assert_eq!(value["hubs"][0]["ports"][0]["state"], "disconnected");
        assert_eq!(value["hubs"][0]["ports"][0]["deliveryQueue"], serde_json::json!({
            "policyRevision":"1", "full":"0", "closed":"0"
        }));
        assert_eq!(value["hubs"][0]["rateLimitedIngressPorts"], serde_json::json!([{
            "portId":1, "policyRevision":"1", "refusedFrames":"2", "lastRefusalUnixMs":20
        }]));
        assert_eq!(value["bridges"][0]["counters"], serde_json::json!({
            "policyRevision":"1", "capturedFrames":"8", "injectedFrames":"3",
            "oversizedCaptureRejections":"18446744073709551615", "ingressRateLimitRejections":"7",
            "deliveryQueue":{"policyRevision":"1", "full":"0", "closed":"0"}
        }));
        server.install_commercial_policy(crate::PolicyUpdate { verified: revoked, local_withdrawal: false }, &observed).unwrap();
        assert!(server.state.lock().unwrap().fabric.hub("org-a", "org-a", "hub-a").is_err());
        let response = get_request(address, &token, "/internal/v1/status?organization=org-a").await;
        assert!(response.starts_with("HTTP/1.1 200"), "{:?}", response.lines().next());
        let value: serde_json::Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(value["bridges"], serde_json::json!([{
            "hubId":"hub-a", "portId":9, "vlanId":7,
            "interfaceId":"11111111-1111-4111-8111-111111111111", "state":"idle", "counters":null
        }]));
        task.abort();
    }

    #[tokio::test]
    async fn commercial_listener_status_tracks_real_bound_socket_and_shutdown() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair as RcKey, KeyUsagePurpose, SerialNumber, date_time_ymd};
        use rustls::pki_types::{CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        let now = super::super::unix_now().unwrap();
        let ca_key = RcKey::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let crl = CertificateRevocationListParams { this_update: date_time_ymd(2020, 1, 1), next_update: date_time_ymd(2040, 1, 1),
            crl_number: SerialNumber::from(1), issuing_distribution_point: None, revoked_certs: vec![], key_identifier_method: KeyIdMethod::Sha256 }.signed_by(&ca, &ca_key).unwrap();
        let issue = |name: &str, usage| {
            let key = RcKey::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.into()]).unwrap();
            params.extended_key_usages = vec![usage];
            (params.signed_by(&key, &ca, &ca_key).unwrap().der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()))
        };
        let (leaf, key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let clients = ["fixture-a", "fixture-b", "fixture-c"].map(|name| issue(name, ExtendedKeyUsagePurpose::ClientAuth));
        let bindings: Vec<_> = clients.iter().zip(1..).map(|((cert, _), port)| serde_json::json!({
            "certificate_der": cert.as_ref(), "organization_id": "org-a", "hub_id": "hub",
            "port_id": port, "vlan_id": 10, "source_mac": [2,0,0,0,0,port]
        })).collect();
        let grants: Vec<_> = clients.iter().map(|(cert, _)| serde_json::json!({
            "hub_id":"hub", "certificate_sha256":kvp_policy::fingerprint(cert.as_ref()), "allowed_modes":["l2"]
        })).collect();
        let document = serde_json::to_vec(&serde_json::json!({"version":2,"lab_only":false,"organization_id":"org-a","revision":1,
            "issued_at":now-1,"expires_at":now+600,"max_sessions":4,"queue_capacity":4,"bindings":bindings,
            "rules":[{"organization_id":"org-a","hub_id":"hub","from_port":1,"to_port":2}],
            "certificate_mode_grants":grants,"revoked_subjects":[]})).unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let signature = signer.sign(&document);
        let verified = crate::VerifiedPolicy::verify_active_candidate_readonly(&document, signature.as_ref(), signer.public_key().as_ref(), "org-a", now, |_| Ok(())).unwrap();
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key)).unwrap();
        let identity = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf], signing_key));
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap(); drop(reserved);
        let endpoint = kvp_transport_quic::certificate_tls::Endpoint::bind(address, identity.clone(), ca.der().clone(), CertificateRevocationListDer::from(crl.der().to_vec())).await.unwrap();
        let mut server = crate::Server::new_commercial(verified.clone()).unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let policy_path = fixture.path().join("policy.json");
        let signature_path = fixture.path().join("policy.sig");
        let revision_path = fixture.path().join("policy.state");
        let journal_path = fixture.path().join("control.journal");
        std::fs::write(&policy_path, &document).unwrap();
        std::fs::write(&signature_path, signature.as_ref()).unwrap();
        std::fs::write(&revision_path, []).unwrap();
        std::fs::write(&journal_path, []).unwrap();
        let (policy_source, _) = crate::PolicySource::open_active_candidate(
            policy_path, signature_path, signer.public_key().as_ref().to_vec(),
            "org-a".into(), revision_path, &[7; 32],
        ).unwrap();
        server.set_policy_source(policy_source);
        server.enable_control(crate::ControlConfig {
            organization_id: "org-a".into(), token: "b".repeat(32), journal_path,
        }).unwrap();
        server.register_commercial_listener(crate::listeners::ListenerConfig::ssl_tls(&[endpoint.local_addr().unwrap()]), endpoint.local_addr().unwrap()).unwrap();
        let mut service = server.status_service_commercial(StatusConfig { organization_id:"org-a".into(), token:"a".repeat(32), port:0 }).unwrap();
        assert!(service.enable_ingress_observation(&[b'a'; 32]).is_err());
        service.enable_ingress_observation(&[b'c'; 32]).unwrap();
        let listener = service.bind().await.unwrap();
        let status_address = listener.local_addr().unwrap();
        let status_task = tokio::spawn(service.serve(listener));
        let ingress = ingress_request(status_address, "org-a", &"c".repeat(32), &"01".repeat(32), "").await;
        let (head, body) = ingress.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        assert!(head.contains("content-type: application/json"));
        assert!(head.contains("cache-control: no-store"));
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["backendAddress"], address.ip().to_string());
        assert_eq!(value["backendPort"], address.port());
        let proof = head.lines().find_map(|line| line.strip_prefix("x-kvp-ingress-proof: ")).unwrap();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[b'c'; 32]);
        let mut mac = ring::hmac::Context::with_key(&key);
        mac.update(b"KVP ingress response v1\0");
        mac.update(&[1; 32]);
        mac.update(body.as_bytes());
        assert_eq!(proof, mac.sign().as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>());
        assert!(ingress_request(status_address, "org-b", &"c".repeat(32), &"01".repeat(32), "").await.starts_with("HTTP/1.1 403"));
        assert!(ingress_request(status_address, "org-a", &"a".repeat(32), &"01".repeat(32), "").await.starts_with("HTTP/1.1 401"));
        assert!(ingress_request(status_address, "org-a", &"c".repeat(32), "invalid", "").await.starts_with("HTTP/1.1 401"));
        assert!(ingress_request(status_address, "org-a", &"c".repeat(32), &"01".repeat(32), &format!("x-kvp-ingress-nonce: {}\r\n", "02".repeat(32))).await.starts_with("HTTP/1.1 401"));
        assert!(ingress_request(status_address, "org-a", &"c".repeat(32), &"01".repeat(32), &format!("x-kvp-ingress-proof: {}\r\n", "02".repeat(32))).await.starts_with("HTTP/1.1 401"));
        let response = get_request(status_address, &"a".repeat(32), "/internal/v1/listeners?organization=org-a").await;
        let value: serde_json::Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(value["listeners"][0]["state"], "listening");
        assert_eq!(value["listeners"][0]["port"], address.port());
        assert_eq!(value["listeners"][0]["active_sessions"], 0);
        assert_eq!(value["listeners"][0]["frames_received"], 0);
        let observation_path = "/internal/v1/admission-observation?organization=org-a";
        let token = "a".repeat(32);
        assert!(get_request(status_address, &"b".repeat(32), observation_path).await.starts_with("HTTP/1.1 401"));
        assert!(get_request(status_address, &token, "/internal/v1/admission-observation?organization=org-b")
            .await.starts_with("HTTP/1.1 403"));
        let read_observation = || async {
            let response = get_request(status_address, &token, observation_path).await;
            assert!(response.starts_with("HTTP/1.1 200"));
            serde_json::from_str::<serde_json::Value>(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
        };
        let initial = read_observation().await;
        assert!(initial.get("backendAddress").is_none());
        assert!(initial.get("backendPort").is_none());
        assert_eq!(initial["listenerBound"], true);
        assert_eq!(initial["admissionLoopRunning"], false);
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let engine_state = server.state.clone();
        let engine_task = tokio::spawn(server.run_commercial_certificate(endpoint, vec![], async move { let _ = shutdown.await; }));
        let observed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let snapshot = read_observation().await;
                if snapshot["admissionLoopRunning"] == true { break snapshot; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        assert_eq!(observed["listenerBound"], true);
        assert_eq!(observed["policyTimeValid"], true);
        assert_eq!(observed["policyRevision"], "1");
        assert_eq!(observed["policySha256"], kvp_policy::fingerprint(&document));
        assert_eq!(observed["controlHealthy"], true);
        if let Some(dll) = std::env::var_os("KVP_INGRESS_DOTNET_TEST_DLL") {
            let digest = kvp_policy::fingerprint(&document);
            tokio::task::spawn_blocking(move || verify_with_dotnet(dll, status_address, address, &digest)).await.unwrap();
        }
        let maintenance_path = "/internal/v1/admission-maintenance?organization=org-a";
        let control_token = "b".repeat(32);
        let body_json = |response: String| {
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            serde_json::from_str::<serde_json::Value>(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        };
        assert!(get_request(status_address, &token, maintenance_path).await.starts_with("HTTP/1.1 401"));
        let initial = body_json(get_request(status_address, &control_token, maintenance_path).await);
        assert_eq!(initial["admission"], "open");
        assert_eq!(initial["revision"], 0);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let client_tls = clients.map(|(cert, key)| {
            let mut config = rustls::ClientConfig::builder().with_root_certificates(roots.clone())
                .with_client_auth_cert(vec![cert], key.into()).unwrap();
            config.alpn_protocols = vec![b"kermaria/5".to_vec()];
            tokio_rustls::TlsConnector::from(Arc::new(config))
        });
        async fn start_client(connector: &tokio_rustls::TlsConnector, address: std::net::SocketAddr, nonce: u8)
            -> tokio_rustls::client::TlsStream<tokio::net::TcpStream>
        {
            let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
            let mut stream = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
            let mut request = b"KVP5\0\x05\x02\x05\x03".to_vec();
            request.extend_from_slice(&[nonce; 16]);
            request.extend_from_slice(b"org-ahub");
            stream.write_all(&request).await.unwrap();
            stream
        }
        let deadline = std::time::Duration::from_secs(3);
        let mut a = tokio::time::timeout(deadline, start_client(&client_tls[0], address, 1)).await.unwrap();
        let mut b = tokio::time::timeout(deadline, start_client(&client_tls[1], address, 2)).await.unwrap();
        let mut admission = [0; 109];
        for stream in [&mut a, &mut b] {
            tokio::time::timeout(deadline, stream.read_exact(&mut admission)).await.unwrap().unwrap();
            assert_eq!(&admission[..4], b"KVA5");
        }
        let drain = serde_json::json!({"organization":"org-a","baseRevision":0,"admission":"draining",
            "reasonHash":"f".repeat(64),"key":"40000000-0000-0000-0000-000000000001"}).to_string();
        assert!(body_request("PUT", status_address, &token, maintenance_path, &drain).await.starts_with("HTTP/1.1 401"));
        let drained = body_json(body_request("PUT", status_address, &control_token, maintenance_path, &drain).await);
        assert_eq!(drained["admission"], "draining");
        assert_eq!(drained["revision"], 1);
        assert_eq!(drained["activeSessions"], 2);
        assert_eq!(drained["pendingSessions"], 0);
        assert_eq!(body_json(body_request("PUT", status_address, &control_token, maintenance_path, &drain).await), drained);
        let ingress = ingress_request(status_address, "org-a", &"c".repeat(32), &"01".repeat(32), "").await;
        let observation = body_json(ingress);
        assert_eq!(observation["listenerBound"], true);
        assert_eq!(observation["admissionLoopRunning"], false);
        let mut refused = tokio::time::timeout(deadline, start_client(&client_tls[2], address, 3)).await.unwrap();
        assert!(tokio::time::timeout(deadline, refused.read_exact(&mut admission)).await.unwrap().is_err());
        drop(refused);
        let mut packet = [0; 62];
        packet[..2].copy_from_slice(&60u16.to_be_bytes());
        packet[2..16].copy_from_slice(&[2,0,0,0,0,2, 2,0,0,0,0,1, 0x88,0xb5]);
        a.write_all(&packet).await.unwrap();
        let mut received = [0; 62];
        tokio::time::timeout(deadline, b.read_exact(&mut received)).await.unwrap().unwrap();
        assert_eq!(received, packet);
        drop((a,b));
        tokio::time::timeout(deadline, async {
            loop {
                let snapshot = body_json(get_request(status_address, &control_token, maintenance_path).await);
                if snapshot["activeSessions"] == 0 && snapshot["pendingSessions"] == 0 { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        let reopen = serde_json::json!({"organization":"org-a","baseRevision":1,"admission":"open",
            "reasonHash":"a".repeat(64),"key":"40000000-0000-0000-0000-000000000002"}).to_string();
        let next = body_json(body_request("PUT", status_address, &control_token, maintenance_path, &reopen).await);
        assert_eq!(next["admission"], "open");
        assert_eq!(next["revision"], 2);
        let mut c = tokio::time::timeout(deadline, start_client(&client_tls[2], address, 4)).await.unwrap();
        tokio::time::timeout(deadline, c.read_exact(&mut admission)).await.unwrap().unwrap();
        assert_eq!(&admission[..4], b"KVA5");
        let mut a = tokio::time::timeout(deadline, start_client(&client_tls[0], address, 5)).await.unwrap();
        tokio::time::timeout(deadline, a.read_exact(&mut admission)).await.unwrap().unwrap();
        // Hold one real TLS session in the pending state to exercise its close handle.
        engine_state.lock().unwrap().sessions.get_mut(&("org-a".into(), "hub".into(), 3)).unwrap().admitted = false;
        let before = body_json(get_request(status_address, &control_token, maintenance_path).await);
        assert_eq!(before["activeSessions"], 1);
        assert_eq!(before["pendingSessions"], 1);
        let invalid = serde_json::json!({"organization":"org-a","baseRevision":2,"admission":"open",
            "disconnectExisting":true,"reasonHash":"a".repeat(64),"key":"40000000-0000-0000-0000-000000000003"}).to_string();
        assert!(body_request("PUT", status_address, &control_token, maintenance_path, &invalid).await.starts_with("HTTP/1.1 400"));
        let disconnect = serde_json::json!({"organization":"org-a","baseRevision":2,"admission":"draining",
            "disconnectExisting":true,"reasonHash":"f".repeat(64),"key":"40000000-0000-0000-0000-000000000004"}).to_string();
        assert!(body_request("PUT", status_address, &token, maintenance_path, &disconnect).await.starts_with("HTTP/1.1 401"));
        let disconnected = body_json(body_request("PUT", status_address, &control_token, maintenance_path, &disconnect).await);
        assert_eq!(disconnected["revision"], 3);
        assert_eq!(disconnected["admission"], "draining");
        assert_eq!(disconnected["activeSessions"], 0);
        assert_eq!(disconnected["pendingSessions"], 0);
        assert_eq!(body_json(body_request("PUT", status_address, &control_token, maintenance_path, &disconnect).await), disconnected);
        for stream in [&mut a, &mut c] {
            assert!(tokio::time::timeout(deadline, stream.read_exact(&mut admission)).await.unwrap().is_err());
        }
        let mut refused = tokio::time::timeout(deadline, start_client(&client_tls[1], address, 6)).await.unwrap();
        assert!(tokio::time::timeout(deadline, refused.read_exact(&mut admission)).await.unwrap().is_err());
        let mut reopen_again = serde_json::json!({"organization":"org-a","baseRevision":3,"admission":"open",
            "reasonHash":"a".repeat(64),"key":"40000000-0000-0000-0000-000000000005",
            "expectedPolicy":{"revision":1,"sha256":"e".repeat(64)}});
        assert!(body_request("PUT", status_address, &control_token, maintenance_path, &reopen_again.to_string()).await.starts_with("HTTP/1.1 409"));
        assert_eq!(body_json(get_request(status_address, &control_token, maintenance_path).await)["admission"], "draining");
        reopen_again["expectedPolicy"]["sha256"] = kvp_policy::fingerprint(&document).into();
        assert_eq!(body_json(body_request("PUT", status_address, &control_token, maintenance_path, &reopen_again.to_string()).await)["revision"], 4);
        let mut newer = tokio::time::timeout(deadline, start_client(&client_tls[1], address, 7)).await.unwrap();
        tokio::time::timeout(deadline, newer.read_exact(&mut admission)).await.unwrap().unwrap();
        assert!(body_request("PUT", status_address, &control_token, maintenance_path, &disconnect).await.starts_with("HTTP/1.1 409"));
        assert_eq!(body_json(get_request(status_address, &control_token, maintenance_path).await)["activeSessions"], 1);
        let mut peer = tokio::time::timeout(deadline, start_client(&client_tls[0], address, 8)).await.unwrap();
        tokio::time::timeout(deadline, peer.read_exact(&mut admission)).await.unwrap().unwrap();
        peer.write_all(&packet).await.unwrap();
        tokio::time::timeout(deadline, newer.read_exact(&mut received)).await.unwrap().unwrap();
        assert_eq!(received, packet);
        drop((a, c, newer, peer));
        println!("PASS KVP5 commercial drain: two admitted sessions relayed Ethernet, new client refused, zero observed, reopen admits client");
        stop.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), engine_task).await.unwrap().unwrap();
        let stopped = read_observation().await;
        assert_eq!(stopped["listenerBound"], false);
        assert_eq!(stopped["admissionLoopRunning"], false);
        let ingress = ingress_request(status_address, "org-a", &"c".repeat(32), &"01".repeat(32), "").await;
        let stopped_ingress: serde_json::Value = serde_json::from_str(ingress.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert!(stopped_ingress["backendAddress"].is_null());
        assert!(stopped_ingress["backendPort"].is_null());
        let response = get_request(status_address, &"a".repeat(32), "/internal/v1/listeners?organization=org-a").await;
        let value: serde_json::Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(value["listeners"][0]["state"], "stopped");
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
        status_task.abort();
        let endpoint = kvp_transport_quic::directory_tls::Endpoint::bind(address, identity, None).await.unwrap();
        let mut directory_server = crate::Server::new_commercial(verified).unwrap();
        directory_server.register_commercial_listener(crate::listeners::ListenerConfig::ssl_tls(&[endpoint.local_addr().unwrap()]), endpoint.local_addr().unwrap()).unwrap();
        let service = directory_server.status_service_commercial(StatusConfig { organization_id:"org-a".into(), token:"a".repeat(32), port:0 }).unwrap();
        let listener = service.bind().await.unwrap(); let status_address = listener.local_addr().unwrap();
        let status_task = tokio::spawn(service.serve(listener));
        assert!(ingress_request(status_address, "org-a", &"c".repeat(32), &"01".repeat(32), "").await.starts_with("HTTP/1.1 404"));
        let response = get_request(status_address, &"a".repeat(32), "/internal/v1/listeners?organization=org-a").await;
        let value: serde_json::Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(value["listeners"][0]["state"], "listening");
        assert_eq!(value["listeners"][0]["port"], address.port());
        drop(tokio::net::TcpStream::connect(address).await.unwrap());
        drop(endpoint); status_task.abort();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn mixed_tls_two_listeners_share_signed_hub_and_deny_cross_path() {
        mixed_tls_commercial_fabric(MixedTlsScenario::Directory).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn signed_client_certificate_matches_the_hub_account_after_real_tls() {
        use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, ExtendedKeyUsagePurpose,
            IsCa, KeyIdMethod, KeyPair as RcKey, KeyUsagePurpose, SerialNumber, date_time_ymd};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use rustls::pki_types::{CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio::io::AsyncWriteExt;

        let ca_key = RcKey::generate().unwrap();
        let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = authority.self_signed(&ca_key).unwrap();
        let issue = |name, usage| {
            let key = RcKey::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, name);
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()))
        };
        let (server_certificate, server_key) = issue("fixture listener", ExtendedKeyUsagePurpose::ServerAuth);
        let (expected, expected_key) = issue("Fixture Client", ExtendedKeyUsagePurpose::ClientAuth);
        let (renewed, renewed_key) = issue("Fixture Client", ExtendedKeyUsagePurpose::ClientAuth);
        assert_ne!(expected, renewed);
        let (other, other_key) = issue("Another Client", ExtendedKeyUsagePurpose::ClientAuth);
        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2020, 1, 1), next_update: date_time_ymd(2049, 1, 1),
            crl_number: SerialNumber::from(1), issuing_distribution_point: None, revoked_certs: vec![],
            key_identifier_method: KeyIdMethod::Sha256,
        }.signed_by(&ca, &ca_key).unwrap();
        let identity = kvp_transport_quic::server_identity::from_pkcs8(vec![server_certificate], PrivateKeyDer::Pkcs8(server_key)).unwrap();
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let endpoint = kvp_transport_quic::certificate_tls::Endpoint::bind(address, identity, ca.der().clone(),
            CertificateRevocationListDer::from(crl.der().to_vec())).await.unwrap();

        let now = crate::unix_now().unwrap();
        let subject = "local:0123456789abcdef0123456789abcdef";
        let authority = kvp_policy::fingerprint(ca.der().as_ref());
        let signer = Ed25519KeyPair::from_seed_unchecked(&[88;32]).unwrap();
        let mut policy = serde_json::json!({
            "version":2,"lab_only":false,"organization_id":"org-a","revision":1,
            "issued_at":now-1,"expires_at":now+600,"max_sessions":4,"queue_capacity":4,
            "bindings":[],"rules":[],"revoked_subjects":[],"subject_bindings":[{"organization_id":"org-a",
            "subject_sid":subject,"hub_id":"hub","port_id":7,"vlan_id":22,"source_mac":[2,0,0,0,0,1],"allowed_modes":["l2"],
            "signed_certificate":{"authority_sha256":authority, "common_name":"Fixture Client"}}]
        });
        let verify = |value: &serde_json::Value| {
            let document = serde_json::to_vec(value).unwrap();
            crate::VerifiedPolicy::verify_active_candidate_readonly(&document, signer.sign(&document).as_ref(),
                signer.public_key().as_ref(), "org-a", now, |_| Ok(()))
        };
        let signed = verify(&policy).unwrap();
        assert!(signed.authorize_subject("org-a", "hub", subject, kvp_policy::SubjectMode::L2, now).is_err());
        let duplicate = policy["subject_bindings"][0].clone();
        let mut ambiguous = policy.clone();
        ambiguous["subject_bindings"].as_array_mut().unwrap().push(serde_json::json!({
            "subject_sid":"local:0123456789abcdef0123456789abcdee", "port_id":8,"source_mac":[2,0,0,0,0,2],
            "organization_id":"org-a","hub_id":"hub","vlan_id":22,"allowed_modes":["l2"],"signed_certificate":duplicate["signed_certificate"]
        }));
        assert!(verify(&ambiguous).is_err());

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        for (certificate, key, hub, accepted) in [
            (expected.clone(), expected_key.clone_key(), "hub", true),
            (renewed, renewed_key, "hub", true),
            (other, other_key, "hub", false),
            (expected.clone(), expected_key.clone_key(), "other", false),
        ] {
            let mut config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots.clone()).with_client_auth_cert(vec![certificate], key.into()).unwrap();
            config.alpn_protocols = vec![kvp_transport_quic::certificate_tls::ALPN.to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let server = endpoint.clone();
            let accept = tokio::spawn(async move { server.accept(&[]).await });
            let mut tls = connector.connect(ServerName::try_from("localhost").unwrap(),
                tokio::net::TcpStream::connect(address).await.unwrap()).await.unwrap();
            let mut request = b"KVP5\0\x05\x02\x05".to_vec();
            request.push(hub.len() as u8);
            request.extend_from_slice(&[7;16]);
            request.extend_from_slice(b"org-a");
            request.extend_from_slice(hub.as_bytes());
            tls.write_all(&request).await.unwrap();
            let observed = accept.await.unwrap().unwrap();
            let access = crate::commercial_certificate_binding(&signed, &observed, kvp_policy::SubjectMode::L2, now);
            assert_eq!(access.is_some(), accepted);
            if let Some((binding, account)) = access {
                assert_eq!((binding.port_id, binding.vlan_id), (7, 22));
                assert_eq!(account.as_deref(), Some(subject));
                let mut individual = policy.clone();
                individual["bindings"] = serde_json::json!([{"certificate_der":observed.client_certificate.as_ref(),
                    "organization_id":"org-a","hub_id":"hub","port_id":9,"vlan_id":22,"source_mac":[2,0,0,0,0,9]}]);
                assert!(crate::commercial_certificate_binding(&verify(&individual).unwrap(), &observed, kvp_policy::SubjectMode::L2, now).is_none());
                let revoked = kvp_policy::subject_hash("org-a", subject).unwrap();
                policy["revoked_subjects"] = serde_json::json!([revoked.iter().map(|byte| format!("{byte:02x}")).collect::<String>()]);
                assert!(crate::commercial_certificate_binding(&verify(&policy).unwrap(), &observed, kvp_policy::SubjectMode::L2, now).is_none());
                policy["revoked_subjects"] = serde_json::json!([]);
                policy["subject_bindings"][0]["signed_certificate"]["authority_sha256"] = "a".repeat(64).into();
                assert!(crate::commercial_certificate_binding(&verify(&policy).unwrap(), &observed, kvp_policy::SubjectMode::L2, now).is_none());
                policy["subject_bindings"][0]["signed_certificate"]["authority_sha256"] = observed.client_authority_sha256.to_string().into();
                assert!(crate::commercial_certificate_binding(&signed, &observed, kvp_policy::SubjectMode::L3, now).is_none());
            }
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn optional_client_certificate_reaches_only_the_matching_password_account() {
        use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, ExtendedKeyUsagePurpose,
            IsCa, KeyIdMethod, KeyPair as RcKey, KeyUsagePurpose, SerialNumber, date_time_ymd};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use rustls::pki_types::{CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio::io::AsyncWriteExt;

        let ca_key = RcKey::generate().unwrap();
        let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = authority.self_signed(&ca_key).unwrap();
        let issue = |usage| {
            let key = RcKey::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
            (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()))
        };
        let (server_cert, server_key) = issue(ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = issue(ExtendedKeyUsagePurpose::ClientAuth);
        let (other_cert, other_key) = issue(ExtendedKeyUsagePurpose::ClientAuth);
        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2020, 1, 1), next_update: date_time_ymd(2049, 1, 1),
            crl_number: SerialNumber::from(1), issuing_distribution_point: None, revoked_certs: vec![],
            key_identifier_method: KeyIdMethod::Sha256,
        }.signed_by(&ca, &ca_key).unwrap();
        let identity = kvp_transport_quic::server_identity::from_pkcs8(vec![server_cert], PrivateKeyDer::Pkcs8(server_key)).unwrap();
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reserved.local_addr().unwrap();
        drop(reserved);
        let endpoint = kvp_transport_quic::directory_tls::Endpoint::bind_with_optional_client_certificate(address, identity,
            Some((ca.der().clone(), CertificateRevocationListDer::from(crl.der().to_vec()))), true).await.unwrap();

        let username = "local\\fixture-user";
        let sid = "local:0123456789abcdef0123456789abcdef";
        let password = b"fixture-password";
        let now = crate::unix_now().unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[75;32]).unwrap();
        let document = serde_json::to_vec(&serde_json::json!({
            "version":2,"lab_only":false,"organization_id":"org-a","revision":1,
            "issued_at":now-1,"expires_at":now+600,"max_sessions":4,"queue_capacity":4,
            "bindings":[],"rules":[],"revoked_subjects":[],"subject_bindings":[{"organization_id":"org-a",
            "subject_sid":sid,"hub_id":"hub","port_id":1,"vlan_id":7,"source_mac":[2,0,0,0,0,1],"allowed_modes":["l2"]}]
        })).unwrap();
        let verified = crate::VerifiedPolicy::verify_active_candidate_readonly(&document, signer.sign(&document).as_ref(),
            signer.public_key().as_ref(), "org-a", now, |_| Ok(())).unwrap();
        let server = crate::Server::new_commercial(verified).unwrap();
        let plain = crate::directory_broker::Broker::fixture(username, password, sid);
        let combined = plain.clone().with_fixture_certificate(kvp_policy::fingerprint(client_cert.as_ref()));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let alpn = kvp_transport_quic::directory_tls::ALPN;
        let key_pair = Some((client_cert.clone(), client_key.clone_key()));
        for (broker, credential, pass, expect) in [
            (combined.clone(), key_pair, password.as_slice(), true),
            (combined.clone(), None, password.as_slice(), false),
            (combined.clone(), Some((other_cert, other_key)), password.as_slice(), false),
            (combined, Some((client_cert, client_key)), b"fixture-wrong-password".as_slice(), false),
            (plain, None, password.as_slice(), true),
        ] {
            let mut pending = tokio::task::JoinSet::new();
            crate::spawn_directory_accept(&mut pending, endpoint.clone(), broker, vec![], None, server.state.clone());
            let builder = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots.clone());
            let mut config = match credential {
                Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key.into()).unwrap(),
                None => builder.with_no_client_auth(),
            };
            config.alpn_protocols = vec![alpn.to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let mut tls = connector.connect(ServerName::try_from("localhost").unwrap(),
                tokio::net::TcpStream::connect(address).await.unwrap()).await.unwrap();
            let mut wire = b"KVP4\0\x04\x02\x05\x03".to_vec();
            wire.extend_from_slice(&(username.len() as u16).to_be_bytes());
            wire.extend_from_slice(&(pass.len() as u16).to_be_bytes());
            wire.extend_from_slice(&[1;16]);
            wire.extend_from_slice(b"org-ahub");
            wire.extend_from_slice(username.as_bytes());
            wire.extend_from_slice(pass);
            tls.write_all(&wire).await.unwrap();
            let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), pending.join_next()).await.unwrap().unwrap().unwrap();
            assert_eq!(outcome.is_some(), expect);
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn local_password_commercial_fabric_revokes_on_epoch_change() {
        mixed_tls_commercial_fabric(MixedTlsScenario::LocalEpoch).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn managed_ad_account_without_group_rechecks_and_revokes_live_tls() {
        mixed_tls_commercial_fabric(MixedTlsScenario::AdAccount).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn managed_ad_group_rechecks_membership_for_live_tls() {
        mixed_tls_commercial_fabric(MixedTlsScenario::AdGroup).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn managed_ad_group_ldap_unavailable_expires_live_tls_rights() {
        mixed_tls_commercial_fabric(MixedTlsScenario::AdUnavailable).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn time_only_renewal_keeps_tls_traffic_until_original_admission_expiry() {
        mixed_tls_commercial_fabric(MixedTlsScenario::Renewal).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn signed_certificate_session_is_named_and_disconnect_targets_its_generation() {
        mixed_tls_commercial_fabric(MixedTlsScenario::SignedDisconnect).await;
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn password_and_ad_subject_ingress_quota_to_bridge() {
        for local in [true, false] {
            for quota in [None, Some(1200)] {
                mixed_tls_commercial_fabric(MixedTlsScenario::SubjectQuota { local, quota }).await;
            }
        }
    }

    #[cfg(windows)]
    fn check_subject_bridge_quota(state: &mut crate::State, quota: Option<u32>) {
        let expected = quota.unwrap_or(1000);
        let client_key = ("org-a".into(), "hub".into(), 2);
        let session = &state.sessions[&client_key];
        assert!(matches!(session.identity, crate::SessionIdentity::Directory { layer: 2, .. }));
        assert!(session.certificate_sha256.is_none());
        let generation = session.generation;
        let frame = |dst: [u8; 6], src: [u8; 6]| {
            let mut frame = vec![0; 1514];
            frame[..6].copy_from_slice(&dst);
            frame[6..12].copy_from_slice(&src);
            frame[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
            frame
        };
        let lan = [2,0,0,0,0,9];
        let client = [2,0,0,0,0,2];
        let hub = state.fabric.hub_mut("org-a", "org-a", "hub").unwrap();
        // Model the LAN at the normal bridge queue. No Npcap handle or
        // physical NIC is required to exercise the admitted subject's limit.
        hub.attach_port(9, kvp_switch::Port::access(kvp_switch::PortKind::Bridge, 10)).unwrap();
        hub.allow(2, 9).unwrap();
        hub.deny(2, 1); // Only the bridge queue is observed in this fixture.
        hub.forward(9, &frame([255;6], lan), 0).unwrap();
        let (sender, mut received) = tokio::sync::mpsc::channel(4);
        state.bridge_senders.insert(("org-a".into(), "hub".into(), 9), sender);
        let unicast = frame(lan, client);
        let send = |state: &mut crate::State, frame: &[u8]| {
            crate::dispatch_frame(state, crate::AuditMode::Commercial, "org-a", "hub", 2, generation,
                frame.to_vec(), 0, "tls_tcp");
        };
        for _ in 0..expected {
            send(state, &unicast);
            assert_eq!(received.try_recv().unwrap().bytes, unicast);
        }
        send(state, &unicast);
        assert!(received.try_recv().is_err());
        assert_eq!(state.fabric.hub("org-a", "org-a", "hub").unwrap().stats().rate_limited, 1);
        if quota.is_some() {
            let ordinary = [
                frame([255;6], client),
                frame([1,0,0,0,0,1], client),
                frame([2,0,0,0,0,8], client),
            ];
            for index in 0..1000 {
                let packet = &ordinary[index % ordinary.len()];
                send(state, packet);
                assert_eq!(received.try_recv().unwrap().bytes.as_slice(), packet.as_slice());
            }
            for packet in &ordinary {
                send(state, packet);
                assert!(received.try_recv().is_err());
            }
            assert_eq!(state.fabric.hub("org-a", "org-a", "hub").unwrap().stats().rate_limited, 4);
        }
        println!("KVP4 without client certificate: {expected} subject unicasts to bridge queue; next refused");
    }

    #[cfg(windows)]
    enum MixedTlsScenario { Directory, LocalEpoch, AdAccount, AdGroup, AdUnavailable, Renewal, SignedDisconnect, Wss, ScopedWithdrawal, SubjectQuota { local: bool, quota: Option<u32> } }

    #[cfg(windows)]
    #[tokio::test]
    async fn commercial_wss_hot_add_password_frames_revocation_and_maintenance() {
        tokio::time::timeout(std::time::Duration::from_secs(20),
            mixed_tls_commercial_fabric(MixedTlsScenario::Wss)).await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn signed_local_withdrawal_preserves_live_witness_traffic_and_refuses_readmission() {
        tokio::time::timeout(std::time::Duration::from_secs(20),
            mixed_tls_commercial_fabric(MixedTlsScenario::ScopedWithdrawal)).await.unwrap();
    }

    #[cfg(windows)]
    async fn mixed_tls_commercial_fabric(scenario: MixedTlsScenario) {
        use kvp_policy::production::{self, ApprovedAction, Checkpoint, Operation, ProductionPolicyFiles};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair as RcKey, KeyUsagePurpose, SerialNumber, date_time_ymd};
        use rustls::pki_types::{CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use std::time::Duration;
        let scoped_withdrawal = matches!(scenario, MixedTlsScenario::ScopedWithdrawal);
        let local_account = scoped_withdrawal ||
            matches!(scenario, MixedTlsScenario::LocalEpoch | MixedTlsScenario::SubjectQuota { local: true, .. });
        let wss = matches!(scenario, MixedTlsScenario::Wss);
        let ad_account = wss || matches!(scenario, MixedTlsScenario::AdAccount | MixedTlsScenario::SubjectQuota { local: false, .. });
        let ad_unavailable = matches!(scenario, MixedTlsScenario::AdUnavailable);
        let ad_group = (ad_unavailable || matches!(scenario, MixedTlsScenario::AdGroup)).then_some("S-1-5-21-1-2-3-2001");
        let renewal = matches!(scenario, MixedTlsScenario::Renewal);
        let signed_disconnect = matches!(scenario, MixedTlsScenario::SignedDisconnect);
        let revocation_compiler = renewal.then(|| {
            std::env::var_os("KVP_TEST_GROUP_RIGHTS_ASSEMBLY").map(|assembly| (assembly, "--plan-group-rights-fixture"))
                .or_else(|| std::env::var_os("KVP_TEST_ACCOUNT_REVOCATION_ASSEMBLY").map(|assembly| (assembly, "--plan-revocation-fixture")))
        }).flatten();
        let now = crate::unix_now().unwrap();
        let initial_expiry = now + if renewal { 10 } else { 600 };
        let ca_key = RcKey::generate().unwrap();
        let mut cp = CertificateParams::new(Vec::<String>::new()).unwrap();
        cp.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        cp.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = cp.self_signed(&ca_key).unwrap();
        let issue = |name: &str, usage| {
            let key = RcKey::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.into()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, name);
            params.extended_key_usages = vec![usage];
            (params.signed_by(&key, &ca, &ca_key).unwrap().der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()))
        };
        let (server_cert, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
        let (client_cert, client_key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
        let witness = scoped_withdrawal.then(|| issue("witness", ExtendedKeyUsagePurpose::ClientAuth));
        let crl = CertificateRevocationListParams { this_update: date_time_ymd(2020, 1, 1), next_update: date_time_ymd(2040, 1, 1),
            crl_number: SerialNumber::from(1), issuing_distribution_point: None, revoked_certs: vec![], key_identifier_method: KeyIdMethod::Sha256 }.signed_by(&ca, &ca_key).unwrap();
        let sid = if local_account { "local:0123456789abcdef0123456789abcdef" } else { "S-1-5-21-1-2-3-1001" };
        let username = if local_account { "local\\user" } else { "user" };
        let mut signed_policy = serde_json::json!({"version":2,"lab_only":false,"organization_id":"org-a","revision":1,
            "issued_at":now-1,"expires_at":initial_expiry,"max_sessions":4,"queue_capacity":4,
            "bindings":[{"certificate_der":client_cert.as_ref(),"organization_id":"org-a","hub_id":"hub","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]}],
            "subject_bindings":[{"organization_id":"org-a","hub_id":"hub","subject_sid":sid,"port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2],"allowed_modes":["l2"]}],
            "certificate_mode_grants":[{"hub_id":"hub","certificate_sha256":kvp_policy::fingerprint(client_cert.as_ref()),"allowed_modes":["l2"]}],
            "rules":[{"organization_id":"org-a","hub_id":"hub","from_port":1,"to_port":2},{"organization_id":"org-a","hub_id":"hub","from_port":2,"to_port":1}],"revoked_subjects":[]});
        if let Some((certificate, _)) = &witness {
            signed_policy["bindings"].as_array_mut().unwrap().push(serde_json::json!({
                "certificate_der": certificate.as_ref(), "organization_id": "org-a",
                "hub_id": "hub", "port_id": 3, "vlan_id": 10, "source_mac": [2,0,0,0,0,3]
            }));
            signed_policy["certificate_mode_grants"].as_array_mut().unwrap().push(serde_json::json!({
                "hub_id": "hub", "certificate_sha256": kvp_policy::fingerprint(certificate.as_ref()), "allowed_modes": ["l2"]
            }));
            for (from, to) in [(1, 3), (3, 1)] {
                signed_policy["rules"].as_array_mut().unwrap().push(serde_json::json!({
                    "organization_id": "org-a", "hub_id": "hub", "from_port": from, "to_port": to
                }));
            }
        }
        if ad_account { signed_policy["subject_bindings"][0]["require_directory_freshness"] = true.into(); }
        if let Some(group) = ad_group { signed_policy["subject_bindings"][0]["required_group_sid"] = group.into(); }
        if let MixedTlsScenario::SubjectQuota { quota: Some(quota), .. } = scenario {
            signed_policy["subject_bindings"][0]["max_unicast_frames_per_second"] = quota.into();
        }
        let certificate_subject = "local:abcdef0123456789abcdef0123456789";
        if renewal || signed_disconnect {
            signed_policy["bindings"] = serde_json::json!([]);
            signed_policy["certificate_mode_grants"] = serde_json::json!([]);
            signed_policy["subject_bindings"].as_array_mut().unwrap().push(serde_json::json!({
                "organization_id":"org-a", "hub_id":"hub", "subject_sid":certificate_subject,
                "port_id":1, "vlan_id":10, "source_mac":[2,0,0,0,0,1], "allowed_modes":["l2"],
                "signed_certificate":{"authority_sha256":kvp_policy::fingerprint(ca.der().as_ref()), "common_name":"client"}
            }));
        }
        if revocation_compiler.is_some() { signed_policy["router"] = serde_json::Value::Null; }
        let document = serde_json::to_vec(&signed_policy).unwrap();
        let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let identity = Arc::new(rustls::sign::CertifiedKey::new(vec![server_cert.clone()], rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(server_key)).unwrap()));
        let reserve = || { let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let addr=socket.local_addr().unwrap(); (socket, addr) };
        let (r1, a1) = reserve(); let (r2, a2) = reserve(); drop((r1,r2));
        let directory = kvp_transport_quic::directory_tls::Endpoint::bind(a1, identity.clone(), None).await.unwrap();
        let certificate = kvp_transport_quic::certificate_tls::Endpoint::bind(a2, identity, ca.der().clone(), CertificateRevocationListDer::from(crl.der().to_vec())).await.unwrap();
        let fixture = tempfile::tempdir().unwrap();
        let revision_path = fixture.path().join("policy.state"); let journal_path = fixture.path().join("control.journal");
        std::fs::write(&revision_path, []).unwrap(); std::fs::write(&journal_path, []).unwrap();
        let approve = |operation, policy: &serde_json::Value, bytes: &[u8], base: Option<Checkpoint>| {
            let approval = serde_json::to_vec(&serde_json::json!({
                "version": 2, "mode": "PRODUCTION_NEW_INSTALLATION", "operation": operation,
                "authority_id": "test-authority", "organization_id": "org-a", "owner": "test-owner", "custodian": "test-custodian",
                "approved_at": policy["issued_at"], "expires_at": policy["expires_at"], "policy_sha256": kvp_policy::fingerprint(bytes),
                "profile_sha256": "a".repeat(64), "public_key_sha256": kvp_policy::fingerprint(signer.public_key().as_ref()),
                "base_checkpoint": base, "revocation_review_sha256": "b".repeat(64),
                "excluded_authority_sha256": [], "required_revoked_subjects": [],
            })).unwrap();
            ApprovedAction::parse(&approval, &kvp_policy::fingerprint(&approval), operation, crate::unix_now().unwrap()).unwrap()
        };
        let genesis_approval = approve(Operation::Genesis, &signed_policy, &document, None);
        let genesis = production::issue(&genesis_approval, &document, &[], None, now, |_, sign| sign(&signer)).unwrap();
        let trust = production::genesis_trust(&genesis_approval, &genesis, signer.public_key().as_ref(), now).unwrap();
        let mut history = vec![genesis];
        let trust_bytes = serde_json::to_vec(&trust).unwrap();
        let files = ProductionPolicyFiles {
            history: fixture.path().join("history.json"),
            publication_directory: renewal.then(|| fixture.path().join("publications")),
            trust_anchor: fixture.path().join("trust.json"),
            trust_anchor_sha256: kvp_policy::fingerprint(&trust_bytes),
            checkpoint: fixture.path().join("checkpoint.json"),
            profile_sha256: "a".repeat(64),
        };
        if let Some(directory) = &files.publication_directory {
            std::fs::create_dir(directory).unwrap();
        }
        let pending_checkpoint = fixture.path().join("checkpoint.next");
        let store_files = |history: &[production::Publication]| {
            let exact_checkpoint = history.last().unwrap().checkpoint().unwrap();
            let bytes = serde_json::to_vec(history).unwrap();
            if let Some(directory) = &files.publication_directory {
                let active_history = production::publication_history_path(directory, &exact_checkpoint).unwrap();
                let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(active_history).unwrap();
                std::io::Write::write_all(&mut file, &bytes).unwrap();
                file.sync_all().unwrap();
            } else {
                std::fs::write(&files.history, bytes).unwrap();
            }
            std::fs::write(&pending_checkpoint, serde_json::to_vec(&exact_checkpoint).unwrap()).unwrap();
            std::fs::rename(&pending_checkpoint, &files.checkpoint).unwrap();
        };
        std::fs::write(&files.trust_anchor, trust_bytes).unwrap();
        std::fs::write(&files.history, serde_json::to_vec(&history).unwrap()).unwrap();
        store_files(&history);
        let (mut source, verified) = crate::PolicySource::open_production(files.clone(), revision_path.clone(), &[7; 32]).unwrap();
        let handoff = Arc::new(std::sync::Mutex::new(None::<(ProductionPolicyFiles, Vec<u8>, Vec<u8>)>));
        if scoped_withdrawal {
            let committed = handoff.clone();
            let key = signer.public_key().as_ref().to_vec();
            source.set_local_withdrawal_reader(move |previous, now| {
                let Some((files, document, signature)) = committed.lock().unwrap().take() else { return Ok(None); };
                let policy = files.verify_local_successor(previous, &document, &signature, &key, "org-a", now)?;
                Ok(Some((files, policy)))
            });
        }
        assert_eq!(verified.document(), document);
        let mut server = crate::Server::new_commercial(verified).unwrap();
        server.set_policy_source(source);
        server.enable_control(crate::ControlConfig { organization_id:"org-a".into(), token:"b".repeat(32), journal_path }).unwrap();
        server.register_commercial_tls_listeners(crate::listeners::ListenerConfig::ssl_tls(&[a1,a2]), &[a1,a2], &server_cert).unwrap();
        let listener_path = fixture.path().join("listeners.json");
        if wss {
            let config = crate::listeners::ListenerConfig::ssl_tls(&[a1,a2]);
            std::fs::write(&listener_path, serde_json::to_vec(&config).unwrap()).unwrap();
            server.enable_commercial_listener_append(listener_path.clone(), directory.listening_sockets(), |proposed| {
                let addresses: Vec<_> = proposed.listeners.iter().map(|spec| std::net::SocketAddr::new(spec.bind, spec.port)).collect();
                proposed.matches_commercial(&addresses, 2)
            }).unwrap();
        }
        let status = if signed_disconnect || wss {
            let service = server.status_service_commercial(StatusConfig { organization_id: "org-a".into(), token: "a".repeat(32), port: 0 }).unwrap();
            let listener = service.bind().await.unwrap();
            Some((listener.local_addr().unwrap(), tokio::spawn(service.serve(listener))))
        } else { None };
        let access = Arc::new(std::sync::Mutex::new(crate::directory_broker::FixtureAccess {
            scope: ("org-a", "hub", 2),
            epoch: "a".repeat(32), allowed_checks: 0, denied_checks: 0, directory_enabled: true,
            directory_unavailable: false,
            expected_group_sid: ad_group.map(str::to_owned),
        }));
        let broker = if local_account || ad_account || ad_group.is_some() {
            crate::directory_broker::Broker::local_fixture(username, b"password", sid, access.clone())
        } else {
            crate::directory_broker::Broker::fixture(username, b"password", sid)
        };
        let engine_state = server.state.clone();
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let engine = tokio::spawn(server.run_commercial_mixed(directory, certificate, broker, vec![], Some("org-a".into()), async move { let _=shutdown.await; }));
        let mut roots = rustls::RootCertStore::empty(); roots.add(ca.der().clone()).unwrap();
        let mut password_config = rustls::ClientConfig::builder().with_root_certificates(roots.clone()).with_no_client_auth();
        password_config.alpn_protocols = vec![b"kermaria/4".to_vec()];
        let password_client = tokio_rustls::TlsConnector::from(Arc::new(password_config));
        let mut cert_config = rustls::ClientConfig::builder().with_root_certificates(roots.clone()).with_client_auth_cert(vec![client_cert], client_key.into()).unwrap();
        cert_config.alpn_protocols = vec![b"kermaria/5".to_vec()];
        let cert_client = tokio_rustls::TlsConnector::from(Arc::new(cert_config));
        let mut anonymous_config = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        anonymous_config.alpn_protocols = vec![b"kermaria/5".to_vec()];
        let anonymous = tokio_rustls::TlsConnector::from(Arc::new(anonymous_config));
        let name = || ServerName::try_from("localhost").unwrap();
        let password_request = |hub: &str, password: &str, nonce: u8| {
            let mut wire = b"KVP4\0\x04\x02\x05\x03".to_vec();
            wire.extend_from_slice(&(username.len() as u16).to_be_bytes());
            wire.extend_from_slice(&(password.len() as u16).to_be_bytes());
            wire.extend_from_slice(&[nonce;16]);
            wire.extend_from_slice(format!("org-a{hub}{username}{password}").as_bytes());
            wire
        };
        if wss {
            use futures_util::{SinkExt, StreamExt};
            use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
            let (admin, status_task) = status.unwrap();
            let read = "a".repeat(32);
            let control = "b".repeat(32);
            let listeners = "/internal/v1/listeners?organization=org-a";
            let maintenance = "/internal/v1/admission-maintenance?organization=org-a";
            let parse = |response: String| {
                assert!(response.starts_with("HTTP/1.1 200"));
                serde_json::from_str::<serde_json::Value>(response.split_once("\r\n\r\n").unwrap().1).unwrap()
            };
            // Keep a raw certificate session open throughout the hot addition.
            let mut cert = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
            let mut request = b"KVP5\0\x05\x02\x05\x03".to_vec();
            request.extend_from_slice(&[2; 16]);
            request.extend_from_slice(b"org-ahub");
            cert.write_all(&request).await.unwrap();
            let mut reply = [0; 109];
            cert.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..4], b"KVA5");

            let (reserved, a3) = reserve();
            let mut updated = crate::listeners::ListenerConfig::ssl_tls(&[a1, a2, a3]);
            updated.listeners[2].transport = "wss_data".into();
            updated.revision = 2;
            let body = serde_json::to_string(&updated).unwrap();
            assert!(body_request("PUT", admin, &read, listeners, &body).await.starts_with("HTTP/1.1 401"));
            assert!(body_request("PUT", admin, &control, listeners, &body).await.starts_with("HTTP/1.1 409"));
            drop(reserved);
            let applied = parse(body_request("PUT", admin, &control, listeners, &body).await);
            assert_eq!(applied["revision"], 2);
            assert_eq!(serde_json::from_slice::<crate::listeners::ListenerConfig>(
                &std::fs::read(&listener_path).unwrap()).unwrap(), updated);
            assert!(body_request("PUT", admin, &control, listeners, &body).await.starts_with("HTTP/1.1 409"));
            let observed = parse(get_request(admin, &read, listeners).await);
            assert_eq!(observed["listeners"][2]["type"], "wss_data");
            assert_eq!(observed["listeners"][2]["state"], "listening");
            let identity_status = "/internal/v1/server-certificate?organization=org-a";
            let loaded = parse(get_request(admin, &read, identity_status).await);
            assert_eq!(loaded["certificateSha256"], kvp_policy::fingerprint(server_cert.as_ref()));
            assert!(get_request(admin, &"c".repeat(32), identity_status).await.starts_with("HTTP/1.1 401"));
            assert!(password_client.connect(name(), tokio::net::TcpStream::connect(a3).await.unwrap()).await.is_err());

            let mut config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates({ let mut roots = rustls::RootCertStore::empty(); roots.add(ca.der().clone()).unwrap(); roots })
                .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            assert!(connector.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.is_err());
            let open = || async {
                let tls = connector.connect(name(), tokio::net::TcpStream::connect(a3).await.unwrap()).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"http/1.1".as_slice()));
                let mut req = format!("wss://localhost:{}/kermaria/data/v1", a3.port()).into_client_request().unwrap();
                req.headers_mut().insert("Sec-WebSocket-Protocol", "kermaria-data-v1".parse().unwrap());
                let (peer, response) = tokio_tungstenite::client_async(req, tls).await.unwrap();
                assert_eq!(response.headers()["Sec-WebSocket-Protocol"], "kermaria-data-v1");
                peer
            };
            let admit = |nonce| async move {
                let mut peer = open().await;
                peer.send(Message::Binary(password_request("hub", "password", nonce).into())).await.unwrap();
                let Some(Ok(Message::Binary(reply))) = peer.next().await else { panic!("missing KVA4 admission") };
                assert_eq!(&reply[..4], b"KVA4");
                assert_eq!(&reply[9..25], &[nonce; 16]);
                assert_eq!(&reply[41..49], &1u64.to_be_bytes());
                assert_eq!(&reply[101..], b"org-ahub");
                (peer, reply[25..41].to_vec())
            };
            let (mut peer, initial) = admit(3u8).await;
            let mut packet = vec![0; 62];
            packet[..2].copy_from_slice(&60u16.to_be_bytes());
            packet[2..16].copy_from_slice(&[2,0,0,0,0,1, 2,0,0,0,0,2, 0x88,0xb5]);
            peer.send(Message::Binary(packet.clone().into())).await.unwrap();
            let mut delivered = [0; 62];
            cert.read_exact(&mut delivered).await.unwrap();
            assert_eq!(&delivered[..], &packet);
            let mut reverse = packet.clone();
            reverse[7] = 2;
            reverse[13] = 1;
            cert.write_all(&reverse).await.unwrap();
            let mut received = Vec::new();
            while received.len() < reverse.len() {
                let Some(Ok(Message::Binary(frame))) = peer.next().await else { panic!("missing WSS Ethernet payload") };
                received.extend_from_slice(&frame);
            }
            assert_eq!(received, reverse);
            let state = parse(get_request(admin, &read, "/internal/v1/status?organization=org-a").await);
            assert!(state["sessions"].as_array().unwrap().iter().any(|session|
                session["portId"] == 2 && session["transport"] == "wss_data" && session["listenerId"] == "ssl-tls-2"));
            assert_eq!(parse(get_request(admin, &control, maintenance).await)["activeSessions"], 2);
            access.lock().unwrap().directory_enabled = false;
            assert!(matches!(peer.next().await, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
            let mut denied = open().await;
            denied.send(Message::Binary(password_request("hub", "password", 4).into())).await.unwrap();
            assert!(matches!(denied.next().await, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
            access.lock().unwrap().directory_enabled = true;
            let mut replay = open().await;
            replay.send(Message::Binary(password_request("hub", "password", 3).into())).await.unwrap();
            assert!(matches!(replay.next().await, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
            let (mut again, current) = admit(5u8).await;
            assert_ne!(initial, current);
            again.send(Message::Binary(packet.clone().into())).await.unwrap();
            cert.read_exact(&mut delivered).await.unwrap();
            assert_eq!(&delivered[..], &packet);
            let drain = serde_json::json!({"organization":"org-a","baseRevision":0,"admission":"draining",
                "disconnectExisting":true,"reasonHash":"f".repeat(64),"key":"40000000-0000-0000-0000-000000000004"}).to_string();
            let drained = parse(body_request("PUT", admin, &control, maintenance, &drain).await);
            assert_eq!(drained["activeSessions"], 0);
            assert!(matches!(again.next().await, None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
            assert!(cert.read_exact(&mut delivered).await.is_err());
            stop.send(()).unwrap();
            engine.await.unwrap();
            status_task.abort();
            return;
        }
        let mut dir = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
        dir.write_all(&password_request("hub", "password", 1)).await.unwrap();
        let mut cert = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
        let mut wire = b"KVP5\0\x05\x02\x05\x03".to_vec(); wire.extend_from_slice(&[2;16]); wire.extend_from_slice(b"org-ahub"); cert.write_all(&wire).await.unwrap();
        let mut reply = [0;109];
        tokio::time::timeout(std::time::Duration::from_secs(5), dir.read_exact(&mut reply)).await.unwrap().unwrap(); assert_eq!(&reply[..4], b"KVA4");
        tokio::time::timeout(std::time::Duration::from_secs(5), cert.read_exact(&mut reply)).await.unwrap().unwrap(); assert_eq!(&reply[..4], b"KVA5");
        if let MixedTlsScenario::SubjectQuota { quota, .. } = scenario {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if engine_state.lock().unwrap().sessions.get(&("org-a".into(), "hub".into(), 2))
                        .is_some_and(crate::ActiveSession::is_admitted_now) { break; }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.unwrap();
            check_subject_bridge_quota(&mut engine_state.lock().unwrap(), quota);
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), engine).await.unwrap().unwrap();
            return;
        }
        let mut packet = [0;62]; packet[..2].copy_from_slice(&60u16.to_be_bytes());
        packet[2..16].copy_from_slice(&[2,0,0,0,0,1, 2,0,0,0,0,2, 0x88,0xb5]);
        dir.write_all(&packet).await.unwrap(); let mut received=[0;62];
        tokio::time::timeout(std::time::Duration::from_secs(5), cert.read_exact(&mut received)).await.unwrap().unwrap(); assert_eq!(received,packet);
        if let Some((certificate, key)) = witness {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der().clone()).unwrap();
            let mut config = rustls::ClientConfig::builder().with_root_certificates(roots)
                .with_client_auth_cert(vec![certificate], key.into()).unwrap();
            config.alpn_protocols = vec![b"kermaria/5".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let mut survivor = connector.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
            let mut request = b"KVP5\0\x05\x02\x05\x03".to_vec();
            request.extend_from_slice(&[21; 16]);
            request.extend_from_slice(b"org-ahub");
            survivor.write_all(&request).await.unwrap();
            let mut certificate_reply = [0; 109];
            survivor.read_exact(&mut certificate_reply).await.unwrap();
            assert_eq!(&certificate_reply[..4], b"KVA5");

            let survivor_keys = [1, 3].map(|port| ("org-a".into(), "hub".into(), port));
            let generations = {
                let state = engine_state.lock().unwrap();
                survivor_keys.each_ref().map(|key| state.sessions[key].generation)
            };
            let mut next = signed_policy.clone();
            next["revision"] = 2.into();
            next["issued_at"] = crate::unix_now().unwrap().into();
            next["subject_bindings"] = serde_json::json!([]);
            next["rules"].as_array_mut().unwrap().retain(|rule| rule["from_port"] != 2 && rule["to_port"] != 2);
            let next_document = serde_json::to_vec(&next).unwrap();
            let base = history[0].checkpoint().unwrap();
            let advance = approve(Operation::Advance, &next, &next_document, Some(base.clone()));
            let publication = production::issue(&advance, &next_document, &history, Some(&trust),
                crate::unix_now().unwrap(), |_, sign| sign(&signer)).unwrap();
            let next_files = ProductionPolicyFiles {
                history: fixture.path().join("withdrawal-history.json"),
                checkpoint: fixture.path().join("withdrawal-checkpoint.json"),
                ..files.clone()
            };
            std::fs::write(&next_files.checkpoint, serde_json::to_vec(&publication.checkpoint().unwrap()).unwrap()).unwrap();
            history.push(publication);
            std::fs::write(&next_files.history, serde_json::to_vec(&history).unwrap()).unwrap();
            let next_signature = signer.sign(&next_document).as_ref().to_vec();
            *handoff.lock().unwrap() = Some((next_files, next_document, next_signature));
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if engine_state.lock().unwrap().policy.revision == 2 { break; }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }).await.unwrap();
            {
                let state = engine_state.lock().unwrap();
                assert_eq!(state.sessions.len(), 2);
                for (key, generation) in survivor_keys.iter().zip(generations) {
                    assert_eq!(state.sessions[key].generation, generation);
                    assert!(state.sessions[key].admitted);
                }
            }
            assert!(tokio::time::timeout(Duration::from_secs(3), dir.read_exact(&mut received)).await.unwrap().is_err());
            // The broker still grants the credential in this fixture. The committed
            // signed policy must independently deny a new admission of this subject.
            let mut denied = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
            denied.write_all(&password_request("hub", "password", 22)).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(3), denied.read_exact(&mut reply)).await.unwrap().is_err());

            let mut surviving_frame = [0u8; 62];
            surviving_frame[..2].copy_from_slice(&60u16.to_be_bytes());
            surviving_frame[2..8].copy_from_slice(&[2,0,0,0,0,3]);
            surviving_frame[8..14].copy_from_slice(&[2,0,0,0,0,1]);
            surviving_frame[14..16].copy_from_slice(&[0x88,0xb5]);
            cert.write_all(&surviving_frame).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), survivor.read_exact(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, surviving_frame);
            surviving_frame[2..8].copy_from_slice(&[2,0,0,0,0,1]);
            surviving_frame[8..14].copy_from_slice(&[2,0,0,0,0,3]);
            survivor.write_all(&surviving_frame).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), cert.read_exact(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, surviving_frame);
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), engine).await.unwrap().unwrap();
            return;
        }
        if ad_unavailable {
            assert!(access.lock().unwrap().allowed_checks > 0);
            access.lock().unwrap().directory_unavailable = true;
            let mut denied = password_client
                .connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap())
                .await.unwrap();
            denied.write_all(&password_request("hub", "password", 7)).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(5), denied.read_exact(&mut reply))
                .await.unwrap().is_err(), "outage granted a new directory admission");
            let maximum_age = u64::from(crate::local_session_access::AD_MAX_STALE_SECONDS);
            assert!(tokio::time::timeout(Duration::from_secs(maximum_age + 3), dir.read_exact(&mut received))
                .await.unwrap().is_err(), "outage retained expired directory rights");
            assert_eq!(engine_state.lock().unwrap().sessions.len(), 1);
            access.lock().unwrap().directory_unavailable = false;
            let mut recovered = password_client
                .connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap())
                .await.unwrap();
            recovered.write_all(&password_request("hub", "password", 8)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), recovered.read_exact(&mut reply))
                .await.unwrap().unwrap();
            assert_eq!(&reply[..4], b"KVA4");
            recovered.write_all(&packet).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), cert.read_exact(&mut received))
                .await.unwrap().unwrap();
            assert_eq!(received, packet);
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), engine).await.unwrap().unwrap();
            return;
        }
        if ad_account || ad_group.is_some() {
            assert!(access.lock().unwrap().allowed_checks > 0);
            access.lock().unwrap().directory_enabled = false;
            assert!(tokio::time::timeout(Duration::from_secs(5), dir.read_exact(&mut received)).await.unwrap().is_err());
            assert_eq!(engine_state.lock().unwrap().sessions.len(), 1);
            let mut rejected = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
            rejected.write_all(&password_request("hub", "password", 7)).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(5), rejected.read_exact(&mut reply)).await.unwrap().is_err());
            assert!(access.lock().unwrap().denied_checks >= 2);
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), engine).await.unwrap().unwrap();
            return;
        }
        if let Some((address, status_task)) = status {
            let token = "b".repeat(32);
            let snapshot = |account| {
                let request_path = format!("/internal/v1/effective-sessions?organization=org-a&include_local_account={account}");
                let token = token.clone();
                async move {
                    let response = get_request(address, &token, &request_path).await;
                    assert!(response.starts_with("HTTP/1.1 200"));
                    let value: serde_json::Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
                    value["sessions"].as_array().unwrap().clone()
                }
            };
            let ports = || async {
                let response = get_request(address, &"a".repeat(32), "/internal/v1/status?organization=org-a").await;
                assert!(response.starts_with("HTTP/1.1 200"));
                let value: serde_json::Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
                assert!(!response.contains(certificate_subject) && !response.contains(sid));
                value["hubs"][0]["ports"].as_array().unwrap().clone()
            };
            let current = ports().await;
            assert_eq!(current.len(), 2);
            assert_eq!(current[0]["id"], 1);
            assert_eq!(current[1]["id"], 2);
            assert!(current.iter().all(|port| port["state"] == "connected"));
            let before = snapshot(true).await;
            let named = before.iter().find(|session| session["portId"] == 1).unwrap();
            assert_eq!(named["local_account_id"], certificate_subject);
            assert_eq!(named["identity_type"], "certificate");
            assert!(snapshot(false).await.iter().all(|session| session.get("local_account_id").is_none()));
            let generation = named["generation"].as_str().unwrap();
            let command = |key: &str| serde_json::json!({"organization":"org-a", "id":"hub",
                "name":format!("1-{generation}"),"reasonHash":"a".repeat(64),"key":key}).to_string();
            let disconnect = |body: &str| {
                let token = token.clone();
                let body = body.to_owned();
                async move { post_request(address, &token, "/internal/v1/sessions/disconnect", &body).await }
            };
            let original = command("11111111-1111-4111-8111-111111111111");
            let response = disconnect(&original).await;
            assert!(response.starts_with("HTTP/1.1 200") && response.contains("\"disconnected\""));
            assert!(tokio::time::timeout(Duration::from_secs(5), cert.read_exact(&mut received)).await.unwrap().is_err());
            let after = snapshot(true).await;
            assert_eq!(after.len(), 1);
            assert_eq!(after[0]["portId"], 2);
            let current = ports().await;
            assert_eq!(current[0]["state"], "disconnected");
            assert_eq!(current[1]["state"], "connected");

            let mut next = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
            let mut wire = b"KVP5\0\x05\x02\x05\x03".to_vec();
            wire.extend_from_slice(&[10; 16]);
            wire.extend_from_slice(b"org-ahub");
            next.write_all(&wire).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), next.read_exact(&mut reply)).await.unwrap().unwrap();
            assert_eq!(&reply[..4], b"KVA5");
            let replay = disconnect(&original).await;
            assert!(replay.starts_with("HTTP/1.1 200") && replay.contains("\"replayed\""));
            let stale = command("22222222-2222-4222-8222-222222222222");
            assert!(disconnect(&stale).await.starts_with("HTTP/1.1 409"));
            let reconnected = snapshot(true).await;
            let named = reconnected.iter().find(|session| session["portId"] == 1).unwrap();
            assert_eq!(named["local_account_id"], certificate_subject);
            assert_ne!(named["generation"], generation);
            assert!(ports().await.iter().all(|port| port["state"] == "connected"));
            dir.write_all(&packet).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), next.read_exact(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, packet);
            stop.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), engine).await.unwrap().unwrap();
            status_task.abort();
            return;
        }
        if renewal {
            assert_eq!(u64::from_be_bytes(reply[49..57].try_into().unwrap()), initial_expiry);
            let original_epoch = engine_state.lock().unwrap().epoch;
            let generations: Vec<_> = engine_state.lock().unwrap().sessions.values()
                .map(|session| session.generation).collect();
            assert_eq!(generations.len(), 2);
            let mut publish = |candidate: &serde_json::Value| {
                let bytes = serde_json::to_vec(candidate).unwrap();
                let base = history.last().unwrap().checkpoint().unwrap();
                let approval = approve(Operation::Advance, candidate, &bytes, Some(base));
                let publication = production::issue(&approval, &bytes, &history, Some(&trust),
                    crate::unix_now().unwrap(), |_, sign| sign(&signer)).unwrap();
                history.push(publication);
                store_files(&history);
                bytes
            };
            let renewed_expiry = now + 600;
            signed_policy["revision"] = 2.into();
            signed_policy["issued_at"] = crate::unix_now().unwrap().into();
            signed_policy["expires_at"] = renewed_expiry.into();
            let next_document = publish(&signed_policy);
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if engine_state.lock().unwrap().policy.revision == 2 { break; }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.expect("the engine must observe the verified renewal");
            {
                let state = engine_state.lock().unwrap();
                assert_eq!(state.policy_document, next_document);
                assert_eq!(state.epoch, original_epoch);
                assert_eq!(state.sessions.values().map(|s| s.generation).collect::<Vec<_>>(), generations);
                assert!(state.sessions.values().all(|s| s.admitted && s.admission_expires_at == Some(initial_expiry)));
            }
            dir.write_all(&packet).await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), cert.read_exact(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, packet);
            let (directory_closed, certificate_closed) = tokio::join!(
                tokio::time::timeout(Duration::from_secs(12), dir.read_exact(&mut received)),
                tokio::time::timeout(Duration::from_secs(12), cert.read_exact(&mut reply)),
            );
            assert!(directory_closed.expect("old KVP4 admission must expire").is_err());
            assert!(certificate_closed.expect("old KVP5 admission must expire").is_err());
            assert!(crate::unix_now().unwrap() >= initial_expiry);
            let mut reconnected = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
            reconnected.write_all(&password_request("hub", "password", 7)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), reconnected.read_exact(&mut reply)).await.unwrap().unwrap();
            assert_eq!(u64::from_be_bytes(reply[41..49].try_into().unwrap()), 2);
            assert_eq!(u64::from_be_bytes(reply[49..57].try_into().unwrap()), renewed_expiry);
            let certificate_request = |nonce| {
                let mut request = b"KVP5\0\x05\x02\x05\x03".to_vec();
                request.extend_from_slice(&[nonce; 16]);
                request.extend_from_slice(b"org-ahub");
                request
            };
            let mut certificate_reconnected = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
            certificate_reconnected.write_all(&certificate_request(8)).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), certificate_reconnected.read_exact(&mut reply)).await.unwrap().unwrap();
            assert_eq!(&reply[..4], b"KVA5");
            reconnected.write_all(&packet).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), certificate_reconnected.read_exact(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, packet);

            if let Some((assembly, planner)) = revocation_compiler.as_ref() {
                let current = fixture.path().join("loaded-policy.json");
                let proposed = fixture.path().join("withdrawn-account.json");
                std::fs::write(&current, &next_document).unwrap();
                let result = std::process::Command::new("dotnet").arg(assembly)
                    .arg(planner).arg(&current).arg("hub").arg(certificate_subject).arg(&proposed)
                    .output().expect("the .NET policy planner should run");
                assert!(result.status.success(), "the .NET policy planner refused the fixture: {}", String::from_utf8_lossy(&result.stderr));
                let before = signed_policy;
                signed_policy = serde_json::from_slice(&std::fs::read(proposed).unwrap()).unwrap();
                assert_eq!(signed_policy["subject_bindings"], serde_json::json!([before["subject_bindings"][0].clone()]));
                assert_eq!(signed_policy["revoked_subjects"], before["revoked_subjects"]);
                assert_eq!(signed_policy["expires_at"], before["expires_at"]);
                assert_eq!(signed_policy["rules"], serde_json::json!([]));
            } else {
                signed_policy["revision"] = 3.into();
                signed_policy["issued_at"] = crate::unix_now().unwrap().into();
                signed_policy["expires_at"] = (renewed_expiry + 60).into();
                signed_policy["subject_bindings"].as_array_mut().unwrap().retain(|binding| binding["subject_sid"] != certificate_subject);
                let revoked = kvp_policy::subject_hash("org-a", certificate_subject).unwrap();
                signed_policy["revoked_subjects"] = serde_json::json!([revoked.iter().map(|byte| format!("{byte:02x}")).collect::<String>()]);
                signed_policy["rules"] = serde_json::json!([]);
            }
            publish(&signed_policy);
            assert!(tokio::time::timeout(Duration::from_secs(5), reconnected.read_exact(&mut received)).await
                .expect("a rights change must close the former session").is_err());
            assert!(tokio::time::timeout(Duration::from_secs(5), certificate_reconnected.read_exact(&mut received)).await
                .expect("revocation must close the signed certificate session").is_err());
            let state = engine_state.lock().unwrap();
            assert_eq!(state.policy.revision, 3);
            assert_ne!(state.epoch, original_epoch);
            assert!(state.sessions.is_empty());
            drop(state);
            let mut after_revocation = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
            after_revocation.write_all(&certificate_request(9)).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_secs(5), after_revocation.read_exact(&mut reply)).await
                .expect("the revoked account must be denied on a fresh TLS connection").is_err());
            if revocation_compiler.is_some() {
                let mut preserved = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
                preserved.write_all(&password_request("hub", "password", 10)).await.unwrap();
                tokio::time::timeout(Duration::from_secs(5), preserved.read_exact(&mut reply)).await.unwrap().unwrap();
                assert_eq!(&reply[..4], b"KVA4");
                assert_eq!(u64::from_be_bytes(reply[41..49].try_into().unwrap()), 3);
            }
            // This historical checkpoint still resolves to a valid signed chain,
            // but the running engine has already durably accepted its successor.
            std::fs::write(&pending_checkpoint, serde_json::to_vec(&history[1].checkpoint().unwrap()).unwrap()).unwrap();
            std::fs::rename(&pending_checkpoint, &files.checkpoint).unwrap();
            tokio::time::timeout(Duration::from_secs(5), engine).await.expect("checkpoint rollback must stop admission").unwrap();
            drop(stop);
            tokio::time::timeout(Duration::from_secs(3), async {
                while tokio::net::TcpStream::connect(a1).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.expect("the listener must close after a checkpoint rollback");
            drop(engine_state);
            assert!(matches!(crate::PolicySource::open_production(files.clone(), revision_path, &[7; 32]), Err(kvp_policy::Error::Replay)));
            return;
        }
        if local_account {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while access.lock().unwrap().allowed_checks == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }).await.expect("initial epoch must be confirmed by a recheck");
            access.lock().unwrap().epoch = "b".repeat(32);
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    let denied = access.lock().unwrap().denied_checks > 0;
                    let removed = !engine_state.lock().unwrap().sessions.contains_key(&("org-a".into(), "hub".into(), 2));
                    if denied && removed { break; }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }).await.expect("changed epoch must be denied and the engine session removed");
            assert!(tokio::time::timeout(std::time::Duration::from_secs(5), dir.read_exact(&mut received)).await.unwrap().is_err());
            let previous_allowed_checks = access.lock().unwrap().allowed_checks;
            let mut renewed = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
            renewed.write_all(&password_request("hub", "password", 7)).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), renewed.read_exact(&mut reply)).await.unwrap().unwrap();
            assert_eq!(&reply[..4], b"KVA4");
            renewed.write_all(&packet).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(5), cert.read_exact(&mut received)).await.unwrap().unwrap();
            assert_eq!(received, packet);
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while access.lock().unwrap().allowed_checks == previous_allowed_checks {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }).await.expect("the new epoch must be confirmed by a recheck");
            dir = renewed;
        }
        // Signed scope and the broker both deny before any KVA4 is returned.
        for (hub, password, nonce) in [("hub", "badpass!", 3u8), ("bad", "password", 4u8)] {
            let mut rejected = password_client.connect(name(), tokio::net::TcpStream::connect(a1).await.unwrap()).await.unwrap();
            rejected.write_all(&password_request(hub, password, nonce)).await.unwrap();
            assert!(tokio::time::timeout(std::time::Duration::from_secs(5), rejected.read_exact(&mut reply)).await.unwrap().is_err());
        }
        let mut rejected = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
        let mut wire = b"KVP5\0\x05\x02\x05\x03".to_vec(); wire.extend_from_slice(&[5;16]); wire.extend_from_slice(b"org-abad");
        rejected.write_all(&wire).await.unwrap();
        assert!(tokio::time::timeout(std::time::Duration::from_secs(5), rejected.read_exact(&mut reply)).await.unwrap().is_err());
        let result = anonymous.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await;
        if let Ok(mut stream) = result { assert!(tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut reply)).await.unwrap().is_err()); }
        let cross = password_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await;
        if let Ok(mut stream) = cross { assert!(tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut reply)).await.unwrap().is_err()); }
        drop((dir, cert));
        // Wait until both disconnects have removed their shared fabric ports.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if engine_state.lock().unwrap().sessions.is_empty() { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap();
        let mut reconnected = cert_client.connect(name(), tokio::net::TcpStream::connect(a2).await.unwrap()).await.unwrap();
        let mut wire = b"KVP5\0\x05\x02\x05\x03".to_vec(); wire.extend_from_slice(&[6;16]); wire.extend_from_slice(b"org-ahub");
        reconnected.write_all(&wire).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), reconnected.read_exact(&mut reply)).await.unwrap().unwrap();
        assert_eq!(&reply[..4], b"KVA5");
        drop(reconnected); stop.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), engine).await.unwrap().unwrap();
    }

    async fn request(address: std::net::SocketAddr, token: &str, organization: &str) -> String {
        get_request(
            address,
            token,
            &format!("/internal/v1/status?organization={organization}"),
        )
        .await
    }

    async fn ingress_request(address: std::net::SocketAddr, organization: &str, token: &str, nonce: &str, extra: &str) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, token.as_bytes());
        let mut mac = ring::hmac::Context::with_key(&key);
        mac.update(b"KVP ingress request v1\0");
        mac.update(&[1; 32]);
        mac.update(organization.as_bytes());
        let proof: String = mac.sign().as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if organization == "org-a" && token == "a".repeat(32) {
            assert_eq!(proof, "94ed78e5602ccd659742af69b50572b20ff7cbb822be7e81839dbd77ebb3b9ae");
        }
        let message = format!("GET /internal/v1/ingress-observation?organization={organization} HTTP/1.1\r\nHost: localhost\r\nx-kvp-ingress-nonce: {nonce}\r\nx-kvp-ingress-proof: {proof}\r\n{extra}Connection: close\r\n\r\n");
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(message.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_to_end(&mut response)).await.unwrap().unwrap();
        String::from_utf8(response).unwrap()
    }

    fn verify_with_dotnet(dll: std::ffi::OsString, status: std::net::SocketAddr,
        backend: std::net::SocketAddr, digest: &str) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let mut client = Command::new("dotnet")
            .arg(dll)
            .arg("--verify-rust-observation")
            .arg(status.port().to_string()).arg(backend.ip().to_string())
            .arg(backend.port().to_string()).arg("1").arg(digest)
            .stdin(Stdio::piped())
            .spawn().expect("start .NET ingress probe test");
        let mut input = client.stdin.take().unwrap();
        writeln!(input, "{}", "c".repeat(32)).unwrap();
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = client.try_wait().unwrap() {
                assert!(status.success(), ".NET ingress probe failed");
                return;
            }
            if Instant::now() >= deadline {
                let _ = client.kill();
                let _ = client.wait();
                panic!(".NET ingress probe timed out");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    async fn get_request(address: std::net::SocketAddr, token: &str, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let message = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(message.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    }

    async fn post_request(
        address: std::net::SocketAddr,
        token: &str,
        path: &str,
        body: &str,
    ) -> String {
        body_request("POST", address, token, path, body).await
    }

    async fn body_request(method: &str, address: std::net::SocketAddr, token: &str, path: &str, body: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let message = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        stream.write_all(message.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn status_is_authenticated_and_scoped_to_one_organization() {
        let policy = Policy {
            version: 2,
            lab_only: true,
            organization_id: "org-a".into(),
            revision: 1,
            issued_at: 1,
            expires_at: u64::MAX,
            revoked_subjects: vec![],
            router: None,
            ethernet_segments: Vec::new(),
            local_account_freshness: Vec::new(),
            ip_access_rules: None,
            peer_unicast_quotas: Vec::new(),
            max_sessions: 2,
            queue_capacity: 2,
            bindings: vec![
                Binding {
                    certificate_der: vec![1],
                    organization_id: "org-a".into(),
                    hub_id: "hub".into(),
                    port_id: 1,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 1],
                    max_unicast_frames_per_second: None,
                },
                Binding {
                    certificate_der: vec![2],
                    organization_id: "org-b".into(),
                    hub_id: "private".into(),
                    port_id: 2,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 2],
                    max_unicast_frames_per_second: None,
                },
            ],
            rules: Vec::<Rule>::new(),
        };
        let mut sessions = BTreeMap::new();
        let (sender, _receiver) = mpsc::channel(1);
        sessions.insert(
            ("org-a".into(), "hub".into(), 1),
            crate::ActiveSession {
                sender,
                generation: [1; 16],
                certificate_sha256: None,
                identity: crate::SessionIdentity::Local,
                admitted: true,
                admission_expires_at: None,
                closer: None,
                transport: "quic_udp",
                listener_id: "quic-0".into(),
            },
        );
        let mut fabric = crate::Fabric::new(2);
        fabric
            .create_hub("org-a", "org-a", "hub", kvp_switch::Limits::default())
            .unwrap();
        // Une trame invalide est réellement traitée et refusée par le commutateur.
        assert!(fabric
            .hub_mut("org-a", "org-a", "hub")
            .unwrap()
            .forward(1, &[1, 2, 3], 0)
            .is_err());
        let engine = Arc::new(Mutex::new(State {
            fabric,
            sessions,
            start: Instant::now(),
            epoch: 0,
            policy: policy.clone(),
            policy_document: vec![],
            policy_signature: vec![],
            verified_policy: None,
            revision_store: None,
            control: None,
            router: None,
            bridge_senders: BTreeMap::new(),
            bridge_counters: BTreeMap::new(),
            delivery_rejections: BTreeMap::new(),
            rate_limit_audit: Default::default(),
            certificate_authority_sha256: None,
            provider_runs: BTreeMap::new(),
            listeners: None,
            commercial_listener: None,
        }));
        let dir = tempfile::tempdir().unwrap();
        #[cfg(windows)]
        std::fs::File::create(dir.path().join("control.log")).unwrap();
        let control_config = || crate::ControlConfig {
            organization_id: "org-a".into(),
            token: "b".repeat(32),
            journal_path: dir.path().join("control.log"),
        };
        engine.lock().unwrap().control =
            Some(crate::control::ControlStore::open(control_config()).unwrap());
        let active = StatusService::new(
            StatusConfig {
                organization_id: "org-a".into(),
                token: "a".repeat(32),
                port: 0,
            },
            policy.clone(),
            engine.clone(),
            true,
        )
        .unwrap();
        let listener = active.bind().await.unwrap();
        let active_address = listener.local_addr().unwrap();
        let active_task = tokio::spawn(active.serve(listener));
        for (path, token) in [
            ("/internal/v1/status?organization=org-a", "a"),
            ("/internal/v1/providers?organization=org-a", "a"),
            ("/internal/v1/effective-sessions?organization=org-a", "b"),
            ("/internal/v1/session-targets?organization=org-a", "b"),
        ] {
            let response = get_request(active_address, &token.repeat(32), path).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            let value: serde_json::Value =
                serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            assert_eq!(value["mode"], "ACTIVE_CANDIDATE");
            if path.starts_with("/internal/v1/status?") {
                assert_eq!(value["version"], 2);
                assert_eq!(value["sessions"][0]["state"], "connected");
                let counters = value["hubs"][0]["counters"].as_object().unwrap();
                assert_eq!(counters.len(), 7);
                assert!(counters.values().all(|v| v.is_string()));
                assert_eq!(counters["received"], "1");
            }
            assert!(get_request(active_address, "wrong", path)
                .await
                .starts_with("HTTP/1.1 401"));
            assert!(get_request(
                active_address,
                &token.repeat(32),
                &path.replace("org-a", "org-b")
            )
            .await
            .starts_with("HTTP/1.1 403"));
        }
        {
            let mut state = engine.lock().unwrap();
            let mut binding = state.policy.bindings[0].clone();
            binding.port_id = 3;
            state.policy.bindings.push(binding);
            let (sender, _receiver) = mpsc::channel(1);
            state.sessions.insert(
                ("org-a".into(), "hub".into(), 3),
                crate::ActiveSession {
                    sender,
                    generation: [3; 16],
                    certificate_sha256: None,
                    identity: crate::SessionIdentity::Local,
                    admitted: true,
                    admission_expires_at: None,
                    closer: None,
                    transport: "local_wintun",
                    listener_id: "local-wintun".into(),
                },
            );
        }
        let local_status = request(active_address, &"a".repeat(32), "org-a").await;
        let local_json: serde_json::Value =
            serde_json::from_str(local_status.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(local_json["hubs"][0]["ports"][1]["state"], "connected");
        assert_eq!(local_json["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(local_json["sessions"][0]["portId"], 1);
        assert_eq!(
            local_json["localPorts"],
            serde_json::json!([{"hubId":"hub","portId":3,"type":"local_wintun"}])
        );
        let targets = get_request(
            active_address,
            &"b".repeat(32),
            "/internal/v1/session-targets?organization=org-a",
        )
        .await;
        let targets_json: serde_json::Value =
            serde_json::from_str(targets.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(targets_json["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(targets_json["sessions"][0]["portId"], 1);
        let local_disconnect = format!("{{\"organization\":\"org-a\",\"id\":\"hub\",\"name\":\"3-{}\",\"reasonHash\":\"{}\",\"key\":\"22222222-2222-2222-2222-222222222222\"}}", "03".repeat(16), "a".repeat(64));
        assert!(post_request(
            active_address,
            &"b".repeat(32),
            "/internal/v1/sessions/disconnect",
            &local_disconnect
        )
        .await
        .starts_with("HTTP/1.1 409"));
        {
            let mut state = engine.lock().unwrap();
            state.sessions.remove(&("org-a".into(), "hub".into(), 3));
            state.policy.bindings.pop();
        }
        assert!(get_request(
            active_address,
            &"a".repeat(32),
            "/internal/v1/session-targets?organization=org-a"
        )
        .await
        .starts_with("HTTP/1.1 401"));
        for path in [
            "/internal/v1/hubs",
            "/internal/v1/enrollments",
            "/internal/v1/providers/plan",
            "/internal/v1/effective-l3",
        ] {
            assert!(post_request(active_address, &"b".repeat(32), path, "{}")
                .await
                .starts_with("HTTP/1.1 404"));
        }
        let body = format!("{{\"organization\":\"org-a\",\"id\":\"hub\",\"name\":\"1-{}\",\"reasonHash\":\"{}\",\"key\":\"11111111-1111-1111-1111-111111111111\"}}", "01".repeat(16), "a".repeat(64));
        assert!(post_request(
            active_address,
            &"a".repeat(32),
            "/internal/v1/sessions/disconnect",
            &body
        )
        .await
        .starts_with("HTTP/1.1 401"));
        assert!(post_request(
            active_address,
            &"b".repeat(32),
            "/internal/v1/sessions/disconnect",
            &body.replace("org-a", "org-b")
        )
        .await
        .starts_with("HTTP/1.1 403"));
        let disconnected = post_request(
            active_address,
            &"b".repeat(32),
            "/internal/v1/sessions/disconnect",
            &body,
        )
        .await;
        assert!(disconnected.starts_with("HTTP/1.1 200"), "{disconnected}");
        let value: serde_json::Value =
            serde_json::from_str(disconnected.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(value["mode"], "ACTIVE_CANDIDATE");
        assert_eq!(value["result"], "disconnected");
        let replay = post_request(
            active_address,
            &"b".repeat(32),
            "/internal/v1/sessions/disconnect",
            &body,
        )
        .await;
        assert!(replay.contains("\"replayed\""));
        active_task.abort();
        let (sender, _receiver) = mpsc::channel(1);
        engine.lock().unwrap().sessions.insert(
            ("org-a".into(), "hub".into(), 1),
            crate::ActiveSession {
                sender,
                generation: [1; 16],
                certificate_sha256: None,
                identity: crate::SessionIdentity::Local,
                admitted: true,
                admission_expires_at: None,
                closer: None,
                transport: "quic_udp",
                listener_id: "quic-0".into(),
            },
        );
        let service = StatusService::new(
            StatusConfig {
                organization_id: "org-a".into(),
                token: "a".repeat(32),
                port: 0,
            },
            policy,
            engine.clone(),
            false,
        )
        .unwrap();
        let listener = service.bind().await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(service.serve(listener));
        assert!(request(address, "wrong", "org-a")
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(request(address, &"a".repeat(32), "org-b")
            .await
            .starts_with("HTTP/1.1 403"));
        let response = request(address, &"a".repeat(32), "org-a").await;
        assert!(response.starts_with("HTTP/1.1 200"));
        let body = response.split("\r\n\r\n").nth(1).unwrap();
        let snapshot: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(snapshot["version"], 2);
        assert_eq!(snapshot["mode"], "LAB_ONLY");
        assert_eq!(snapshot["organization"], "org-a");
        assert_eq!(snapshot["sessions"][0]["portId"], 1);
        assert_eq!(snapshot["hubs"][0]["ports"][0]["state"], "connected");
        assert_eq!(snapshot["hubs"][0]["counters"]["received"], "1");
        assert_eq!(snapshot["hubs"][0]["counters"]["dropped"], "1");
        assert_eq!(snapshot["hubs"][0]["counters"]["receivedBytes"], "3");
        assert_eq!(snapshot["hubs"][0]["counters"]["forwarded"], "0");
        assert!(!response.contains("org-b"));
        assert!(!response.contains("private"));
        let inventory_path = "/internal/v1/providers?organization=org-a";
        assert!(get_request(address, "wrong", inventory_path)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(get_request(
            address,
            &"a".repeat(32),
            "/internal/v1/providers?organization=org-b"
        )
        .await
        .starts_with("HTTP/1.1 403"));
        let inventory = get_request(address, &"a".repeat(32), inventory_path).await;
        let inventory: serde_json::Value =
            serde_json::from_str(inventory.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(inventory["organization"], "org-a");
        assert_eq!(inventory["quicObservedSessions"], 1);
        assert_eq!(inventory["fallback"], false);
        assert_eq!(inventory["providers"][0]["state"], "unavailable");
        assert_eq!(inventory["providers"][1]["state"], "unsupported");
        let evidence_path = "/internal/v1/provider-planning-evidence?organization=org-a";
        assert!(get_request(address, &"a".repeat(32), evidence_path)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(get_request(
            address,
            &"b".repeat(32),
            "/internal/v1/provider-planning-evidence?organization=org-b"
        )
        .await
        .starts_with("HTTP/1.1 403"));
        assert!(get_request(address, &"b".repeat(32), evidence_path)
            .await
            .starts_with("HTTP/1.1 503"));
        let original_policy = engine.lock().unwrap().policy.clone();
        {
            use ring::signature::{Ed25519KeyPair, KeyPair};
            let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
            let mut signed = original_policy.clone();
            signed
                .bindings
                .retain(|binding| binding.organization_id == "org-a");
            let document = serde_json::to_vec(&signed).unwrap();
            let signature = signer.sign(&document);
            let journal = dir.path().join("evidence-revision.log");
            std::fs::File::create(&journal).unwrap();
            let mut store = kvp_policy::RevisionStore::open(
                &journal,
                "org-a",
                signer.public_key().as_ref(),
                &[4; 32],
            )
            .unwrap();
            let verified = kvp_policy::VerifiedPolicy::verify_and_commit(
                &document,
                signature.as_ref(),
                signer.public_key().as_ref(),
                "org-a",
                super::super::unix_now().unwrap(),
                &mut store,
            )
            .unwrap();
            let mut state = engine.lock().unwrap();
            state.policy = verified.policy().clone();
            state.policy_document = verified.document().to_vec();
            state.policy_signature = verified.signature().to_vec();
        }
        let evidence = get_request(address, &"b".repeat(32), evidence_path).await;
        assert!(evidence.starts_with("HTTP/1.1 200"));
        let evidence: serde_json::Value =
            serde_json::from_str(evidence.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(evidence["organization"], "org-a");
        assert_eq!(evidence["policyRevision"], "1");
        assert_eq!(evidence["policyExpiresAt"], u64::MAX.to_string());
        assert_eq!(
            evidence["policySha256"],
            kvp_policy::fingerprint(&engine.lock().unwrap().policy_document)
        );
        assert_eq!(evidence["ownershipSnapshot"], "unavailable");
        assert_eq!(evidence["candidate"], "unavailable");
        assert_eq!(evidence["fallback"], false);
        let owned_session = ("org-a".to_owned(), "hub".to_owned(), 1);
        let certificate_hash = kvp_policy::fingerprint(&[1]);
        let generation = "01".repeat(16);
        let ownership_path = format!("/internal/v1/owned-resources?organization=org-a&hubId=hub&portId=1&certificateSha256={certificate_hash}&revision=1&generation={generation}");
        assert!(get_request(address, &"a".repeat(32), &ownership_path)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(get_request(
            address,
            &"b".repeat(32),
            &ownership_path.replace("org-a", "org-b")
        )
        .await
        .starts_with("HTTP/1.1 403"));
        // No identity was associated with this synthetic session yet.
        assert!(get_request(address, &"b".repeat(32), &ownership_path)
            .await
            .starts_with("HTTP/1.1 403"));
        {
            use ring::digest::{digest, SHA256};
            let mut state = engine.lock().unwrap();
            state
                .sessions
                .get_mut(&owned_session)
                .unwrap()
                .certificate_sha256 = Some(digest(&SHA256, &[1]).as_ref().try_into().unwrap());
        }
        let unavailable = get_request(address, &"b".repeat(32), &ownership_path).await;
        assert!(unavailable.starts_with("HTTP/1.1 200"));
        assert!(unavailable
            .to_ascii_lowercase()
            .contains("cache-control: no-store"));
        let resource_state: serde_json::Value =
            serde_json::from_str(unavailable.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(resource_state["availability"], "unavailable");
        assert_eq!(resource_state["reason"], "ownership_not_observable");
        assert_eq!(resource_state["generation"], generation);
        assert_eq!(resource_state["policyRevision"], "1");
        assert_eq!(resource_state["policySha256"], evidence["policySha256"]);
        assert_eq!(
            resource_state["policyExpiresAt"],
            evidence["policyExpiresAt"]
        );
        assert!(
            resource_state.get("routes").is_none()
                && resource_state.get("dns").is_none()
                && resource_state.get("candidate").is_none()
        );
        for bad in [
            ownership_path.replace("revision=1", "revision=2"),
            ownership_path.replace(&generation, &"02".repeat(16)),
            ownership_path.replace(&certificate_hash, &"0".repeat(64)),
            format!("{ownership_path}&extra=1"),
        ] {
            assert!(!get_request(address, &"b".repeat(32), &bad)
                .await
                .starts_with("HTTP/1.1 200"));
        }
        {
            let mut state = engine.lock().unwrap();
            state.sessions.get_mut(&owned_session).unwrap().admitted = false;
        }
        assert!(get_request(address, &"b".repeat(32), &ownership_path)
            .await
            .starts_with("HTTP/1.1 403"));
        {
            let mut state = engine.lock().unwrap();
            state.sessions.get_mut(&owned_session).unwrap().admitted = true;
            state.policy.revoked_subjects.push(certificate_hash.clone());
        }
        // An inconsistent policy is unavailable even before revocation is evaluated.
        assert!(get_request(address, &"b".repeat(32), &ownership_path)
            .await
            .starts_with("HTTP/1.1 503"));
        {
            let mut state = engine.lock().unwrap();
            state.policy.revoked_subjects.clear();
            state
                .sessions
                .get_mut(&owned_session)
                .unwrap()
                .certificate_sha256 = None;
        }
        {
            let mut state = engine.lock().unwrap();
            state.policy.max_sessions = 1;
        }
        assert!(get_request(address, &"b".repeat(32), evidence_path)
            .await
            .starts_with("HTTP/1.1 503"));
        {
            let mut state = engine.lock().unwrap();
            state.policy.max_sessions = 2;
            state.policy.revision = 2;
        }
        assert!(get_request(address, &"b".repeat(32), evidence_path)
            .await
            .starts_with("HTTP/1.1 503"));
        {
            let mut state = engine.lock().unwrap();
            state.policy.revision = 1;
            state.policy.expires_at = 1;
        }
        assert!(get_request(address, &"b".repeat(32), evidence_path)
            .await
            .starts_with("HTTP/1.1 503"));
        assert!(get_request(address, &"b".repeat(32), &ownership_path)
            .await
            .starts_with("HTTP/1.1 503"));
        {
            let mut state = engine.lock().unwrap();
            state.policy.expires_at = u64::MAX;
            state.policy_signature.clear();
        }
        assert!(get_request(address, &"b".repeat(32), evidence_path)
            .await
            .starts_with("HTTP/1.1 503"));
        assert!(get_request(address, &"b".repeat(32), &ownership_path)
            .await
            .starts_with("HTTP/1.1 503"));
        {
            let mut state = engine.lock().unwrap();
            state.policy_document.clear();
            state.policy = original_policy;
        }
        let effective_path = "/internal/v1/effective-sessions?organization=org-a";
        assert!(get_request(address, &"a".repeat(32), effective_path)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(get_request(
            address,
            &"b".repeat(32),
            "/internal/v1/effective-sessions?organization=org-b"
        )
        .await
        .starts_with("HTTP/1.1 403"));
        let effective = get_request(address, &"b".repeat(32), effective_path).await;
        assert!(effective.starts_with("HTTP/1.1 200"));
        let snapshot: serde_json::Value =
            serde_json::from_str(effective.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(snapshot["revision"], "1");
        assert!(snapshot["sessions"].as_array().unwrap().is_empty());
        assert!(!effective.contains("org-b"));
        let session_key = ("org-a".to_owned(), "hub".to_owned(), 1);
        {
            let mut state = engine.lock().unwrap();
            let session = state.sessions.get_mut(&session_key).unwrap();
            session.certificate_sha256 = Some([7; 32]);
            session.identity = crate::SessionIdentity::Certificate;
        }
        let authenticated = get_request(address, &"b".repeat(32), effective_path).await;
        let authenticated: serde_json::Value =
            serde_json::from_str(authenticated.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(authenticated["sessions"][0]["generation"], "01".repeat(16));
        assert_eq!(authenticated["sessions"][0]["state"], "connected");
        assert_eq!(
            authenticated["sessions"][0]["certificateThumbprint"],
            "07".repeat(32)
        );
        engine
            .lock()
            .unwrap()
            .policy
            .revoked_subjects
            .push("07".repeat(32));
        let revoked = get_request(address, &"b".repeat(32), effective_path).await;
        let revoked: serde_json::Value =
            serde_json::from_str(revoked.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert!(revoked["sessions"].as_array().unwrap().is_empty());
        engine.lock().unwrap().policy.revoked_subjects.clear();
        engine
            .lock()
            .unwrap()
            .sessions
            .get_mut(&session_key)
            .unwrap()
            .admitted = false;
        let pending = get_request(address, &"b".repeat(32), effective_path).await;
        let pending: serde_json::Value =
            serde_json::from_str(pending.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert!(pending["sessions"].as_array().unwrap().is_empty());
        let inventory = get_request(address, &"a".repeat(32), inventory_path).await;
        let inventory: serde_json::Value =
            serde_json::from_str(inventory.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(inventory["quicObservedSessions"], 0);
        engine
            .lock()
            .unwrap()
            .sessions
            .get_mut(&session_key)
            .unwrap()
            .admitted = true;
        async fn call(
            address: std::net::SocketAddr,
            token: &str,
            body: &str,
            path: &str,
        ) -> String {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let message = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(message.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            String::from_utf8(response).unwrap()
        }
        async fn create(address: std::net::SocketAddr, token: &str, body: &str) -> String {
            call(address, token, body, "/internal/v1/hubs").await
        }
        use base64::Engine as _;
        let cert_key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client.test".into()])
            .unwrap()
            .self_signed(&cert_key)
            .unwrap();
        let cert_der = cert.der().as_ref();
        let enrollment = serde_json::json!({"organization":"org-a", "hubId":"hub", "portId":2, "vlanId":10,
            "clientId":"client-a", "mac":"02:00:00:00:00:02", "certificateThumbprint":kvp_policy::fingerprint(cert_der),
            "certificateDerBase64":base64::engine::general_purpose::STANDARD.encode(cert_der),
            "acl":[{"fromPort":1,"toPort":2},{"fromPort":2,"toPort":1}],
            "idempotencyKey":"491a568f-bec0-4924-badd-94c5fa0b8caa", "reasonHash":"a".repeat(64)});
        let enrollment_body = enrollment.to_string();
        let ep = "/internal/v1/enrollments";
        assert!(call(address, &"a".repeat(32), &enrollment_body, ep)
            .await
            .starts_with("HTTP/1.1 401"));
        let mut mismatch = enrollment.clone();
        mismatch["vlanId"] = 11.into();
        assert!(call(address, &"b".repeat(32), &mismatch.to_string(), ep)
            .await
            .starts_with("HTTP/1.1 409"));
        let first = call(address, &"b".repeat(32), &enrollment_body, ep).await;
        assert!(first.starts_with("HTTP/1.1 201"));
        assert!(first.contains("\"state\":\"requested\""));
        assert!(call(address, &"b".repeat(32), &enrollment_body, ep)
            .await
            .starts_with("HTTP/1.1 200"));
        mismatch = enrollment.clone();
        mismatch["reasonHash"] = "b".repeat(64).into();
        assert!(call(address, &"b".repeat(32), &mismatch.to_string(), ep)
            .await
            .starts_with("HTTP/1.1 409"));
        assert!(call(
            address,
            &"b".repeat(32),
            &enrollment_body,
            "/internal/v1/enrollments/apply"
        )
        .await
        .starts_with("HTTP/1.1 409"));
        let pending = get_request(
            address,
            &"b".repeat(32),
            "/internal/v1/enrollments/pending?organization=org-a&clientId=client-a",
        )
        .await;
        assert!(pending.starts_with("HTTP/1.1 200"));
        assert!(pending.contains("\"clientId\":\"client-a\""));
        let body = r#"{"organization":"org-a","id":"new-hub","name":"New","reasonHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","key":"391a568f-bec0-4924-badd-94c5fa0b8caa"}"#;
        assert!(create(address, &"a".repeat(32), body)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(
            create(address, &"b".repeat(32), &body.replace("org-a", "org-b"))
                .await
                .starts_with("HTTP/1.1 403")
        );
        assert!(create(address, &"b".repeat(32), body)
            .await
            .starts_with("HTTP/1.1 201"));
        assert!(engine
            .lock()
            .unwrap()
            .fabric
            .hub("org-a", "org-a", "new-hub")
            .is_ok());
        assert!(create(address, &"b".repeat(32), body)
            .await
            .starts_with("HTTP/1.1 200"));
        assert!(
            create(address, &"b".repeat(32), &body.replace("New", "Changed"))
                .await
                .starts_with("HTTP/1.1 409")
        );
        assert!(request(address, &"a".repeat(32), "org-a")
            .await
            .contains("new-hub"));
        let deletion = body.replace(
            "391a568f-bec0-4924-badd-94c5fa0b8caa",
            "391a568f-bec0-4924-badd-94c5fa0b8cab",
        );
        let path = "/internal/v1/hubs/delete";
        assert!(call(address, &"a".repeat(32), &deletion, path)
            .await
            .starts_with("HTTP/1.1 401"));
        assert!(call(
            address,
            &"b".repeat(32),
            &deletion.replace("org-a", "org-b"),
            path
        )
        .await
        .starts_with("HTTP/1.1 403"));
        {
            let mut state = engine.lock().unwrap();
            state
                .fabric
                .hub_mut("org-a", "org-a", "new-hub")
                .unwrap()
                .attach_port(
                    42,
                    kvp_switch::Port::access(kvp_switch::PortKind::Client, 10),
                )
                .unwrap();
        }
        assert!(call(address, &"b".repeat(32), &deletion, path)
            .await
            .starts_with("HTTP/1.1 409"));
        engine
            .lock()
            .unwrap()
            .fabric
            .hub_mut("org-a", "org-a", "new-hub")
            .unwrap()
            .detach_port(42)
            .unwrap();
        assert!(call(address, &"b".repeat(32), &deletion, path)
            .await
            .starts_with("HTTP/1.1 200"));
        assert!(engine
            .lock()
            .unwrap()
            .fabric
            .hub("org-a", "org-a", "new-hub")
            .is_err());
        assert!(call(address, &"b".repeat(32), &deletion, path)
            .await
            .contains("replayed"));
        assert!(call(
            address,
            &"b".repeat(32),
            &deletion.replace("New", "Changed"),
            path
        )
        .await
        .starts_with("HTTP/1.1 409"));
        assert!(!request(address, &"a".repeat(32), "org-a")
            .await
            .contains("new-hub"));
        let cert_hash = kvp_policy::fingerprint(&[1]);
        {
            let mut state = engine.lock().unwrap();
            state.policy_document = b"captured signed policy bytes".to_vec();
            state.policy_signature = vec![9; 64];
            state.policy.router = Some(kvp_policy::RouterConfig {
                interfaces: vec![],
                permits: vec![],
                subject_networks: vec![],
                client_networks: vec![kvp_policy::ClientNetwork {
                    hub_id: "hub".into(),
                    port_id: 1,
                    certificate_sha256: cert_hash.clone(),
                    routes: vec![kvp_policy::ClientRoute {
                        prefix: "10.2.0.0/24".into(),
                        next_hop: "10.1.0.1".parse().unwrap(),
                    }],
                    dns: vec![],
                }],
            });
            state
                .sessions
                .get_mut(&session_key)
                .unwrap()
                .certificate_sha256 = Some(
                ring::digest::digest(&ring::digest::SHA256, &[1])
                    .as_ref()
                    .try_into()
                    .unwrap(),
            );
        }
        let l3_path = format!("/internal/v1/effective-l3?organization=org-a&hubId=hub&portId=1&certificateSha256={cert_hash}&revision=1&generation={}", "01".repeat(16));
        assert!(get_request(address, &"a".repeat(32), &l3_path)
            .await
            .starts_with("HTTP/1.1 401"));
        for bad in [
            l3_path.replace("org-a", "org-b"),
            l3_path.replace("revision=1", "revision=2"),
            l3_path.replace(&"01".repeat(16), &"02".repeat(16)),
            l3_path.replace(&cert_hash, &"0".repeat(64)),
        ] {
            assert!(get_request(address, &"b".repeat(32), &bad)
                .await
                .starts_with("HTTP/1.1 403"));
        }
        let l3 = get_request(address, &"b".repeat(32), &l3_path).await;
        assert!(l3.starts_with("HTTP/1.1 200"));
        let data: serde_json::Value =
            serde_json::from_str(l3.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(
            data["policySha256"],
            kvp_policy::fingerprint(b"captured signed policy bytes")
        );
        assert_eq!(data["routes"][0]["prefix"], "10.2.0.0/24");
        engine
            .lock()
            .unwrap()
            .sessions
            .get_mut(&session_key)
            .unwrap()
            .admitted = false;
        assert!(get_request(address, &"b".repeat(32), &l3_path)
            .await
            .starts_with("HTTP/1.1 403"));
        engine.lock().unwrap().sessions.remove(&session_key);
        assert!(get_request(address, &"b".repeat(32), &l3_path)
            .await
            .starts_with("HTTP/1.1 403"));
        task.abort();
        engine.lock().unwrap().control.take();
        let reopened = crate::control::ControlStore::open(control_config()).unwrap();
        let parsed: crate::enrollment::EnrollmentRequest =
            serde_json::from_str(&enrollment_body).unwrap();
        assert_eq!(
            reopened
                .inspect_enrollment(&parsed)
                .unwrap()
                .unwrap()
                .revision,
            1
        );
    }
}

#[cfg(test)]
#[path = "status_plan_tests.rs"]
mod plan_tests;
