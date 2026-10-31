//! LAB_ONLY : serveur QUIC et commutateur en mémoire, sans accès NIC.
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

use kvp_switch::{Fabric, Limits, Port, PortKind};
use kvp_transport_quic::{
    accept_with_identity, accept_with_identity_isolated_lab, is_isolated_lab_ip, Grant, Session,
};
use quinn::Endpoint;
use ring::signature::{UnparsedPublicKey, ED25519};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;

mod status;
pub use status::{StatusConfig, StatusService};

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("signature de politique invalide")]
    InvalidSignature,
    #[error("politique invalide")]
    InvalidPolicy,
}

/// Document JSON signé octet par octet avec Ed25519. Aucune clé privée n'est fournie au serveur.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u16,
    pub lab_only: bool,
    pub max_sessions: usize,
    pub queue_capacity: usize,
    pub bindings: Vec<Binding>,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub certificate_der: Vec<u8>,
    pub organization_id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub source_mac: [u8; 6],
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub organization_id: String,
    pub hub_id: String,
    pub from_port: u32,
    pub to_port: u32,
}

/// Le constructeur exige une signature valide ; aucune politique non vérifiée n'est acceptée.
pub struct VerifiedPolicy(Policy);

impl VerifiedPolicy {
    pub fn verify(
        document: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<Self, ServerError> {
        if document.len() > 1_048_576 {
            return Err(ServerError::InvalidPolicy);
        }
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(document, signature)
            .map_err(|_| ServerError::InvalidSignature)?;
        let policy: Policy =
            serde_json::from_slice(document).map_err(|_| ServerError::InvalidPolicy)?;
        validate_policy(&policy)?;
        Ok(Self(policy))
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_policy(p: &Policy) -> Result<(), ServerError> {
    if p.version != 1
        || !p.lab_only
        || p.max_sessions == 0
        || p.max_sessions > 256
        || p.queue_capacity == 0
        || p.queue_capacity > 128
        || p.bindings.is_empty()
        || p.bindings.len() > 256
        || p.rules.len() > 4096
    {
        return Err(ServerError::InvalidPolicy);
    }
    let mut identity = BTreeSet::new();
    let mut ports = BTreeSet::new();
    let mut macs = BTreeSet::new();
    for b in &p.bindings {
        if b.certificate_der.is_empty()
            || b.certificate_der.len() > 8192
            || !valid_id(&b.organization_id)
            || !valid_id(&b.hub_id)
            || b.port_id == 0
            || !(1..=4094).contains(&b.vlan_id)
            || b.source_mac == [0; 6]
            || b.source_mac[0] & 1 != 0
            || !identity.insert((
                b.certificate_der.clone(),
                b.organization_id.clone(),
                b.hub_id.clone(),
            ))
            || !ports.insert((b.organization_id.clone(), b.hub_id.clone(), b.port_id))
            || !macs.insert((
                b.organization_id.clone(),
                b.hub_id.clone(),
                b.vlan_id,
                b.source_mac,
            ))
        {
            return Err(ServerError::InvalidPolicy);
        }
    }
    for r in &p.rules {
        if r.from_port == r.to_port
            || !ports.contains(&(r.organization_id.clone(), r.hub_id.clone(), r.from_port))
            || !ports.contains(&(r.organization_id.clone(), r.hub_id.clone(), r.to_port))
        {
            return Err(ServerError::InvalidPolicy);
        }
    }
    Ok(())
}

type Key = (String, String, u32);
pub(crate) struct State {
    pub(crate) fabric: Fabric,
    pub(crate) sessions: BTreeMap<Key, mpsc::Sender<Vec<u8>>>,
    pub(crate) start: Instant,
}

pub struct Server {
    endpoint: Endpoint,
    policy: Policy,
    grants: Vec<Grant>,
    state: Arc<Mutex<State>>,
    allowed_lab_peers: Option<Vec<IpAddr>>,
}

fn event(name: &str, org: &str, hub: &str, port: u32) {
    eprintln!(
        "{}",
        serde_json::json!({"event":name,"organization_id":org,"hub_id":hub,"port_id":port,"mode":"LAB_ONLY"})
    );
}

impl Server {
    /// Vue de supervision en lecture seule, liée à une seule organisation du labo.
    pub fn status_service(&self, config: StatusConfig) -> Result<StatusService, ServerError> {
        StatusService::new(config, self.policy.clone(), self.state.clone())
    }
    pub fn new(endpoint: Endpoint, verified: VerifiedPolicy) -> Result<Self, ServerError> {
        Self::new_inner(endpoint, verified, None)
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
        Self::new_inner(endpoint, verified, Some(allowed_peers))
    }

    fn new_inner(
        endpoint: Endpoint,
        verified: VerifiedPolicy,
        allowed_lab_peers: Option<Vec<IpAddr>>,
    ) -> Result<Self, ServerError> {
        let local_ip = endpoint
            .local_addr()
            .map_err(|_| ServerError::InvalidPolicy)?
            .ip();
        if !match &allowed_lab_peers {
            Some(_) => is_isolated_lab_ip(local_ip),
            None => local_ip.is_loopback(),
        } {
            return Err(ServerError::InvalidPolicy);
        }
        let policy = verified.0;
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
            port.allowed_sources = Some([b.source_mac].into_iter().collect());
            hub.attach_port(b.port_id, port)
                .map_err(|_| ServerError::InvalidPolicy)?;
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
        Ok(Self {
            endpoint,
            policy,
            grants,
            state: Arc::new(Mutex::new(State {
                fabric,
                sessions: BTreeMap::new(),
                start: Instant::now(),
            })),
            allowed_lab_peers,
        })
    }

    pub async fn run(self, shutdown: impl Future<Output = ()>) {
        tokio::pin!(shutdown);
        loop {
            let mut authenticated = tokio::select! {
                _ = &mut shutdown => break,
                result = async {
                    if let Some(peers) = &self.allowed_lab_peers {
                        accept_with_identity_isolated_lab(&self.endpoint, &self.grants, peers).await
                    } else {
                        accept_with_identity(&self.endpoint, &self.grants).await
                    }
                } => match result {
                    Ok(session) => session,
                    Err(kvp_transport_quic::Error::Timeout) => continue,
                    Err(_) => { event("session_refused", "", "", 0); continue; }
                },
            };
            let binding = self.policy.bindings.iter().find(|b| {
                b.organization_id == authenticated.organization_id
                    && b.hub_id == authenticated.hub_id
                    && b.certificate_der.as_slice() == authenticated.certificate.as_ref()
            });
            if let Some(binding) = binding {
                let key = (
                    binding.organization_id.clone(),
                    binding.hub_id.clone(),
                    binding.port_id,
                );
                let (tx, rx) = mpsc::channel(self.policy.queue_capacity);
                let admitted = {
                    let mut state = self.state.lock().expect("state lock");
                    if state.sessions.len() >= self.policy.max_sessions
                        || state.sessions.contains_key(&key)
                    {
                        false
                    } else {
                        state.sessions.insert(key.clone(), tx);
                        true
                    }
                };
                if admitted {
                    if authenticated.session.send_admission(true).await.is_err() {
                        self.state.lock().expect("state lock").sessions.remove(&key);
                        authenticated.session.close();
                        continue;
                    }
                    event("session_open", &key.0, &key.1, key.2);
                    tokio::spawn(serve_session(
                        authenticated.session,
                        key,
                        self.state.clone(),
                        rx,
                    ));
                } else {
                    event("session_quota_or_duplicate", &key.0, &key.1, key.2);
                    let _ = authenticated.session.send_admission(false).await;
                    authenticated.session.close();
                }
            } else {
                authenticated.session.close();
            }
        }
        self.endpoint.close(0u8.into(), b"shutdown");
    }
}

async fn serve_session(
    session: Session,
    key: Key,
    state: Arc<Mutex<State>>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
) {
    let (mut sender, mut receiver) = session.split();
    {
        let incoming = async {
            loop {
                let frame = match receiver.receive_frame().await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                let mut shared = state.lock().expect("state lock");
                let now = shared.start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                let result = shared
                    .fabric
                    .hub_mut(&key.0, &key.0, &key.1)
                    .and_then(|hub| {
                        hub.forward(key.2, &frame, now)
                            .map_err(|_| kvp_switch::FabricError::UnknownHub)
                    });
                match result {
                    Ok(deliveries) => {
                        for delivery in deliveries {
                            if let Some(tx) =
                                shared
                                    .sessions
                                    .get(&(key.0.clone(), key.1.clone(), delivery.port))
                            {
                                if tx.try_send(delivery.frame).is_err() {
                                    event("delivery_queue_full", &key.0, &key.1, delivery.port);
                                }
                            }
                        }
                    }
                    Err(_) => event("frame_refused", &key.0, &key.1, key.2),
                }
            }
        };
        let outgoing_task = async {
            while let Some(frame) = outgoing.recv().await {
                if sender.send_frame(&frame).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! { _ = incoming => {}, _ = outgoing_task => {} }
    }
    sender.close();
    {
        let mut shared = state.lock().expect("state lock");
        shared.sessions.remove(&key);
        if let Ok(hub) = shared.fabric.hub_mut(&key.0, &key.0, &key.1) {
            let purged = hub.forget_port(key.2).unwrap_or(0);
            eprintln!(
                "{}",
                serde_json::json!({"event":"port_fdb_purged","organization_id":key.0,"hub_id":key.1,"port_id":key.2,"entries":purged,"mode":"LAB_ONLY"})
            );
        }
    }
    event("session_closed", &key.0, &key.1, key.2);
}
