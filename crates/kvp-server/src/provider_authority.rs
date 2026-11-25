//! Inventaire détenu par le moteur, jamais une attestation des ressources OS.
//!
//! La collecte et ses relectures exigent le verrou State de l'appelant. Ni les
//! grants signés ni un port configuré ne prouvent une session ou une route OS.
use std::{collections::BTreeSet, sync::Mutex};

use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;

use crate::{ServerError, State};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EngineInventory {
    pub provenance: String,
    pub epoch: u64,
    pub captured_at: u64,
    pub expires_at: u64,
    pub policy_revision: u64,
    pub policy_sha256: String,
    pub hubs_observed: usize,
    pub ports: Vec<OwnedPort>,
    pub sessions_observed: usize,
    pub router_ports: Vec<RouterPort>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OwnedPort {
    hub_id: String,
    port_id: u32,
    enabled: bool,
    session: &'static str,
    generation: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RouterPort {
    hub_id: String,
    port_id: u32,
    enabled: bool,
}

pub(crate) struct EngineAuthority {
    provenance: String,
    // An epoch is local to this random source incarnation, not a durable anchor.
    observation: Mutex<(String, u64)>,
}

impl EngineAuthority {
    pub fn new() -> Result<Self, ServerError> {
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| ServerError::InvalidPolicy)?;
        Ok(Self {
            provenance: format!("engine-{}", hex(&nonce)),
            observation: Mutex::new((String::new(), 0)),
        })
    }

    /// Observations du fabric et des canaux réellement possédés, pas des droits
    /// déclarés. Refuse un journal, une identité ou un fabric incohérent.
    pub fn inventory(&self, engine: &State) -> Option<EngineInventory> {
        let now = crate::unix_now()?;
        let verified = engine.verified_policy.as_ref()?;
        let store = engine.revision_store.as_ref()?.lock().ok()?;
        verified.check_current(now, &store).ok()?;
        if verified.document() != engine.policy_document
            || verified.signature() != engine.policy_signature
            || serde_json::to_vec(verified.policy()).ok()?
                != serde_json::to_vec(&engine.policy).ok()?
            || !engine.control.as_ref()?.healthy()
        {
            return None;
        }
        let org = &engine.policy.organization_id;
        if engine.control.as_ref()?.organization != *org {
            return None;
        }
        let mut hubs = BTreeSet::new();
        let mut ports = Vec::new();
        for binding in &engine.policy.bindings {
            if binding.organization_id != *org {
                return None;
            }
            let hub = engine.fabric.hub(org, org, &binding.hub_id).ok()?;
            hubs.insert(binding.hub_id.clone());
            let port = hub.port(binding.port_id)?;
            if port.kind != kvp_switch::PortKind::Client
                || port.vlan != kvp_switch::VlanPolicy::Access(binding.vlan_id)
                || port.allowed_sources.as_ref()? != &BTreeSet::from([binding.source_mac])
            {
                return None;
            }
            let key = (org.clone(), binding.hub_id.clone(), binding.port_id);
            let session = engine.sessions.get(&key);
            let (state, generation) = match session {
                None => ("absent", None),
                Some(session) => {
                    // A configured binding, a queued admission or a dead worker
                    // must never be reported as an authenticated live owner.
                    if session.certificate_sha256.map(|h| hex(&h))
                        != Some(kvp_policy::fingerprint(&binding.certificate_der))
                        || session.generation == [0; 16]
                        || session.closer.is_none()
                        || session.sender.is_closed()
                    {
                        return None;
                    }
                    verified
                        .authorize(org, &binding.hub_id, &binding.certificate_der, now)
                        .ok()?;
                    (
                        if session.is_admitted_now() {
                            "admitted"
                        } else {
                            "pending"
                        },
                        Some(hex(&session.generation)),
                    )
                }
            };
            ports.push(OwnedPort {
                hub_id: binding.hub_id.clone(),
                port_id: binding.port_id,
                enabled: port.enabled,
                session: state,
                generation,
            });
        }
        for id in &engine.control.as_ref()?.hubs {
            engine.fabric.hub(org, org, id).ok()?;
            hubs.insert(id.clone());
        }
        let mut router_ports = Vec::new();
        if let Some(config) = &engine.policy.router {
            let router = engine.router.as_ref()?;
            for interface in &config.interfaces {
                let port = engine
                    .fabric
                    .hub(org, org, &interface.hub_id)
                    .ok()?
                    .port(interface.port_id)?;
                if port.kind != kvp_switch::PortKind::Router
                    || port.vlan != kvp_switch::VlanPolicy::Access(interface.vlan_id)
                    || port.allowed_sources.as_ref()? != &BTreeSet::from([interface.mac])
                    || !router.is_port(&interface.hub_id, interface.port_id)
                {
                    return None;
                }
                hubs.insert(interface.hub_id.clone());
                router_ports.push(RouterPort {
                    hub_id: interface.hub_id.clone(),
                    port_id: interface.port_id,
                    enabled: port.enabled,
                });
            }
        } else if engine.router.is_some() {
            return None;
        }
        // Do not silently omit sessions outside the configured binding set.
        if engine.sessions.keys().any(|(organization, hub, port)| {
            organization != org || !ports.iter().any(|p| p.hub_id == *hub && p.port_id == *port)
        }) || hubs.len() != engine.fabric.hub_count()
        {
            return None;
        }
        ports.sort_by(|a, b| (&a.hub_id, a.port_id).cmp(&(&b.hub_id, b.port_id)));
        router_ports.sort_by(|a, b| (&a.hub_id, a.port_id).cmp(&(&b.hub_id, b.port_id)));
        let policy_sha256 = kvp_policy::fingerprint(verified.document());
        // Traffic counters and capture time do not change resource ownership.
        let digest = kvp_policy::fingerprint(
            &serde_json::to_vec(&(&policy_sha256, engine.epoch, &hubs, &ports, &router_ports))
                .ok()?,
        );
        let mut observation = self.observation.lock().ok()?;
        if observation.0 != digest {
            observation.1 = observation.1.checked_add(1)?;
            observation.0 = digest;
        }
        let expires_at = now.checked_add(5)?.min(verified.policy().expires_at);
        let after = crate::unix_now()?;
        if after < now || after >= expires_at {
            return None;
        }
        verified.check_current(after, &store).ok()?;
        Some(EngineInventory {
            provenance: self.provenance.clone(),
            epoch: observation.1,
            captured_at: now,
            expires_at,
            policy_revision: verified.policy().revision,
            policy_sha256,
            hubs_observed: hubs.len(),
            sessions_observed: engine.sessions.len(),
            ports,
            router_ports,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
