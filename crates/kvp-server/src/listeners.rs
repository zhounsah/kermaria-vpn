//! Activation transactionnelle des sockets VPN. Le moteur de politique reste unique.
use crate::{valid_id, ServerError};
use kvp_transport_quic::{
    transport::{AuthenticatedSession, Metrics},
    Grant,
};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerSpec {
    pub id: String,
    pub enabled: bool,
    #[serde(rename = "type")]
    pub transport: String,
    pub bind: IpAddr,
    pub port: u16,
    pub certificate_ref: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub schema_version: u16,
    pub revision: u64,
    pub listeners: Vec<ListenerSpec>,
}
impl ListenerConfig {
    pub fn validate(&self, active: bool) -> Result<(), ServerError> {
        if self.schema_version != 1
            || self.revision == 0
            || self.listeners.is_empty()
            || self.listeners.len() > 32
            || !self.listeners.iter().any(|x| x.enabled)
        {
            return Err(ServerError::InvalidPolicy);
        }
        let mut ids = BTreeSet::new();
        let mut binds = BTreeSet::new();
        for x in &self.listeners {
            if !valid_id(&x.id)
                || !ids.insert(&x.id)
                || !matches!(x.transport.as_str(), "quic_udp" | "tls_tcp")
                || x.port == 0
                || x.certificate_ref != "configured"
                || !binds.insert((x.bind, x.port, &x.transport))
                || !(if active {
                    kvp_transport_quic::is_active_candidate_ip(x.bind)
                } else {
                    x.bind.is_loopback() || kvp_transport_quic::is_isolated_lab_ip(x.bind)
                })
            {
                return Err(ServerError::InvalidPolicy);
            }
        }
        Ok(())
    }
}
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub ca: CertificateDer<'static>,
    pub crl: Option<CertificateRevocationListDer<'static>>,
    pub active: bool,
}
#[derive(Clone)]
pub enum Socket {
    Quic(quinn::Endpoint),
    Tls(kvp_transport_quic::tls_tcp::Endpoint),
    Draining,
}
#[derive(Clone)]
pub struct BoundListener {
    pub spec: ListenerSpec,
    pub instance_id: String,
    pub socket: Socket,
    pub metrics: Arc<Metrics>,
}
impl BoundListener {
    pub async fn accept(
        &self,
        grants: &[Grant],
        peers: Option<&[IpAddr]>,
        active: bool,
    ) -> Result<AuthenticatedSession, kvp_transport_quic::Error> {
        let mut authenticated = match &self.socket {
            Socket::Quic(endpoint) => {
                if active {
                    kvp_transport_quic::accept_active_candidate_policy_with_identity(
                        endpoint,
                        grants,
                        peers.unwrap_or(&[]),
                    )
                    .await?
                    .into()
                } else {
                    kvp_transport_quic::accept_policy_with_identity(endpoint, grants, peers)
                        .await?
                        .into()
                }
            }
            Socket::Tls(endpoint) => endpoint.accept(grants, peers).await?,
            Socket::Draining => return Err(kvp_transport_quic::Error::Transport),
        };
        authenticated.session.set_metrics(self.metrics.clone());
        Ok(authenticated)
    }
}
pub struct Runtime {
    pub config: ListenerConfig,
    pub live: Vec<BoundListener>,
    pub draining: Vec<BoundListener>,
}
#[derive(Clone)]
pub struct ListenerController {
    inner: Arc<tokio::sync::Mutex<Manager>>,
    receiver: tokio::sync::watch::Receiver<Arc<Runtime>>,
}
struct Manager {
    path: PathBuf,
    identity: Identity,
    current: Arc<Runtime>,
    updates: tokio::sync::watch::Sender<Arc<Runtime>>,
    audit: std::fs::File,
}
impl ListenerController {
    pub async fn open(
        path: PathBuf,
        identity: Identity,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if !path.is_absolute()
            || std::fs::symlink_metadata(&path)?.file_type().is_symlink()
            || std::fs::metadata(&path)?.len() > 16384
        {
            return Err("configuration listeners invalide".into());
        }
        let config: ListenerConfig = serde_json::from_slice(&std::fs::read(&path)?)?;
        config.validate(identity.active)?;
        let live = stage(&config, &identity, &[]).await?;
        let current = Arc::new(Runtime {
            config,
            live,
            draining: vec![],
        });
        let (updates, receiver) = tokio::sync::watch::channel(current.clone());
        let audit_path = path.with_extension("listeners-audit.jsonl");
        if std::fs::symlink_metadata(&audit_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("journal listeners redirigé".into());
        }
        let audit = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(audit_path)?;
        Ok(Self {
            inner: Arc::new(tokio::sync::Mutex::new(Manager {
                path,
                identity,
                current,
                updates,
                audit,
            })),
            receiver,
        })
    }
    pub fn runtime(&self) -> Arc<Runtime> {
        self.receiver.borrow().clone()
    }
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Arc<Runtime>> {
        self.receiver.clone()
    }
    pub fn retire_idle(&self, active: &BTreeSet<String>) {
        if let Ok(mut manager) = self.inner.try_lock() {
            if manager
                .current
                .draining
                .iter()
                .any(|x| !active.contains(&x.instance_id))
            {
                let current = Arc::new(Runtime {
                    config: manager.current.config.clone(),
                    live: manager.current.live.clone(),
                    draining: manager
                        .current
                        .draining
                        .iter()
                        .filter(|x| active.contains(&x.instance_id))
                        .cloned()
                        .collect(),
                });
                manager.current = current.clone();
                manager.updates.send_replace(current);
            }
        }
    }
    pub async fn apply(&self, next: ListenerConfig) -> Result<Arc<Runtime>, String> {
        let mut manager = self.inner.lock().await;
        next.validate(manager.identity.active)
            .map_err(|e| e.to_string())?;
        if next == manager.current.config {
            return Ok(manager.current.clone());
        }
        if next.revision
            != manager
                .current
                .config
                .revision
                .checked_add(1)
                .ok_or("révision épuisée")?
        {
            return Err("révision périmée ou non consécutive".into());
        }
        audit(&mut manager.audit, "starting", &next, None).map_err(|e| e.to_string())?;
        let live = match stage(&next, &manager.identity, &manager.current.live).await {
            Ok(live) => live,
            Err(error) => {
                audit(
                    &mut manager.audit,
                    "failed",
                    &next,
                    Some(&error.to_string()),
                )
                .map_err(|e| e.to_string())?;
                return Err(error.to_string());
            }
        };
        let mut draining = manager.current.draining.clone();
        for old in &manager.current.live {
            if !live.iter().any(|x| x.spec == old.spec) {
                draining.push(old.clone());
            }
        }
        // Pas de réutilisation d'un bind retiré tant que ses sessions peuvent encore vivre.
        if draining.len() > 128 {
            return Err("trop de listeners en drainage".into());
        }
        let mut current = Arc::new(Runtime {
            config: next,
            live,
            draining,
        });
        let mut temporary = manager.path.clone();
        temporary.set_extension(format!("revision-{}.tmp", current.config.revision));
        let data = serde_json::to_vec_pretty(&current.config).map_err(|e| e.to_string())?;
        let mut temporary_owned = false;
        let persisted = (|| -> std::io::Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)?;
            temporary_owned = true;
            file.write_all(&data)?;
            file.sync_all()?;
            std::fs::rename(&temporary, &manager.path)
        })();
        if let Err(error) = persisted {
            if temporary_owned {
                let _ = std::fs::remove_file(&temporary);
            }
            return Err(format!("configuration non activée : {error}"));
        }
        if let Some(runtime) = Arc::get_mut(&mut current) {
            for entry in &mut runtime.draining {
                match &entry.socket {
                    Socket::Quic(endpoint) => endpoint.set_server_config(None),
                    Socket::Tls(_) => entry.socket = Socket::Draining,
                    Socket::Draining => {}
                }
            }
        }
        manager.current = current.clone();
        manager.updates.send_replace(current.clone());
        audit(&mut manager.audit, "listening", &current.config, None)
            .map_err(|e| format!("configuration appliquée, journal final indisponible : {e}"))?;
        eprintln!(
            "{}",
            serde_json::json!({"event":"listeners_config_applied","revision":current.config.revision,"listener_count":current.live.len()})
        );
        Ok(current)
    }
}
fn audit(
    file: &mut std::fs::File,
    state: &str,
    config: &ListenerConfig,
    error: Option<&str>,
) -> std::io::Result<()> {
    if file.metadata()?.len() > 16 * 1024 * 1024 {
        return Err(std::io::Error::other("journal listeners saturé"));
    }
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(std::io::Error::other)?
        .as_millis();
    let record = serde_json::json!({"version":1,"event":"listener_configuration","timestamp_unix_ms":time,"state":state,"configuration":config,"error":error});
    serde_json::to_writer(&mut *file, &record)?;
    file.write_all(b"\n")?;
    file.sync_all()
}
async fn stage(
    config: &ListenerConfig,
    identity: &Identity,
    previous: &[BoundListener],
) -> Result<Vec<BoundListener>, kvp_transport_quic::Error> {
    let mut staged = Vec::new();
    for spec in config.listeners.iter().filter(|x| x.enabled) {
        if let Some(old) = previous.iter().find(|x| x.spec == *spec) {
            staged.push(old.clone());
            continue;
        }
        let address = SocketAddr::new(spec.bind, spec.port);
        let socket = if spec.transport == "tls_tcp" {
            Socket::Tls(
                kvp_transport_quic::tls_tcp::Endpoint::bind(
                    address,
                    identity.chain.clone(),
                    identity.key.clone_key(),
                    identity.ca.clone(),
                    identity.crl.clone(),
                    identity.active,
                )
                .await?,
            )
        } else {
            let endpoint = if identity.active {
                kvp_transport_quic::server_endpoint_active_candidate(
                    address,
                    identity.chain.clone(),
                    identity.key.clone_key(),
                    identity.ca.clone(),
                    identity
                        .crl
                        .clone()
                        .ok_or(kvp_transport_quic::Error::TlsConfiguration)?,
                )?
            } else {
                match (
                    kvp_transport_quic::is_isolated_lab_ip(address.ip()),
                    identity.crl.clone(),
                ) {
                    (true, Some(crl)) => {
                        kvp_transport_quic::server_endpoint_policy_isolated_lab_with_client_crl(
                            address,
                            identity.chain.clone(),
                            identity.key.clone_key(),
                            identity.ca.clone(),
                            crl,
                        )?
                    }
                    (false, Some(crl)) => {
                        kvp_transport_quic::server_endpoint_policy_lab_with_client_crl(
                            address,
                            identity.chain.clone(),
                            identity.key.clone_key(),
                            identity.ca.clone(),
                            crl,
                        )?
                    }
                    (true, None) => kvp_transport_quic::server_endpoint_policy_isolated_lab(
                        address,
                        identity.chain.clone(),
                        identity.key.clone_key(),
                        identity.ca.clone(),
                    )?,
                    (false, None) => kvp_transport_quic::server_endpoint_policy_lab(
                        address,
                        identity.chain.clone(),
                        identity.key.clone_key(),
                        identity.ca.clone(),
                    )?,
                }
            };
            Socket::Quic(endpoint)
        };
        staged.push(BoundListener {
            spec: spec.clone(),
            instance_id: {
                let digest = ring::digest::digest(
                    &ring::digest::SHA256,
                    &serde_json::to_vec(spec).map_err(|_| kvp_transport_quic::Error::Protocol)?,
                );
                let hash: String = digest.as_ref()[..8]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                format!(
                    "{}-{}-r{}",
                    spec.id.chars().take(20).collect::<String>(),
                    hash,
                    config.revision
                )
            },
            socket,
            metrics: Arc::new(Metrics::default()),
        });
    }
    Ok(staged)
}
pub fn legacy(endpoints: &[quinn::Endpoint]) -> Vec<BoundListener> {
    endpoints
        .iter()
        .enumerate()
        .filter_map(|(index, e)| {
            let address = e.local_addr().ok()?;
            Some(BoundListener {
                instance_id: format!("quic-{index}"),
                spec: ListenerSpec {
                    id: format!("quic-{index}"),
                    enabled: true,
                    transport: "quic_udp".into(),
                    bind: address.ip(),
                    port: address.port(),
                    certificate_ref: "configured".into(),
                },
                socket: Socket::Quic(e.clone()),
                metrics: Arc::new(Metrics::default()),
            })
        })
        .collect()
}
