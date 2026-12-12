//! Activation transactionnelle des sockets VPN. Le moteur de politique reste unique.
use crate::{valid_id, ServerError};
use kvp_transport_quic::{
    transport::{AuthenticatedSession, Metrics},
    Grant,
};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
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
    /// Bootstrap a new deployment with TLS only. Explicit persisted listener
    /// configurations are loaded by the caller and never rewritten here.
    pub fn ssl_tls(addresses: &[SocketAddr]) -> Self {
        Self {
            schema_version: 1,
            revision: 1,
            listeners: addresses
                .iter()
                .enumerate()
                .map(|(index, address)| ListenerSpec {
                    id: format!("ssl-tls-{index}"),
                    enabled: true,
                    transport: "tls_tcp".into(),
                    bind: address.ip(),
                    port: address.port(),
                    certificate_ref: "configured".into(),
                })
                .collect(),
        }
    }

    // Commercial bootstrap reserves the primary and optional certificate-only
    // sockets for their original KVP ALPN. Only additional sockets may use WSS.
    pub fn matches_commercial(&self, addresses: &[SocketAddr], required_raw: usize) -> bool {
        if required_raw == 0 || addresses.len() < required_raw || self.revision == 0 {
            return false;
        }
        let mut expected = Self::ssl_tls(addresses);
        expected.revision = self.revision;
        for (index, (spec, wanted)) in self.listeners.iter().zip(&mut expected.listeners).enumerate() {
            if index >= required_raw && spec.transport == "wss_data" {
                wanted.transport = spec.transport.clone();
            }
        }
        self == &expected
    }

    /// An existing document wins, including its revision. create_new prevents
    /// replacing an administrator's configuration or following a link.
    pub fn provision_ssl_tls(
        path: &std::path::Path,
        addresses: &[SocketAddr],
        active: bool,
    ) -> std::io::Result<()> {
        if addresses.is_empty() {
            return Err(std::io::Error::other(
                "explicit bootstrap addresses required",
            ));
        }
        let config = Self::ssl_tls(addresses);
        config.validate(active).map_err(std::io::Error::other)?;
        if !path.is_absolute() {
            return Err(std::io::Error::other("absolute listener path required"));
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(mut file) => {
                serde_json::to_writer(&mut file, &config)?;
                file.write_all(b"\n")?;
                file.sync_all()
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub fn validate(&self, active: bool) -> Result<(), ServerError> {
        if self.schema_version != 1 || self.revision == 0 || self.listeners.len() > 32 {
            return Err(ServerError::InvalidPolicy);
        }
        let mut ids = BTreeSet::new();
        let mut binds = BTreeSet::new();
        for x in &self.listeners {
            if !valid_id(&x.id)
                || !ids.insert(&x.id)
                || !matches!(x.transport.as_str(), "quic_udp" | "tls_tcp" | "wss_data")
                || x.port == 0
                || x.certificate_ref != "configured"
                || !binds.insert((
                    x.bind,
                    x.port,
                    if x.transport == "quic_udp" {
                        "udp"
                    } else {
                        "tcp"
                    },
                ))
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

type CommercialListenerValidator = dyn Fn(&ListenerConfig) -> bool + Send + Sync;

#[derive(Clone)]
pub(crate) struct CommercialListenerAppend {
    pub path: PathBuf,
    pub sockets: Arc<kvp_transport_quic::TlsListeners>,
    pub validate: Arc<CommercialListenerValidator>,
}

impl CommercialListenerAppend {
    pub fn apply(&self, current: &ListenerConfig, next: &ListenerConfig) -> Result<(), &'static str> {
        if next.listeners.len() != current.listeners.len() + 1
            || !next.listeners.starts_with(&current.listeners)
            || current.revision.checked_add(1) != Some(next.revision)
            || !(self.validate)(next)
        {
            return Err("listeners_changed_or_invalid");
        }
        let metadata = std::fs::symlink_metadata(&self.path).map_err(|_| "listener_config_unavailable")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 16384 {
            return Err("listener_config_unavailable");
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err("listener_config_unavailable");
            }
        }
        let stored: ListenerConfig = serde_json::from_slice(
            &std::fs::read(&self.path).map_err(|_| "listener_config_unavailable")?
        ).map_err(|_| "listener_config_unavailable")?;
        if stored != *current {
            return Err("listeners_changed_or_invalid");
        }
        let spec = next.listeners.last().ok_or("listeners_changed_or_invalid")?;
        if !matches!(spec.transport.as_str(), "tls_tcp" | "wss_data") {
            return Err("listeners_changed_or_invalid");
        }
        let socket = std::net::TcpListener::bind(SocketAddr::new(spec.bind, spec.port)).map_err(|error| match error.kind() {
            std::io::ErrorKind::AddrInUse => "listener_address_in_use",
            std::io::ErrorKind::AddrNotAvailable => "listener_address_unavailable",
            std::io::ErrorKind::PermissionDenied => "listener_bind_denied",
            _ => "listener_bind_failed",
        })?;
        socket.set_nonblocking(true).map_err(|_| "listener_bind_failed")?;
        let socket = tokio::net::TcpListener::from_std(socket).map_err(|_| "listener_bind_failed")?;
        let mut suffix = [0u8; 16];
        use ring::rand::SecureRandom as _;
        ring::rand::SystemRandom::new().fill(&mut suffix).map_err(|_| "listener_persistence_failed")?;
        let temporary = self.path.with_extension(format!("listener-{}.tmp", kvp_policy::fingerprint(&suffix)));
        let data = serde_json::to_vec_pretty(next).map_err(|_| "listener_persistence_failed")?;
        // Socket binding precedes persistence. A failed write drops only the
        // staged socket. On restart a committed file is loaded normally.
        persist_listener_config(&self.path, &temporary, &data).map_err(|_| "listener_persistence_failed")?;
        if spec.transport == "wss_data" {
            self.sockets.add_bound_wss(socket);
        } else {
            self.sockets.add_bound(socket);
        }
        Ok(())
    }
}

fn persist_listener_config(path: &Path, temporary: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new().create_new(true).write(true).open(temporary)?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| std::fs::rename(temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}
pub struct Identity {
    pub certificate: Arc<rustls::sign::CertifiedKey>,
    pub ca: CertificateDer<'static>,
    pub crl: Option<CertificateRevocationListDer<'static>>,
    pub delta_crl: Option<CertificateRevocationListDer<'static>>,
    pub active: bool,
    pub lab_active_alpn: bool,
}

/// Load a bounded public delta CRL snapshot. CryptoAPI checks its structure,
/// signature and validity against the peer and base on every TLS session.
pub fn load_delta_crl(
    path: Option<&std::path::Path>,
    has_base: bool,
) -> Result<Option<CertificateRevocationListDer<'static>>, std::io::Error> {
    use std::io::Read;
    let Some(path) = path else { return Ok(None) };
    if !has_base || path.as_os_str().is_empty() || !cfg!(windows) {
        return Err(std::io::Error::other(
            "delta CRL requires a base CRL and Windows",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
        return Err(std::io::Error::other("delta CRL is a symbolic link"));
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            // FILE_ATTRIBUTE_REPARSE_POINT
            return Err(std::io::Error::other("delta CRL is a reparse point"));
        }
    }
    if !metadata.is_file() {
        return Err(std::io::Error::other("invalid delta CRL file"));
    }
    let mut bytes = Vec::new();
    file.take(1_048_577).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 1_048_576 {
        return Err(std::io::Error::other("invalid delta CRL size"));
    }
    Ok(Some(CertificateRevocationListDer::from(bytes)))
}

fn validate_delta_listeners(config: &ListenerConfig, identity: &Identity) -> Result<(), String> {
    if identity.delta_crl.is_some()
        && config
            .listeners
            .iter()
            .any(|s| s.enabled && s.transport == "quic_udp")
    {
        return Err("delta CRL cannot be combined with an enabled QUIC listener".into());
    }
    Ok(())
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
    pub lab_active_alpn: bool,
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
                if self.lab_active_alpn {
                    kvp_transport_quic::accept_policy_windows_isolated_lab(
                        endpoint,
                        grants,
                        peers.unwrap_or(&[]),
                    )
                    .await?
                    .into()
                } else if active {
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
#[derive(Clone, Serialize)]
pub struct ListenerAttempt {
    pub revision: u64,
    pub listener: ListenerSpec,
    pub state: String,
    pub phase: String,
    pub last_error: Option<String>,
}
pub struct Runtime {
    pub config: ListenerConfig,
    pub live: Vec<BoundListener>,
    pub draining: Vec<BoundListener>,
    pub attempts: Vec<ListenerAttempt>,
    pub audit_error: Option<String>,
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
    audit_error: Option<String>,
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
        validate_delta_listeners(&config, &identity)?;
        if identity
            .delta_crl
            .as_ref()
            .is_some_and(|d| d.as_ref().is_empty() || d.as_ref().len() > 1_048_576)
            || (identity.delta_crl.is_some()
                && (identity.crl.is_none()
                    || !(identity.active || identity.lab_active_alpn)
                    || !cfg!(windows)))
        {
            return Err("delta CRL incompatible avec l'identité TLS".into());
        }
        if identity.lab_active_alpn && (identity.active || identity.crl.is_none()) {
            return Err("compatibilité Windows LAB_ONLY : mode isolé et CRL obligatoires".into());
        }
        let live = stage(&config, &identity, &[]).await.map_err(|(_, e)| e)?;
        let current = Arc::new(Runtime {
            config,
            live,
            draining: vec![],
            attempts: vec![],
            audit_error: None,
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
                audit_error: None,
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
                    attempts: manager.current.attempts.clone(),
                    audit_error: manager.current.audit_error.clone(),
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
        validate_delta_listeners(&next, &manager.identity)?;
        // Do not acknowledge an in-memory revision if its durable source or audit is broken.
        let disk = std::fs::symlink_metadata(&manager.path)
            .map_err(|e| format!("configuration illisible : {e}"))?;
        if disk.file_type().is_symlink() || disk.len() > 16384 {
            return Err("configuration invalide ou redirigée".into());
        }
        let stored: ListenerConfig = serde_json::from_slice(
            &std::fs::read(&manager.path).map_err(|e| format!("configuration illisible : {e}"))?,
        )
        .map_err(|e| format!("configuration corrompue : {e}"))?;
        if stored != manager.current.config {
            return Err("configuration sur disque différente de la configuration active".into());
        }
        if let Some(error) = &manager.audit_error {
            return Err(format!(
                "journal final indisponible, résultat précédent incertain : {error}"
            ));
        }
        manager
            .audit
            .metadata()
            .and_then(|metadata| {
                if metadata.len() > 16 * 1024 * 1024 {
                    return Err(std::io::Error::other("journal listeners saturé"));
                }
                manager.audit.sync_all()
            })
            .map_err(|e| format!("journal indisponible : {e}"))?;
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
        let attempts: Vec<_> = next
            .listeners
            .iter()
            .filter(|spec| {
                spec.enabled && !manager.current.live.iter().any(|old| old.spec == **spec)
            })
            .map(|spec| ListenerAttempt {
                revision: next.revision,
                listener: spec.clone(),
                state: "starting".into(),
                phase: "bind".into(),
                last_error: None,
            })
            .collect();
        publish_attempts(&mut manager, attempts);
        if let Err(error) = audit(&mut manager.audit, "starting", &next, None) {
            let message = format!("journal initial indisponible : {error}");
            fail_attempts(&mut manager, None, "audit", &message);
            return Err(message);
        }
        let live = match stage(&next, &manager.identity, &manager.current.live).await {
            Ok(live) => live,
            Err((spec, error)) => {
                let mut message = error.to_string();
                if let Err(audit_error) = audit(&mut manager.audit, "failed", &next, Some(&message))
                {
                    message = format!("{message}; journal d'échec indisponible : {audit_error}");
                }
                fail_attempts(&mut manager, Some(&spec), "bind", &message);
                return Err(message);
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
            let message = "trop de listeners en drainage";
            fail_attempts(&mut manager, None, "drain", message);
            return Err(message.into());
        }
        let mut current = Arc::new(Runtime {
            config: next,
            live,
            draining,
            attempts: vec![],
            audit_error: None,
        });
        let mut temporary = manager.path.clone();
        temporary.set_extension(format!("revision-{}.tmp", current.config.revision));
        let data = serde_json::to_vec_pretty(&current.config).map_err(|e| e.to_string())?;
        if let Err(error) = persist_listener_config(&manager.path, &temporary, &data) {
            let message = format!("configuration non activée : {error}");
            let audit_error = audit(
                &mut manager.audit,
                "failed",
                &current.config,
                Some(&message),
            )
            .err();
            let message = match audit_error {
                Some(e) => format!("{message}; journal d’échec indisponible : {e}"),
                None => message,
            };
            fail_attempts(&mut manager, None, "persist", &message);
            return Err(message);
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
        if let Err(e) = audit(&mut manager.audit, "listening", &current.config, None) {
            let message = format!("configuration appliquée, journal final indisponible : {e}");
            manager.audit_error = Some(e.to_string());
            let runtime = Runtime {
                config: current.config.clone(),
                live: current.live.clone(),
                draining: current.draining.clone(),
                attempts: current.attempts.clone(),
                audit_error: Some(message.clone()),
            };
            let runtime = Arc::new(runtime);
            manager.current = runtime.clone();
            manager.updates.send_replace(runtime);
            return Err(message);
        }
        eprintln!(
            "{}",
            serde_json::json!({"event":"listeners_config_applied","revision":current.config.revision,"listener_count":current.live.len()})
        );
        Ok(current)
    }
}
fn publish_attempts(manager: &mut Manager, attempts: Vec<ListenerAttempt>) {
    let current = Arc::new(Runtime {
        config: manager.current.config.clone(),
        live: manager.current.live.clone(),
        draining: manager.current.draining.clone(),
        attempts,
        audit_error: manager.current.audit_error.clone(),
    });
    manager.current = current.clone();
    manager.updates.send_replace(current);
}
fn fail_attempts(manager: &mut Manager, failed: Option<&ListenerSpec>, phase: &str, message: &str) {
    let mut attempts = manager.current.attempts.clone();
    for attempt in &mut attempts {
        let is_failure = failed.is_none_or(|spec| *spec == attempt.listener);
        attempt.state = if is_failure { "failed" } else { "cancelled" }.into();
        attempt.phase = phase.into();
        attempt.last_error = is_failure.then(|| message.chars().take(512).collect());
    }
    publish_attempts(manager, attempts);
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
) -> Result<Vec<BoundListener>, (ListenerSpec, kvp_transport_quic::Error)> {
    let mut staged = Vec::new();
    for spec in config.listeners.iter().filter(|x| x.enabled) {
        if let Some(old) = previous.iter().find(|x| x.spec == *spec) {
            staged.push(old.clone());
            continue;
        }
        let socket_result: Result<Socket, kvp_transport_quic::Error> = async {
            let address = SocketAddr::new(spec.bind, spec.port);
            let socket = if spec.transport == "wss_data" {
                if !(identity.active || identity.lab_active_alpn) {
                    return Err(kvp_transport_quic::Error::TlsConfiguration);
                }
                Socket::Tls(
                    kvp_transport_quic::tls_tcp::Endpoint::bind_wss_certified_with_crls(
                        address,
                        identity.certificate.clone(),
                        identity.ca.clone(),
                        identity
                            .crl
                            .clone()
                            .ok_or(kvp_transport_quic::Error::TlsConfiguration)?,
                        identity.delta_crl.clone(),
                        identity.active,
                    )
                    .await?,
                )
            } else if spec.transport == "tls_tcp" {
                Socket::Tls(if identity.delta_crl.is_some() {
                    kvp_transport_quic::tls_tcp::Endpoint::bind_certified_with_crls(
                        address,
                        identity.certificate.clone(),
                        identity.ca.clone(),
                        identity
                            .crl
                            .clone()
                            .ok_or(kvp_transport_quic::Error::TlsConfiguration)?,
                        identity.delta_crl.clone(),
                        identity.active,
                    )
                    .await?
                } else if identity.lab_active_alpn {
                    kvp_transport_quic::tls_tcp::Endpoint::bind_certified_windows_lab(
                        address,
                        identity.certificate.clone(),
                        identity.ca.clone(),
                        identity
                            .crl
                            .clone()
                            .ok_or(kvp_transport_quic::Error::TlsConfiguration)?,
                    )
                    .await?
                } else {
                    kvp_transport_quic::tls_tcp::Endpoint::bind_certified(
                        address,
                        identity.certificate.clone(),
                        identity.ca.clone(),
                        identity.crl.clone(),
                        identity.active,
                    )
                    .await?
                })
            } else {
                Socket::Quic(kvp_transport_quic::server_endpoint_certified(
                    address,
                    identity.certificate.clone(),
                    identity.ca.clone(),
                    identity.crl.clone(),
                    identity.active,
                    identity.lab_active_alpn,
                )?)
            };
            Ok(socket)
        }
        .await;
        let socket = socket_result.map_err(|e| (spec.clone(), e))?;
        staged.push(BoundListener {
            lab_active_alpn: identity.lab_active_alpn,
            spec: spec.clone(),
            instance_id: {
                let digest = ring::digest::digest(
                    &ring::digest::SHA256,
                    &serde_json::to_vec(spec)
                        .map_err(|_| (spec.clone(), kvp_transport_quic::Error::Protocol))?,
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
                lab_active_alpn: false,
                metrics: Arc::new(Metrics::default()),
            })
        })
        .collect()
}
