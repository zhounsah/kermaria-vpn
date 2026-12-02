//! Dedicated Linux gateway. Pacemaker is the owner of the VM service and its
//! prerequisites. The SSH subsystem may request only operations on signed plans.
use crate::{
    strongswan::{Association, StrongSwan},
    validate_plan_set, Authentication, Network, ProvisioningPlan, Tunnel, MAX_DOCUMENT_BYTES,
};
use kvp_policy::{fingerprint, production::ProductionPolicyFiles, RevisionStore, VerifiedPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, ToSocketAddrs},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_STATE: usize = 4 * 1024 * 1024;
const MAX_REQUEST: usize = 64 * 1024;
const MAX_TUNNELS: usize = 64;
const NFT_TABLE: &str = "kermaria_ipsec";
type Result<T> = std::result::Result<T, Fault>;

fn cluster_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[derive(Clone, Copy, Debug)]
struct Fault(&'static str);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    root: PathBuf,
    organization_id: String,
    guard: PathBuf,
    ownership_resource: String,
    predecessor_resources: Vec<String>,
    safety_check: PathBuf,
    local_node: String,
    swanctl: PathBuf,
    vici_uri: String,
    unit: String,
    files: ProductionPolicyFiles,
    journal: PathBuf,
    journal_secret_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Status {
        organization_id: String,
    },
    Activate {
        organization_id: String,
        tunnel_id: String,
        configuration_sha256: String,
        configuration_json: String,
        psk: Option<String>,
    },
    Deactivate {
        organization_id: String,
        tunnel_id: String,
        configuration_sha256: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Desired {
    configuration_json: String,
    enabled: bool,
}

type State = BTreeMap<String, Desired>;

struct Plan {
    tunnel: Tunnel,
    native: ProvisioningPlan,
    sha256: String,
}

struct Gateway {
    settings: Settings,
    agent: StrongSwan,
    require_active: bool,
    _lock: File,
}

fn protected_open(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Fault("protected_file_unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Fault("protected_file_unavailable"))?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(Fault("unprotected_file"));
    }
    Ok(file)
}

fn read(file: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Fault("read_failed"))?;
    if bytes.len() > limit {
        return Err(Fault("oversized_input"));
    }
    Ok(bytes)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Fault("clock_unavailable"))?
        .as_secs())
}

fn secure_root(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
        return Err(Fault("invalid_appliance_storage"));
    }
    for entry in path.ancestors() {
        let m = fs::metadata(entry).map_err(|_| Fault("invalid_appliance_storage"))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(Fault("invalid_appliance_storage"));
        }
    }
    if fs::metadata(path)
        .map_err(|_| Fault("invalid_appliance_storage"))?
        .mode()
        & 0o077
        != 0
    {
        return Err(Fault("invalid_appliance_storage"));
    }
    // The administrator exposes a protected encrypted filesystem as the root
    // of this store. When it is unmounted the resource must refuse to start.
    let m = fs::metadata(path).map_err(|_| Fault("invalid_appliance_storage"))?;
    let parent = path.parent().ok_or(Fault("appliance_volume_not_mounted"))?;
    if fs::metadata(parent)
        .map_err(|_| Fault("invalid_appliance_storage"))?
        .dev()
        == m.dev()
    {
        return Err(Fault("appliance_volume_not_mounted"));
    }
    Ok(())
}

fn trusted_executable(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Fault("invalid_executable"));
    }
    let path = path
        .canonicalize()
        .map_err(|_| Fault("invalid_executable"))?;
    for entry in path.ancestors() {
        let m = fs::metadata(entry).map_err(|_| Fault("invalid_executable"))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(Fault("invalid_executable"));
        }
    }
    Ok(())
}

fn command(executable: &Path, args: &[&str], timeout: &str) -> Command {
    let mut cmd = Command::new("/usr/bin/timeout");
    cmd.args(["--kill-after=1", timeout])
        .arg(executable)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

fn system_command(executable: &Path, args: &[&str]) -> Result<ExitStatus> {
    command(executable, args, "12")
        .status()
        .map_err(|_| Fault("system_command_unavailable"))
}

fn execute(command: &str, args: &[&str], error: &'static str) -> Result<()> {
    if !system_command(Path::new(command), args)?.success() {
        return Err(Fault(error));
    }
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or(Fault("storage_failed"))?;
    let staging = parent.join(format!(".kvp-staging-{}", std::process::id()));
    let result = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&staging)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&staging, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staging);
    }
    result.map_err(|_| Fault("storage_failed"))
}

impl Settings {
    fn load(path: &Path) -> Result<Self> {
        if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
            return Err(Fault("invalid_appliance_settings"));
        }
        let settings: Settings = serde_json::from_slice(&read(protected_open(path)?, 64 * 1024)?)
            .map_err(|_| Fault("invalid_appliance_settings"))?;
        if !cluster_label(&settings.organization_id)
            || !cluster_label(&settings.ownership_resource)
            || !cluster_label(&settings.local_node)
            || settings.predecessor_resources.is_empty()
            || settings.predecessor_resources.len() > 8
            || settings
                .predecessor_resources
                .iter()
                .any(|id| !cluster_label(id))
            || !settings.unit.starts_with("kermaria-ipsec")
            || !settings.unit.ends_with(".service")
            || settings.unit.len() > 120
            || !settings
                .unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b))
            || !settings.vici_uri.starts_with("unix:///run/")
        {
            return Err(Fault("invalid_appliance_settings"));
        }
        Ok(settings)
    }

    fn service_state(&self) -> Result<u8> {
        match system_command(
            Path::new("/usr/bin/systemctl"),
            &["is-active", "--quiet", &self.unit],
        )?
        .code()
        {
            Some(3) => Ok(7),
            Some(0) => Ok(0),
            _ => Err(Fault("strongswan_service_unavailable")),
        }
    }

    fn verify_socket(&self) -> Result<()> {
        let path = Path::new(
            self.vici_uri
                .strip_prefix("unix://")
                .ok_or(Fault("untrusted_vici_socket"))?,
        );
        if path.canonicalize().ok().as_deref() != Some(path) {
            return Err(Fault("untrusted_vici_socket"));
        }
        let metadata = fs::symlink_metadata(path).map_err(|_| Fault("untrusted_vici_socket"))?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.mode() & 0o007 != 0
        {
            return Err(Fault("untrusted_vici_socket"));
        }
        for parent in path.ancestors().skip(1) {
            let metadata = fs::metadata(parent).map_err(|_| Fault("untrusted_vici_socket"))?;
            if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(Fault("untrusted_vici_socket"));
            }
        }
        Ok(())
    }

    fn close(&self) -> Result<()> {
        let firewall = install_filter("", "");
        let daemon = execute(
            "/usr/bin/systemctl",
            &["stop", &self.unit],
            "strongswan_service_failed",
        );
        firewall.and(daemon)?;
        if self.service_state()? != 7 {
            return Err(Fault("strongswan_stop_unverified"));
        }
        Ok(())
    }
}

fn install_filter(input: &str, forwarding: &str) -> Result<()> {
    let batch = format!("add table ip {NFT_TABLE}\ndelete table ip {NFT_TABLE}\ntable ip {NFT_TABLE} {{\n chain protect_host {{\n type filter hook input priority -10; policy accept;\n{input}}}\n chain forward {{\n type filter hook forward priority -10; policy drop;\n{forwarding}}}\n}}\n");
    let mut process = command(Path::new("/usr/sbin/nft"), &["-f", "-"], "12")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| Fault("firewall_update_failed"))?;
    let written = process
        .stdin
        .take()
        .ok_or(Fault("firewall_update_failed"))?
        .write_all(batch.as_bytes());
    let status = process
        .wait()
        .map_err(|_| Fault("firewall_update_failed"))?;
    if written.is_err() || !status.success() {
        return Err(Fault("firewall_update_failed"));
    }
    Ok(())
}

impl Gateway {
    fn load(settings: Settings, require_active: bool) -> Result<Self> {
        trusted_executable(&settings.guard)?;
        trusted_executable(&settings.safety_check)?;
        trusted_executable(&settings.swanctl)?;
        secure_root(&settings.root)?;
        for path in [
            &settings.files.history,
            &settings.files.trust_anchor,
            &settings.files.checkpoint,
            &settings.journal,
            &settings.journal_secret_file,
        ] {
            if !path.starts_with(&settings.root) || path.canonicalize().ok().as_ref() != Some(path)
            {
                return Err(Fault("authority_outside_owned_volume"));
            }
            protected_open(path)?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(settings.root.join("agent.lock"))
            .map_err(|_| Fault("appliance_lock_unavailable"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            if std::time::Instant::now() >= deadline {
                return Err(Fault("appliance_busy"));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let agent = StrongSwan {
            swanctl: settings.swanctl.clone(),
            uri: settings.vici_uri.clone(),
        };
        Ok(Self {
            settings,
            agent,
            require_active,
            _lock: lock,
        })
    }

    fn own(&self) -> Result<()> {
        secure_root(&self.settings.root)?;
        let mut args = vec![
            self.settings.ownership_resource.as_str(),
            self.settings.local_node.as_str(),
        ];
        args.extend(
            self.settings
                .predecessor_resources
                .iter()
                .map(String::as_str),
        );
        let status = command(&self.settings.guard, &args, "25")
            .env("OCF_RESOURCE_INSTANCE", &self.settings.ownership_resource)
            .env("KVP_HA_SAFETY_CHECK", &self.settings.safety_check)
            .env(
                "KVP_HA_REQUIRE_ACTIVE",
                if self.require_active { "1" } else { "0" },
            )
            .status()
            .map_err(|_| Fault("cluster_ownership_unverified"))?;
        if !status.success() {
            return Err(Fault("cluster_ownership_unverified"));
        }
        Ok(())
    }

    fn policy(&self, organization: Option<&str>) -> Result<(VerifiedPolicy, RevisionStore)> {
        let time = now()?;
        let (trust, policy) = self
            .settings
            .files
            .verify(time)
            .map_err(|_| Fault("policy_unverified"))?;
        if trust.organization_id != self.settings.organization_id
            || organization.is_some_and(|id| id != trust.organization_id)
        {
            return Err(Fault("organization_mismatch"));
        }
        let mut secret = read(protected_open(&self.settings.journal_secret_file)?, 32)?;
        let journal = RevisionStore::open(
            &self.settings.journal,
            &trust.organization_id,
            &trust.issuer_public_key,
            &secret,
        );
        secret.fill(0);
        let mut journal = journal.map_err(|_| Fault("policy_journal_unavailable"))?;
        // Advance only after the above independent anchor/profile/exact checkpoint verification.
        VerifiedPolicy::verify_active_candidate_and_commit_checked(
            policy.document(),
            policy.signature(),
            &trust.issuer_public_key,
            &trust.organization_id,
            time,
            &mut journal,
            |_| Ok(()),
        )
        .map_err(|_| Fault("policy_replay_refused"))?;
        Ok((policy, journal))
    }

    fn state(&self) -> Result<State> {
        let path = self.settings.root.join("desired.json");
        if !path.exists() {
            return Ok(State::new());
        }
        let state: State = serde_json::from_slice(&read(protected_open(&path)?, MAX_STATE)?)
            .map_err(|_| Fault("invalid_desired_state"))?;
        if state.len() > MAX_TUNNELS {
            return Err(Fault("too_many_tunnels"));
        }
        Ok(state)
    }

    fn plans(state: &State, policy: &VerifiedPolicy, journal: &RevisionStore) -> Result<Vec<Plan>> {
        let mut plans = Vec::new();
        for (id, desired) in state.iter().filter(|(_, d)| d.enabled) {
            let bytes = desired.configuration_json.as_bytes();
            let tunnel = Tunnel::parse(bytes).map_err(|_| Fault("invalid_desired_state"))?;
            if tunnel.id() != id {
                return Err(Fault("invalid_desired_state"));
            }
            policy
                .authorize_ipsec_tunnel(
                    &policy.policy().organization_id,
                    id,
                    bytes,
                    now()?,
                    journal,
                )
                .map_err(|_| Fault("tunnel_not_authorized"))?;
            let native = tunnel
                .prepare()
                .map_err(|error| Fault(crate::linux_plan_error_reason(&error)))?;
            plans.push(Plan {
                tunnel,
                native,
                sha256: fingerprint(bytes),
            });
        }
        // Prepare validates each plan. The native forwarding domain is shared.
        validate_plan_set(plans.iter().map(|plan| &plan.native))
            .map_err(|_| Fault("tunnel_resources_overlap"))?;
        Ok(plans)
    }

    fn remove_revoked_intents(
        state: &mut State,
        policy: &VerifiedPolicy,
        journal: &RevisionStore,
    ) -> Result<bool> {
        let mut changed = false;
        for (id, entry) in state.iter_mut().filter(|(_, entry)| entry.enabled) {
            match policy.authorize_ipsec_tunnel(
                &policy.policy().organization_id,
                id,
                entry.configuration_json.as_bytes(),
                now()?,
                journal,
            ) {
                Ok(()) => {}
                Err(kvp_policy::Error::Denied) => {
                    entry.enabled = false;
                    changed = true;
                }
                Err(_) => return Err(Fault("policy_unverified")),
            }
        }
        Ok(changed)
    }

    fn systemd(&self, action: &str) -> Result<()> {
        execute(
            "/usr/bin/systemctl",
            &[action, &self.settings.unit],
            "strongswan_service_failed",
        )
    }

    fn filter(&self, flows: &[Plan]) -> Result<()> {
        let mut input = String::new();
        let mut forwarding = String::new();
        for plan in flows {
            let local = plan.native.local_subnets.join(", ");
            let remote = plan.native.remote_subnets.join(", ");
            let (incoming, outgoing) = if let Some(device) = &plan.native.xfrm_interface_name {
                (
                    format!("iifname \"{device}\""),
                    format!("oifname \"{device}\""),
                )
            } else {
                let ids = plan
                    .native
                    .reqids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                (
                    format!("ipsec in reqid {{ {ids} }}"),
                    format!("ipsec out reqid {{ {ids} }}"),
                )
            };
            writeln!(input, "{incoming} counter drop").unwrap();
            for (filter, source, destination) in
                [(&incoming, &remote, &local), (&outgoing, &local, &remote)]
            {
                if let Some(mss) = plan.native.mss.filter(|mss| *mss != 0) {
                    writeln!(forwarding, "{filter} ip saddr {{ {source} }} ip daddr {{ {destination} }} tcp flags & (syn | rst) == syn tcp option maxseg size > {mss} tcp option maxseg size set {mss}").unwrap();
                }
                writeln!(
                    forwarding,
                    "{filter} ip saddr {{ {source} }} ip daddr {{ {destination} }} counter accept"
                )
                .unwrap();
            }
        }
        install_filter(&input, &forwarding)
    }

    fn close(&self) -> Result<()> {
        self.settings.close()
    }

    fn add_interface(&self, plan: &Plan) -> Result<()> {
        let Some(name) = &plan.native.xfrm_interface_name else {
            return Ok(());
        };
        let id = plan
            .native
            .xfrm_interface_id
            .ok_or(Fault("invalid_xfrm_plan"))?
            .to_string();
        let wan = &plan.native.wan_interface;
        // Names in this prefix are reserved on the dedicated appliance. An
        // existing link is never adopted or deleted here on an activation.
        execute(
            "/usr/sbin/ip",
            &[
                "link", "add", name, "type", "xfrm", "dev", wan, "if_id", &id,
            ],
            "xfrm_create_failed",
        )?;
        if let Some(mtu) = plan.native.mtu {
            execute(
                "/usr/sbin/ip",
                &["link", "set", "dev", name, "mtu", &mtu.to_string()],
                "mtu_apply_failed",
            )?;
        }
        execute(
            "/usr/sbin/ip",
            &["link", "set", "dev", name, "up"],
            "xfrm_start_failed",
        )?;
        if let Some(address) = &plan.native.tunnel_address {
            execute(
                "/usr/sbin/ip",
                &["address", "add", address, "dev", name],
                "xfrm_address_failed",
            )?;
        }
        for prefix in &plan.native.static_routes {
            execute(
                "/usr/sbin/ip",
                &["route", "add", prefix, "dev", name],
                "route_install_failed",
            )?;
        }
        Ok(())
    }

    fn render_connections(&self, plans: &[Plan]) -> Result<String> {
        let mut config = String::from("connections {\n");
        for plan in plans {
            let tunnel = &plan.tunnel;
            let mut addresses: BTreeSet<Ipv4Addr> = BTreeSet::new();
            for addr in (tunnel.remote_endpoint.as_str(), 500)
                .to_socket_addrs()
                .map_err(|_| Fault("remote_dns_failed"))?
            {
                if let std::net::IpAddr::V4(addr) = addr.ip() {
                    addresses.insert(addr);
                }
            }
            let protected = crate::subnets(&tunnel.local_subnets)
                .map_err(|_| Fault("invalid_desired_state"))?
                .into_iter()
                .chain(
                    crate::subnets(&tunnel.remote_subnets)
                        .map_err(|_| Fault("invalid_desired_state"))?,
                )
                .collect::<Vec<_>>();
            if addresses.is_empty()
                || addresses.len() > 8
                || addresses.iter().any(|address| {
                    !crate::unicast(*address)
                        || *address == tunnel.local_address
                        || protected.iter().any(|entry| entry.0.contains(*address))
                })
            {
                return Err(Fault("remote_dns_outside_wan_scope"));
            }
            for address in &addresses {
                execute(
                    "/usr/sbin/ip",
                    &[
                        "-4",
                        "route",
                        "get",
                        &address.to_string(),
                        "from",
                        &tunnel.local_address.to_string(),
                        "oif",
                        &plan.native.wan_interface,
                    ],
                    "wan_binding_unavailable",
                )?;
            }
            let original = format!("remote_addrs = {}", tunnel.remote_endpoint);
            let addresses = addresses
                .iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let text = plan
                .native
                .swanctl_connections
                .strip_prefix("connections {\n")
                .and_then(|s| s.strip_suffix("}\n"))
                .ok_or(Fault("invalid_provider_plan"))?;
            config.push_str(
                &text
                    .replace(&original, &format!("remote_addrs = {addresses}"))
                    .replace("start_action = none", "start_action = start")
                    .replace("dpd_action = clear", "dpd_action = restart"),
            );
        }
        config.push_str("}\n");
        Ok(config)
    }

    fn credential_file(&self, reference: &str) -> PathBuf {
        self.settings.root.join(format!("psk-{reference}.key"))
    }

    fn load_credentials(&self, plans: &[Plan]) -> Result<()> {
        let mut peers = BTreeSet::new();
        for plan in plans {
            match &plan.tunnel.authentication {
                Authentication::PreSharedKey { credential } => {
                    let remote = plan
                        .tunnel
                        .remote_identity
                        .as_deref()
                        .unwrap_or(&plan.tunnel.remote_endpoint);
                    // Match only the distinct remote identity. All site peers
                    // typically share the same local cluster identity.
                    if !peers.insert(remote.trim_start_matches('@').to_ascii_lowercase()) {
                        return Err(Fault("psk_identity_conflict"));
                    }
                    let mut key = read(protected_open(&self.credential_file(credential))?, 4096)?;
                    let loaded = if !key.is_empty() {
                        self.agent
                            .load_shared(credential, remote, &key)
                            .map_err(|_| Fault("strongswan_psk_load_failed"))
                    } else {
                        Err(Fault("invalid_psk_material"))
                    };
                    key.fill(0);
                    loaded?;
                }
                Authentication::Certificate {
                    certificate,
                    remote_ca,
                } => {
                    let dir = &self.settings.root;
                    let identity = read(
                        protected_open(&dir.join("x509").join(certificate))?,
                        64 * 1024,
                    )?;
                    let ca = read(
                        protected_open(&dir.join("x509ca").join(remote_ca))?,
                        64 * 1024,
                    )?;
                    let name = certificate
                        .rsplit_once('.')
                        .ok_or(Fault("invalid_certificate_reference"))?
                        .0;
                    let key_path = dir.join("private").join(format!("{name}.key"));
                    let mut private = read(protected_open(&key_path)?, 64 * 1024)?;
                    let loaded = self
                        .agent
                        .load_private_key(&private)
                        .map_err(|_| Fault("strongswan_private_key_load_failed"));
                    private.fill(0);
                    loaded?;
                    self.agent
                        .load_x509(&identity, false)
                        .map_err(|_| Fault("strongswan_certificate_load_failed"))?;
                    self.agent
                        .load_x509(&ca, true)
                        .map_err(|_| Fault("strongswan_ca_load_failed"))?;
                }
            }
        }
        Ok(())
    }

    fn replace_runtime(&self, previous: &State, plans: &[Plan], expires_at: u64) -> Result<()> {
        self.own()?;
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map_err(|_| Fault("ipv4_forwarding_unavailable"))?
            .trim()
            != "1"
            || fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
                .is_ok_and(|forwarding| forwarding.trim() != "0")
        {
            return Err(Fault("invalid_appliance_forwarding_scope"));
        }
        let config = self.render_connections(plans)?;
        let mut ids = BTreeMap::new();
        for old in previous.values() {
            let tunnel = Tunnel::parse(old.configuration_json.as_bytes())
                .map_err(|_| Fault("invalid_desired_state"))?;
            if let Network::RouteBased { interface_id, .. } = tunnel.network {
                ids.insert(format!("kvp{interface_id:08x}"), interface_id);
            }
        }
        self.close()?;
        let apply = (|| {
            for (name, id) in ids {
                if Path::new("/sys/class/net").join(&name).exists() {
                    if !observed_xfrm(&name, id)? {
                        return Err(Fault("foreign_xfrm_interface"));
                    }
                    execute(
                        "/usr/sbin/ip",
                        &["link", "delete", "dev", &name],
                        "xfrm_remove_failed",
                    )?;
                }
            }
            let path = self.settings.root.join("connections.conf");
            atomic_write(&path, config.as_bytes())?;
            for plan in plans {
                self.add_interface(plan)?;
            }
            self.own()?;
            self.systemd("start")?;
            self.settings.verify_socket()?;
            self.load_credentials(plans)?;
            self.agent
                .load_connection(&path)
                .map_err(|_| Fault("strongswan_configuration_failed"))?;
            self.check_native_inventory(plans)?;
            self.own()?;
            if now()? >= expires_at {
                return Err(Fault("policy_expired_during_activation"));
            }
            self.filter(plans)
        })();
        if apply.is_err() {
            self.close()?;
        }
        apply
    }

    fn check_native_inventory(&self, plans: &[Plan]) -> Result<()> {
        self.settings.verify_socket()?;
        let actual: BTreeSet<_> = self
            .agent
            .connections()
            .map_err(|_| Fault("native_status_unavailable"))?
            .into_iter()
            .collect();
        let expected = plans
            .iter()
            .map(|plan| plan.native.connection_name.clone())
            .collect::<BTreeSet<_>>();
        if actual != expected {
            return Err(Fault("native_configurations_diverged"));
        }
        Ok(())
    }

    fn check_new_interface(before: &State, tunnel: &Tunnel) -> Result<()> {
        let Network::RouteBased { interface_id, .. } = tunnel.network else {
            return Ok(());
        };
        let name = format!("kvp{interface_id:08x}");
        if !Path::new("/sys/class/net").join(&name).exists() {
            return Ok(());
        }
        for previous in before.values() {
            let old = Tunnel::parse(previous.configuration_json.as_bytes())
                .map_err(|_| Fault("invalid_desired_state"))?;
            if old.id() == tunnel.id()
                && matches!(old.network, Network::RouteBased { interface_id: old_id, .. } if old_id == interface_id)
                && observed_xfrm(&name, interface_id)?
            {
                return Ok(());
            }
        }
        Err(Fault("foreign_xfrm_interface"))
    }

    fn change(&self, request: Request) -> Result<Value> {
        self.own()?;
        let mut state = self.state()?;
        let before = state.clone();
        match request {
            Request::Status { organization_id } => {
                let (policy, journal) = self.policy(Some(&organization_id))?;
                let plans = Self::plans(&state, &policy, &journal)?;
                self.check_native_inventory(&plans)?;
                let associations = self
                    .agent
                    .list()
                    .map_err(|_| Fault("native_status_unavailable"))?;
                self.own()?;
                if !system_command(
                    Path::new("/usr/bin/systemctl"),
                    &["is-active", "--quiet", &self.settings.unit],
                )?
                .success()
                {
                    return Err(Fault("native_status_unavailable"));
                }
                let mut tunnels: Vec<Value> =
                    plans.iter().map(|p| observe(p, &associations)).collect();
                for (id, draft) in state.iter().filter(|(_, e)| !e.enabled) {
                    tunnels.push(json!({"tunnelId":id,"configurationSha256":fingerprint(draft.configuration_json.as_bytes()),"state":"inactive"}));
                }
                return Ok(
                    json!({"available":true,"ownerNode":self.settings.local_node,"tunnels":tunnels}),
                );
            }
            Request::Activate {
                organization_id,
                tunnel_id,
                configuration_sha256,
                configuration_json,
                psk,
            } => {
                let bytes = configuration_json.as_bytes();
                if bytes.len() > MAX_DOCUMENT_BYTES || fingerprint(bytes) != configuration_sha256 {
                    return Err(Fault("configuration_hash_mismatch"));
                }
                let tunnel = Tunnel::parse(bytes).map_err(|_| Fault("invalid_configuration"))?;
                if tunnel.id() != tunnel_id {
                    return Err(Fault("configuration_id_mismatch"));
                }
                Self::check_new_interface(&before, &tunnel)?;
                let (policy, journal) = self.policy(Some(&organization_id))?;
                Self::remove_revoked_intents(&mut state, &policy, &journal)?;
                if state
                    .get(&tunnel_id)
                    .is_some_and(|old| old.enabled && old.configuration_json != configuration_json)
                {
                    return Err(Fault("deactivate_old_revision_first"));
                }
                policy
                    .authorize_ipsec_tunnel(&organization_id, &tunnel_id, bytes, now()?, &journal)
                    .map_err(|_| Fault("tunnel_not_authorized"))?;
                state.insert(
                    tunnel_id,
                    Desired {
                        configuration_json,
                        enabled: true,
                    },
                );
                let plans = Self::plans(&state, &policy, &journal)?;
                if let Some(psk) = psk {
                    let Authentication::PreSharedKey { credential } = &tunnel.authentication else {
                        return Err(Fault("invalid_psk_material"));
                    };
                    if !(1..=4096).contains(&psk.len()) {
                        return Err(Fault("invalid_psk_material"));
                    }
                    let path = self.credential_file(credential);
                    if path.exists() {
                        let mut existing = read(protected_open(&path)?, 4096)?;
                        let matches = existing == psk.as_bytes();
                        existing.fill(0);
                        if !matches {
                            return Err(Fault("immutable_psk_reference"));
                        }
                    } else {
                        atomic_write(&path, psk.as_bytes())?;
                    }
                }
                self.commit_state(&state)?;
                self.replace_runtime(&before, &plans, policy.policy().expires_at)?;
            }
            Request::Deactivate {
                organization_id,
                tunnel_id,
                configuration_sha256,
            } => {
                if organization_id != self.settings.organization_id {
                    return Err(Fault("organization_mismatch"));
                }
                let desired = state
                    .get_mut(&tunnel_id)
                    .ok_or(Fault("unknown_runtime_tunnel"))?;
                if fingerprint(desired.configuration_json.as_bytes()) != configuration_sha256 {
                    return Err(Fault("configuration_hash_mismatch"));
                }
                desired.enabled = false;
                self.commit_state(&state)?;
                let Ok((policy, journal)) = self.policy(Some(&organization_id)) else {
                    self.close()?;
                    return Ok(json!({"accepted":true}));
                };
                if Self::remove_revoked_intents(&mut state, &policy, &journal)? {
                    self.commit_state(&state)?;
                }
                let plans = Self::plans(&state, &policy, &journal).inspect_err(|_| {
                    let _ = self.close();
                })?;
                self.replace_runtime(&before, &plans, policy.policy().expires_at)
                    .inspect_err(|_| {
                        let _ = self.close();
                    })?;
            }
        }
        Ok(json!({"accepted":true}))
    }

    fn commit_state(&self, state: &State) -> Result<()> {
        if state.len() > MAX_TUNNELS {
            return Err(Fault("too_many_tunnels"));
        }
        self.own()?;
        let bytes = serde_json::to_vec(state).map_err(|_| Fault("invalid_desired_state"))?;
        atomic_write(&self.settings.root.join("desired.json"), &bytes)
    }

    fn start(&self) -> Result<()> {
        self.own()?;
        let mut state = self.state()?;
        let (policy, journal) = self.policy(None)?;
        if Self::remove_revoked_intents(&mut state, &policy, &journal)? {
            self.commit_state(&state)?;
        }
        let plans = Self::plans(&state, &policy, &journal)?;
        self.replace_runtime(&state, &plans, policy.policy().expires_at)
    }

    fn monitor(&self) -> Result<u8> {
        let health = (|| {
            self.own()?;
            let (policy, journal) = self.policy(None)?;
            let mut state = self.state()?;
            let before = state.clone();
            if Self::remove_revoked_intents(&mut state, &policy, &journal)? {
                self.commit_state(&state)?;
                let plans = Self::plans(&state, &policy, &journal)?;
                self.replace_runtime(&before, &plans, policy.policy().expires_at)?;
            }
            let plans = Self::plans(&state, &policy, &journal)?;
            self.check_native_inventory(&plans)?;
            self.agent
                .list()
                .map_err(|_| Fault("native_status_unavailable"))?;
            execute(
                "/usr/sbin/nft",
                &["list", "table", "ip", NFT_TABLE],
                "firewall_unavailable",
            )?;
            Ok(0)
        })();
        if health.is_err() {
            self.close()?;
        }
        health
    }
}

fn observed_xfrm(name: &str, expected_id: u32) -> Result<bool> {
    let child = command(
        Path::new("/usr/sbin/ip"),
        &["-j", "-d", "link", "show", "dev", name],
        "5",
    )
    .stdout(Stdio::piped())
    .spawn()
    .map_err(|_| Fault("xfrm_status_unavailable"))?;
    let output = child
        .wait_with_output()
        .map_err(|_| Fault("xfrm_status_unavailable"))?;
    if !output.status.success() || output.stdout.len() > 32768 {
        return Err(Fault("xfrm_status_unavailable"));
    }
    let links: Vec<Value> =
        serde_json::from_slice(&output.stdout).map_err(|_| Fault("xfrm_status_unavailable"))?;
    let [link] = links.as_slice() else {
        return Err(Fault("xfrm_status_unavailable"));
    };
    let id = &link["linkinfo"]["info_data"]["if_id"];
    let id = id.as_u64().or_else(|| {
        id.as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(|s| u64::from_str_radix(s, 16).ok())
    });
    Ok(link["ifname"].as_str() == Some(name)
        && link["linkinfo"]["info_kind"].as_str() == Some("xfrm")
        && id == Some(expected_id.into()))
}

fn observe(plan: &Plan, associations: &[Association]) -> Value {
    let matching: Vec<_> = associations
        .iter()
        .filter(|a| a.connection_name == plan.native.connection_name && a.ike_up)
        .collect();
    let mut up = 0;
    let mut bytes_in = 0u128;
    let mut bytes_out = 0u128;
    for (child, reqid) in plan.native.children.iter().zip(&plan.native.reqids) {
        let matching_children = matching
            .iter()
            .flat_map(|assoc| &assoc.children)
            .filter(|a| a.installed && a.name == *child && a.reqid == *reqid)
            .collect::<Vec<_>>();
        if !matching_children.is_empty() {
            up += 1;
            bytes_in += matching_children
                .iter()
                .map(|a| u128::from(a.bytes_in))
                .sum::<u128>();
            bytes_out += matching_children
                .iter()
                .map(|a| u128::from(a.bytes_out))
                .sum::<u128>();
        }
    }
    let state = if up == plan.native.children.len() {
        "established"
    } else if up == 0 {
        "negotiating"
    } else {
        "partial"
    };
    let uptime = if state == "established" {
        matching.iter().filter_map(|a| a.uptime_seconds).min()
    } else {
        None
    };
    json!({"tunnelId":plan.tunnel.id(),"configurationSha256":plan.sha256,"state":state,
        "uptimeSeconds":uptime,"bytesIn": bytes_in.to_string(),"bytesOut": bytes_out.to_string()})
}

pub fn dispatch(args: Vec<OsString>) -> Option<u8> {
    let first = args.first()?.to_str()?;
    if !matches!(
        first,
        "appliance" | "cluster-start" | "cluster-stop" | "cluster-monitor"
    ) {
        return None;
    }
    if args.len() != 2 || unsafe { libc::geteuid() } != 0 {
        return Some(2);
    }
    let path = PathBuf::from(&args[1]);
    if first == "appliance" {
        let output = (|| {
            let request = serde_json::from_slice(&read(io::stdin().lock(), MAX_REQUEST)?)
                .map_err(|_| Fault("invalid_request"))?;
            Gateway::load(Settings::load(&path)?, true)?.change(request)
        })()
        .unwrap_or_else(|fault| json!({"available":false,"error":fault.0,"tunnels":[]}));
        println!("{output}");
        return Some(0);
    }
    let result = Settings::load(&path).and_then(|settings| match first {
        "cluster-start" => Gateway::load(settings, false)?.start().map(|_| 0),
        "cluster-stop" => settings.close().map(|_| 0),
        _ if settings.service_state()? == 7 => Ok(7),
        _ => Gateway::load(settings, true)?.monitor(),
    });
    Some(result.unwrap_or_else(|error| {
        eprintln!("{}", error.0);
        1
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strongswan::ChildAssociation;

    #[test]
    fn custom_local_ports_are_refused_with_actionable_fault_before_apply() {
        let document = json!({
            "tunnel_id":"example", "local_address":"192.0.2.5", "wan_interface":"wan0",
            "remote_endpoint":"192.0.2.6", "request_id_base":75, "ike_version":"ikev1",
            "authentication":{"type":"pre_shared_key","credential":"example-key"},
            "network":{"mode":"policy_based"}, "local_subnets":["10.1.0.0/24"],
            "remote_subnets":["10.2.0.0/24"], "profile":{"mode":"auto"},
            "local_ike_port":55424, "local_natt_port":55425
        });
        let tunnel = Tunnel::parse(&serde_json::to_vec(&document).unwrap()).unwrap();
        let error = tunnel.prepare().unwrap_err();
        assert_eq!(
            crate::linux_plan_error_reason(&error),
            "linux_ipsec_local_ports_unsupported"
        );
    }

    #[test]
    fn native_status_matches_every_expected_esp_association() {
        let document = json!({
            "tunnel_id":"example", "local_address":"192.0.2.5", "wan_interface":"wan0",
            "remote_endpoint":"192.0.2.6", "request_id_base":75, "ike_version":"ikev1",
            "authentication":{"type":"pre_shared_key","credential":"example-key"},
            "network":{"mode":"policy_based"}, "local_subnets":["10.1.0.0/24"],
            "remote_subnets":["10.2.0.0/24","10.3.0.0/24"], "profile":{"mode":"auto"},
        });
        let tunnel = Tunnel::parse(&serde_json::to_vec(&document).unwrap()).unwrap();
        let native = tunnel.prepare().unwrap();
        let mut association = Association {
            connection_name: native.connection_name.clone(),
            ike_up: true,
            uptime_seconds: Some(15),
            children: native
                .children
                .iter()
                .zip(&native.reqids)
                .map(|(name, reqid)| ChildAssociation {
                    name: name.clone(),
                    installed: true,
                    reqid: *reqid,
                    bytes_in: 10,
                    bytes_out: 20,
                })
                .collect(),
        };
        let plan = Plan {
            tunnel,
            native,
            sha256: "a".repeat(64),
        };
        assert_eq!(observe(&plan, &[])["state"], "negotiating");
        assert_eq!(
            observe(&plan, &[association.clone()])["state"],
            "established"
        );
        assert_eq!(observe(&plan, &[association.clone()])["bytesOut"], "40");
        association.children[1].reqid = 901;
        assert_eq!(observe(&plan, &[association.clone()])["state"], "partial");
        association.ike_up = false;
        assert_eq!(observe(&plan, &[association])["state"], "negotiating");
    }
}
