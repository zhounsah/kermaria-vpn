//! Propriétaire expérimental d'un namespace Linux neuf, jamais de la machine.
//! Aucun ResourceSnapshot global ni droit d'admission ne sort de ce module.
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const MAX_JOURNAL: u64 = 1024 * 1024;
const DNS_BASELINE: &str = "# Kermaria VPN LAB_ONLY baseline\n";
const DNS_ACTIVE: &str =
    "# Kermaria VPN LAB_ONLY\nsearch owner.lab.invalid\nnameserver 10.254.231.1\n";
const INTERFACE: &str = "kvpown0";
const ROUTE: &str = "10.254.231.1/32";
const ROUTE_PROTOCOL: &str = "242";

fn resource_contract() -> String {
    format!("LAB_ONLY|{INTERFACE}|{ROUTE}|{ROUTE_PROTOCOL}|{DNS_ACTIVE}")
}

fn refused(reason: &str) -> io::Error {
    io::Error::other(reason.to_owned())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn nonce_valid(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value != "0".repeat(32)
}
fn protected(meta: &fs::Metadata, directory: bool) -> io::Result<()> {
    if meta.uid() != 0
        || meta.mode() & 0o077 != 0
        || (directory && !meta.is_dir())
        || (!directory && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(refused("unprotected_owner_storage"));
    }
    Ok(())
}
fn open_file(root: &Path, name: &str) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(root.join(name))?;
    protected(&file.metadata()?, false)?;
    Ok(file)
}
fn require_tmpfs(directory: &File) -> io::Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the supplied statfs on success.
    if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: initialized by successful fstatfs above.
    if unsafe { stat.assume_init() }.f_type != libc::TMPFS_MAGIC {
        return Err(refused("lab_tmpfs_required"));
    }
    Ok(())
}
fn lock_directory(directory: &File) -> io::Result<()> {
    // SAFETY: this live directory descriptor outlives every resource operation.
    if unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(refused("reservation_busy"));
    }
    Ok(())
}

/// Les trois identités empêchent de reprendre le bail dans un autre namespace
/// ou après reboot. Elles n'attestent pas une isolation face à root hostile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    boot: String,
    net: String,
    mount: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    scope: Scope,
    directory: (u64, u64),
    journal: (u64, u64),
    dns: (u64, u64),
    resources: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRecord {
    identity: Identity,
    tag: Vec<u8>,
}
fn file_identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}
impl Scope {
    fn current() -> io::Result<Self> {
        let read_ns = |process: &str, kind: &str| -> io::Result<String> {
            Ok(fs::read_link(format!("/proc/{process}/ns/{kind}"))?
                .to_string_lossy()
                .into_owned())
        };
        let net = read_ns("self", "net")?;
        let mount = read_ns("self", "mnt")?;
        if net == read_ns("1", "net")? || mount == read_ns("1", "mnt")? {
            return Err(refused("private_namespaces_required"));
        }
        // SAFETY: geteuid has no parameters and does not mutate memory.
        if unsafe { libc::geteuid() } != 0 {
            return Err(refused("lab_root_required"));
        }
        // A bind mount must not propagate to any peer mount namespace.
        for line in fs::read_to_string("/proc/self/mountinfo")?.lines() {
            let before = line
                .split(" - ")
                .next()
                .ok_or_else(|| refused("mountinfo"))?;
            if before
                .split_whitespace()
                .any(|s| s.starts_with("shared:") || s.starts_with("master:"))
            {
                return Err(refused("private_mount_propagation_required"));
            }
        }
        Ok(Self {
            boot: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                .trim()
                .into(),
            net,
            mount,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    links: Value,
    routes_v4: Value,
    routes_v6: Value,
    rules_v4: Value,
    rules_v6: Value,
    dns: String,
    dns_device: u64,
    dns_inode: u64,
    dns_mount: String,
}
fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    // No shell, environment-controlled executable or arbitrary command string.
    let output = Command::new("/usr/sbin/ip")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() || output.stdout.len() > 128 * 1024 {
        return Err(refused("native_ip_failed"));
    }
    Ok(output.stdout)
}
fn ip_json(args: &[&str]) -> io::Result<Value> {
    let value: Value = serde_json::from_slice(&ip(args)?)?;
    if !value.is_array() {
        return Err(refused("native_inventory_invalid"));
    }
    Ok(value)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Reserved,
    Active,
    Releasing,
    Released,
    Quarantine,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    version: u8,
    record: u64,
    request: u64,
    nonce: String,
    scope: Scope,
    phase: Phase,
    resources: String,
    previous: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    payload: Payload,
    tag: Vec<u8>,
}
struct Journal {
    file: File,
    key: hmac::Key,
    last: Option<Payload>,
    previous: String,
    nonces: BTreeSet<String>,
    poisoned: bool,
}
impl Journal {
    fn open(mut file: File, key: &[u8]) -> io::Result<Self> {
        // SAFETY: this live descriptor is held for the full reservation lifetime.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(refused("reservation_busy"));
        }
        if key.len() != 32 || file.metadata()?.len() > MAX_JOURNAL {
            return Err(refused("journal_invalid"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            return Err(refused("journal_incomplete"));
        }
        let mut journal = Self {
            file,
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
            last: None,
            previous: "0".repeat(64),
            nonces: BTreeSet::new(),
            poisoned: false,
        };
        for line in bytes.split(|b| *b == b'\n').filter(|s| !s.is_empty()) {
            let record: Record = serde_json::from_slice(line)?;
            hmac::verify(
                &journal.key,
                &serde_json::to_vec(&record.payload)?,
                &record.tag,
            )
            .map_err(|_| refused("journal_authentication_failed"))?;
            journal.check(&record.payload)?;
            journal.accept(record.payload, hex(&record.tag));
        }
        Ok(journal)
    }
    fn check(&self, next: &Payload) -> io::Result<()> {
        if next.version != 1
            || next.resources != resource_contract()
            || next.previous != self.previous
            || !nonce_valid(&next.nonce)
            || next.record != self.last.as_ref().map_or(1, |p| p.record + 1)
        {
            return Err(refused("journal_sequence_invalid"));
        }
        let valid = match &self.last {
            None => next.phase == Phase::Reserved && next.request == 1,
            Some(last) if last.phase == Phase::Released => {
                next.phase == Phase::Reserved
                    && next.request == last.request + 1
                    && !self.nonces.contains(&next.nonce)
                    && next.scope == last.scope
            }
            Some(last) => {
                next.request == last.request
                    && next.nonce == last.nonce
                    && next.scope == last.scope
                    && matches!(
                        (&last.phase, &next.phase),
                        (Phase::Reserved, Phase::Active | Phase::Quarantine)
                            | (Phase::Active, Phase::Releasing | Phase::Quarantine)
                            | (Phase::Releasing, Phase::Released | Phase::Quarantine)
                    )
            }
        };
        if !valid {
            return Err(refused("journal_transition_invalid"));
        }
        Ok(())
    }
    fn accept(&mut self, payload: Payload, tag: String) {
        self.nonces.insert(payload.nonce.clone());
        self.previous = tag;
        self.last = Some(payload);
    }
    fn append(&mut self, scope: &Scope, request: u64, nonce: &str, phase: Phase) -> io::Result<()> {
        if self.poisoned {
            return Err(refused("journal_poisoned"));
        }
        let payload = Payload {
            version: 1,
            record: self.last.as_ref().map_or(1, |p| p.record + 1),
            request,
            nonce: nonce.into(),
            scope: scope.clone(),
            phase,
            resources: resource_contract(),
            previous: self.previous.clone(),
        };
        self.check(&payload)?;
        let tag = hmac::sign(&self.key, &serde_json::to_vec(&payload)?)
            .as_ref()
            .to_vec();
        let mut bytes = serde_json::to_vec(&Record {
            payload: payload.clone(),
            tag: tag.clone(),
        })?;
        bytes.push(b'\n');
        if self.file.metadata()?.len() + bytes.len() as u64 > MAX_JOURNAL {
            self.poisoned = true;
            return Err(refused("journal_full"));
        }
        self.poisoned = true;
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.accept(payload, hex(&tag));
        self.poisoned = false;
        Ok(())
    }
}

/// Exclusivité du tuple fixe interface/route/DNS dans CE namespace LAB.
/// Le verrou est conservé entre collecte, intention durable, effets et retrait.
/// Root et des programmes externes peuvent ignorer flock : aucune promesse globale.
pub struct NamespaceOwner {
    root: PathBuf,
    directory: File,
    identity: File,
    dns: File,
    journal: Journal,
    scope: Scope,
    baseline: Option<Observation>,
    active: Option<Observation>,
}
impl NamespaceOwner {
    pub fn open(root: &Path) -> io::Result<Self> {
        let scope = Scope::current()?;
        // Require a private tmpfs run directory; reject symlinked path components.
        if !root.is_absolute() {
            return Err(refused("absolute_storage_required"));
        }
        let mut walked = PathBuf::new();
        for component in root.components() {
            walked.push(component.as_os_str());
            if fs::symlink_metadata(&walked)?.file_type().is_symlink() {
                return Err(refused("storage_symlink"));
            }
        }
        let directory = File::open(root)?;
        protected(&directory.metadata()?, true)?;
        require_tmpfs(&directory)?;
        lock_directory(&directory)?;
        let dns = open_file(root, "resolv.conf")?;
        let mut key_file = open_file(root, "key")?;
        if key_file.metadata()?.len() != 32 {
            return Err(refused("journal_key_invalid"));
        }
        let mut key = [0u8; 32];
        key_file.read_exact(&mut key)?;
        let journal_file = open_file(root, "journal")?;
        let mut identity = open_file(root, "identity")?;
        let mut identity_bytes = Vec::new();
        (&mut identity)
            .take(8193)
            .read_to_end(&mut identity_bytes)?;
        if identity_bytes.len() > 8192 {
            return Err(refused("identity_oversize"));
        }
        let record: IdentityRecord = serde_json::from_slice(&identity_bytes)?;
        hmac::verify(
            &hmac::Key::new(hmac::HMAC_SHA256, &key),
            &serde_json::to_vec(&record.identity)?,
            &record.tag,
        )
        .map_err(|_| refused("identity_authentication_failed"))?;
        if record.identity.scope != scope {
            return Err(refused("journal_scope_changed"));
        }
        if record.identity.directory != file_identity(&directory)?
            || record.identity.journal != file_identity(&journal_file)?
            || record.identity.dns != file_identity(&dns)?
            || record.identity.resources != resource_contract()
        {
            return Err(refused("journal_identity_changed_quarantine"));
        }
        let journal = Journal::open(journal_file, &key)?;
        key.fill(0);
        let mut owner = Self {
            root: root.to_owned(),
            directory,
            identity,
            dns,
            journal,
            scope,
            baseline: None,
            active: None,
        };
        if let Some(last) = owner.journal.last.clone() {
            if last.scope != owner.scope {
                return Err(refused("journal_scope_changed"));
            }
            if last.phase != Phase::Released {
                if last.phase != Phase::Quarantine {
                    owner.journal.append(
                        &last.scope,
                        last.request,
                        &last.nonce,
                        Phase::Quarantine,
                    )?;
                }
                return Err(refused("recovery_quarantine_no_cleanup"));
            }
        }
        owner.observe()?;
        Ok(owner)
    }
    fn check_storage(&self) -> io::Result<()> {
        // Pinning detects replacement by a cooperating or accidental writer;
        // the protected directory is the trust boundary, not a root adversary.
        for (path, file) in [
            (self.root.clone(), &self.directory),
            (self.root.join("resolv.conf"), &self.dns),
            (self.root.join("journal"), &self.journal.file),
            (self.root.join("identity"), &self.identity),
        ] {
            let path_meta = fs::symlink_metadata(path)?;
            let fd_meta = file.metadata()?;
            if path_meta.file_type().is_symlink()
                || path_meta.dev() != fd_meta.dev()
                || path_meta.ino() != fd_meta.ino()
            {
                return Err(refused("storage_identity_changed"));
            }
            protected(&fd_meta, fd_meta.is_dir())?;
        }
        Ok(())
    }
    pub fn observe(&mut self) -> io::Result<Observation> {
        self.check_storage()?;
        if Scope::current()? != self.scope {
            return Err(refused("namespace_changed"));
        }
        let target = fs::metadata("/etc/resolv.conf")?;
        let pinned = self.dns.metadata()?;
        if target.dev() != pinned.dev() || target.ino() != pinned.ino() {
            return Err(refused("private_dns_bind_required"));
        }
        let mounts = fs::read_to_string("/proc/self/mountinfo")?;
        let dns_path = fs::canonicalize("/etc/resolv.conf")?;
        let dns_mounts: Vec<&str> = mounts
            .lines()
            .filter(|line| line.split_whitespace().nth(4) == dns_path.to_str())
            .collect();
        if dns_mounts.len() != 1 {
            return Err(refused("dns_mount_ambiguous"));
        }
        self.dns.seek(SeekFrom::Start(0))?;
        let mut dns = String::new();
        (&mut self.dns).take(4097).read_to_string(&mut dns)?;
        if dns.len() > 4096 {
            return Err(refused("dns_oversize"));
        }
        let observation = Observation {
            links: ip_json(&["-j", "-details", "link", "show"])?,
            routes_v4: ip_json(&["-j", "-4", "route", "show", "table", "all"])?,
            routes_v6: ip_json(&["-j", "-6", "route", "show", "table", "all"])?,
            rules_v4: ip_json(&["-j", "-4", "rule", "show"])?,
            rules_v6: ip_json(&["-j", "-6", "rule", "show"])?,
            dns,
            dns_device: pinned.dev(),
            dns_inode: pinned.ino(),
            dns_mount: dns_mounts[0].into(),
        };
        // Bracket namespace/storage identity. Netlink dumps are sequential, not
        // a kernel transaction; the private LAB and cooperating lock are required.
        self.check_storage()?;
        if Scope::current()? != self.scope {
            return Err(refused("namespace_changed"));
        }
        Ok(observation)
    }
    fn write_dns(&mut self, content: &str) -> io::Result<()> {
        self.check_storage()?;
        self.dns.seek(SeekFrom::Start(0))?;
        self.dns.set_len(0)?;
        self.dns.write_all(content.as_bytes())?;
        self.dns.sync_all()
    }
    fn phase(&mut self, phase: Phase) -> io::Result<()> {
        let last = self
            .journal
            .last
            .clone()
            .ok_or_else(|| refused("no_reservation"))?;
        self.journal
            .append(&self.scope, last.request, &last.nonce, phase)
    }
    fn quarantine<T>(&mut self) -> io::Result<T> {
        self.active = None;
        self.phase(Phase::Quarantine)?;
        Err(refused("resource_quarantine_no_cleanup"))
    }
    pub fn reserve(&mut self, request: u64, nonce: &str) -> io::Result<()> {
        self.reserve_with_lab_checkpoint(request, nonce, |_| Ok(()))
    }
    /// Instrumentation explicite du banc : permet une vraie mort de processus
    /// après intention synchronisée ou effet natif. Aucun chemin produit.
    pub fn reserve_with_lab_checkpoint(
        &mut self,
        request: u64,
        nonce: &str,
        mut checkpoint: impl FnMut(&'static str) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.active.is_some() || !nonce_valid(nonce) {
            return Err(refused("invalid_reservation"));
        }
        let before = self.observe()?;
        let links = before
            .links
            .as_array()
            .ok_or_else(|| refused("invalid_links"))?;
        if links.len() != 1
            || links[0]["ifname"] != "lo"
            || before.routes_v4 != json!([])
            || before.routes_v6 != json!([])
            || before.dns != DNS_BASELINE
            || before.rules_v4
                != json!([
                {"priority":0,"src":"all","table":"local"},
                {"priority":32766,"src":"all","table":"main"},
                {"priority":32767,"src":"all","table":"default"}])
            || before.rules_v6
                != json!([
                {"priority":0,"src":"all","table":"local"},
                {"priority":32766,"src":"all","table":"main"}])
        {
            return Err(refused("fresh_namespace_required"));
        }
        // All targets are reserved together before the first OS effect. A
        // partially applied intent is never retried or deleted on restart.
        self.journal
            .append(&self.scope, request, nonce, Phase::Reserved)?;
        self.baseline = Some(before.clone());
        let apply = (|| -> io::Result<Observation> {
            checkpoint("intent_durable")?;
            ip(&["link", "add", INTERFACE, "type", "dummy"])?;
            checkpoint("interface_created")?;
            ip(&[
                "link",
                "set",
                "dev",
                INTERFACE,
                "alias",
                &format!("KVP-LAB-{nonce}"),
            ])?;
            ip(&["link", "set", "dev", INTERFACE, "addrgenmode", "none"])?;
            ip(&["link", "set", "dev", INTERFACE, "up"])?;
            ip(&[
                "-4",
                "route",
                "add",
                ROUTE,
                "dev",
                INTERFACE,
                "proto",
                ROUTE_PROTOCOL,
            ])?;
            checkpoint("route_created")?;
            self.write_dns(DNS_ACTIVE)?;
            let after = self.observe()?;
            let links = after
                .links
                .as_array()
                .ok_or_else(|| refused("invalid_links"))?;
            let route = after
                .routes_v4
                .as_array()
                .ok_or_else(|| refused("invalid_routes"))?;
            if links.len() != 2
                || links[0] != before.links[0]
                || links[1]["ifname"] != INTERFACE
                || links[1]["ifalias"] != format!("KVP-LAB-{nonce}")
                || links[1]["linkinfo"]["info_kind"] != "dummy"
                || route.len() != 1
                || route[0]["dst"] != "10.254.231.1"
                || route[0]["dev"] != INTERFACE
                || route[0]["protocol"] != ROUTE_PROTOCOL
                || after.routes_v6
                    != json!([
                    {"type":"multicast","dst":"ff00::/8","dev":INTERFACE,"table":"local",
                     "protocol":"kernel","metric":256,"flags":[],"pref":"medium"}])
                || after.rules_v4 != before.rules_v4
                || after.rules_v6 != before.rules_v6
                || after.dns != DNS_ACTIVE
                || after.dns_mount != before.dns_mount
            {
                return Err(refused("resource_verification_failed"));
            }
            Ok(after)
        })();
        match apply {
            Ok(after) => {
                self.phase(Phase::Active)?;
                self.active = Some(after);
                Ok(())
            }
            Err(_) => self.quarantine(),
        }
    }
    pub fn verify(&mut self) -> io::Result<Observation> {
        let expected = self
            .active
            .clone()
            .ok_or_else(|| refused("no_active_reservation"))?;
        match self.observe() {
            Ok(actual) if actual == expected => Ok(actual),
            _ => self.quarantine(),
        }
    }
    pub fn release(&mut self) -> io::Result<()> {
        self.verify()?;
        self.phase(Phase::Releasing)?;
        let cleanup = (|| -> io::Result<()> {
            // Exact observed route, interface identity/alias and DNS mount have
            // just been verified under the reservation lock. No broad flush.
            ip(&[
                "-4",
                "route",
                "del",
                ROUTE,
                "dev",
                INTERFACE,
                "proto",
                ROUTE_PROTOCOL,
            ])?;
            ip(&["link", "del", "dev", INTERFACE])?;
            self.write_dns(DNS_BASELINE)?;
            let restored = self.observe()?;
            if self.baseline.as_ref() != Some(&restored) {
                return Err(refused("baseline_not_restored"));
            }
            Ok(())
        })();
        if cleanup.is_err() {
            return self.quarantine();
        }
        self.phase(Phase::Released)?;
        self.active = None;
        self.baseline = None;
        Ok(())
    }
}

/// Préprovisionnement explicite, exclusivement dans un répertoire tmpfs privé.
/// Le montage privé de ce fichier sur /etc/resolv.conf appartient au banc.
pub fn provision(root: &Path) -> io::Result<()> {
    let scope = Scope::current()?;
    if !root.is_absolute() {
        return Err(refused("absolute_storage_required"));
    }
    let parent = root
        .parent()
        .ok_or_else(|| refused("storage_parent_required"))?;
    require_tmpfs(&File::open(parent)?)?;
    fs::DirBuilder::new().mode(0o700).create(root)?;
    let directory = File::open(root)?;
    lock_directory(&directory)?;
    let mut key = vec![0u8; 32];
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| refused("random_unavailable"))?;
    for (name, content) in [
        ("journal", Vec::new()),
        ("resolv.conf", DNS_BASELINE.as_bytes().to_vec()),
        ("key", key.clone()),
    ] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name))?;
        file.write_all(&content)?;
        file.sync_all()?;
    }
    let identity = Identity {
        scope,
        directory: file_identity(&directory)?,
        journal: file_identity(&open_file(root, "journal")?)?,
        dns: file_identity(&open_file(root, "resolv.conf")?)?,
        resources: resource_contract(),
    };
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, &key),
        &serde_json::to_vec(&identity)?,
    )
    .as_ref()
    .to_vec();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("identity"))?;
    file.write_all(&serde_json::to_vec(&IdentityRecord { identity, tag })?)?;
    file.sync_all()?;
    key.fill(0);
    directory.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope {
            boot: "test_boot".into(),
            net: "test_net".into(),
            mount: "test_mount".into(),
        }
    }
    fn journal(path: &Path, key: &[u8]) -> io::Result<Journal> {
        Journal::open(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)?,
            key,
        )
    }
    #[test]
    fn journal_lock_replay_and_terminal_quarantine() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut first = journal(&path, &[1; 32]).unwrap();
        assert!(journal(&path, &[1; 32]).is_err());
        let nonce = "11".repeat(16);
        first.append(&scope(), 1, &nonce, Phase::Reserved).unwrap();
        first.append(&scope(), 1, &nonce, Phase::Active).unwrap();
        first.append(&scope(), 1, &nonce, Phase::Releasing).unwrap();
        first.append(&scope(), 1, &nonce, Phase::Released).unwrap();
        drop(first);
        let mut second = journal(&path, &[1; 32]).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(second
            .append(&scope(), 1, &"22".repeat(16), Phase::Reserved)
            .is_err());
        assert!(second.append(&scope(), 2, &nonce, Phase::Reserved).is_err());
        assert_eq!(before, fs::read(&path).unwrap());
        second
            .append(&scope(), 2, &"22".repeat(16), Phase::Reserved)
            .unwrap();
        second
            .append(&scope(), 2, &"22".repeat(16), Phase::Quarantine)
            .unwrap();
        assert!(second
            .append(&scope(), 3, &"33".repeat(16), Phase::Reserved)
            .is_err());
    }
    #[test]
    fn journal_detects_tampering_wrong_key_and_incomplete_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut store = journal(&path, &[1; 32]).unwrap();
        store
            .append(&scope(), 1, &"11".repeat(16), Phase::Reserved)
            .unwrap();
        store
            .append(&scope(), 1, &"11".repeat(16), Phase::Active)
            .unwrap();
        drop(store);
        assert!(journal(&path, &[2; 32]).is_err());
        let original = fs::read(&path).unwrap();
        let modified = String::from_utf8(original.clone())
            .unwrap()
            .replace("test_net", "evil_net");
        fs::write(&path, modified).unwrap();
        assert!(journal(&path, &[1; 32]).is_err());
        fs::write(&path, &original[..original.len() - 1]).unwrap();
        assert!(journal(&path, &[1; 32]).is_err());
        let last_line = original.split_inclusive(|b| *b == b'\n').last().unwrap();
        fs::write(&path, last_line).unwrap();
        assert!(journal(&path, &[1; 32]).is_err());
    }
    #[test]
    fn journal_rejects_scope_switch_and_out_of_order_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let mut store = journal(&path, &[1; 32]).unwrap();
        store
            .append(&scope(), 1, &"11".repeat(16), Phase::Reserved)
            .unwrap();
        assert!(store
            .append(&scope(), 1, &"11".repeat(16), Phase::Released)
            .is_err());
        let mut other = scope();
        other.net = "other".into();
        assert!(store
            .append(&other, 1, &"11".repeat(16), Phase::Active)
            .is_err());
        store
            .append(&scope(), 1, &"11".repeat(16), Phase::Quarantine)
            .unwrap();
    }
    #[test]
    fn journal_write_failure_poisoned_before_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        fs::write(&path, []).unwrap();
        let mut store = Journal::open(File::open(&path).unwrap(), &[1; 32]).unwrap();
        assert!(store
            .append(&scope(), 1, &"11".repeat(16), Phase::Reserved)
            .is_err());
        assert!(store.poisoned);
        assert!(store.last.is_none());
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
    }
}
