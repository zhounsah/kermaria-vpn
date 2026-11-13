//! Fixed, ephemeral LAB_ONLY topology. Never a product Backend or an admission authority.
//! All mutation commands enter freshly created anonymous namespaces before exec.
//! Root, the kernel, mounts and the protected system tools remain trusted.
use crate::linux_observer::{
    protected_binary, protected_executable, run_bounded, run_bounded_input, terminate,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{fs::MetadataExt, process::CommandExt},
    },
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const DEADLINE: Duration = Duration::from_secs(5);
const LIMIT: usize = 65_536;
const IFACES: [&str; 2] = ["kvpwa", "kvpwb"];
const VETHS: [&str; 2] = ["kvpva", "kvpvb"];
pub(crate) const ADDRESSES: [&str; 2] = ["10.254.68.1/32", "10.254.68.2/32"];
const DESTINATIONS: [&str; 2] = ["10.254.68.2", "10.254.68.1"];
const ENDPOINTS: [&str; 2] = ["198.18.20.2:51822", "198.18.20.1:51821"];
const PORTS: [&str; 2] = ["51821", "51822"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    OptIn,
    Preflight,
    Namespace,
    Keys,
    PolicyBinding,
    Underlay,
    Interface,
    Ownership,
    Traffic,
    Teardown,
}

/// Only public lifecycle facts, never process output or keys.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TeardownEvidence {
    pub namespace_baselines_restored: bool,
    pub host_routes_and_udp_unchanged: bool,
    pub handles_released: bool,
    pub no_namespace_process_references: bool,
}
impl TeardownEvidence {
    pub fn verified(&self) -> bool {
        self.namespace_baselines_restored
            && self.host_routes_and_udp_unchanged
            && self.handles_released
            && self.no_namespace_process_references
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LabError {
    pub stage: Stage,
    pub rollback: TeardownEvidence,
}
fn error(stage: Stage) -> LabError {
    LabError {
        stage,
        rollback: TeardownEvidence::default(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrafficEvidence {
    pub correlated_handshakes: usize,
    pub bidirectional_transfer: bool,
    pub bidirectional_icmp: bool,
}

#[derive(Eq, PartialEq)]
struct Snapshot {
    routes4: Vec<u8>,
    routes6: Vec<u8>,
    udp: Vec<u8>,
    links: Vec<u8>,
}
struct Namespace {
    handle: File,
    label: String,
    baseline: Option<Snapshot>,
}
struct OwnedInterface {
    index: u64,
    alias: String,
    public_key: String,
    peer: String,
}
struct OwnedLink {
    namespace: usize,
    name: &'static str,
    index: u64,
    alias: String,
}

/// Owns exactly two WireGuard devices, one veth pair and three new namespaces.
/// There is no caller-selected interface, endpoint, address, route or command.
/// Call `close` for evidence. Drop is best effort and never implies success.
pub struct LinuxLabPair {
    wg: File,
    ip: File,
    ss: File,
    ping: File,
    namespaces: Vec<Namespace>,
    owned: [Option<OwnedInterface>; 2],
    veth_owned: Vec<OwnedLink>,
    host: Snapshot,
    quarantined: bool,
    process_uncertain: bool,
    closed: bool,
}

/// Fresh anonymous namespaces and generated keys, before any WireGuard device,
/// underlay, address, route or UDP listener exists. Private keys stay in memfd.
pub struct PreparedLinuxLabPair {
    pub(crate) pair: LinuxLabPair,
    pub(crate) keys: [LabKey; 2],
}
pub(crate) struct LabKey {
    private: File,
    public: String,
    raw: [u8; 32],
}
impl PreparedLinuxLabPair {
    /// Public keys in device order; no private key is exported.
    pub fn public_keys(&self) -> [[u8; 32]; 2] {
        [self.keys[0].raw, self.keys[1].raw]
    }
    pub fn close(self) -> Result<TeardownEvidence, LabError> {
        self.pair.close()
    }
}

fn memfile(name: &std::ffi::CStr) -> Result<File, LabError> {
    // SAFETY: a static NUL-terminated name and documented memfd flags.
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(error(Stage::Keys));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    if unsafe { libc::fchmod(fd, 0o600) } != 0 {
        return Err(error(Stage::Keys));
    }
    Ok(file)
}
fn seal(file: &File) -> Result<(), LabError> {
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
        return Err(error(Stage::Keys));
    }
    Ok(())
}

/// Stage externally obtained executable bytes in an immutable anonymous file.
/// The independent expected hash is mandatory; computing it from `image` does
/// not establish provenance. No binary is redistributed by this crate.
pub fn sealed_wg_image(image: &[u8], expected: &[u8; 32]) -> Result<File, LabError> {
    if image.is_empty()
        || image.len() > 2_000_000
        || !image.starts_with(b"\x7fELF")
        || digest(&SHA256, image).as_ref() != expected
    {
        return Err(error(Stage::Preflight));
    }
    let mut file = memfile(c"kvp-wg-executable")?;
    file.write_all(image).map_err(|_| error(Stage::Preflight))?;
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o500) } != 0 {
        return Err(error(Stage::Preflight));
    }
    seal(&file)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| error(Stage::Preflight))?;
    Ok(file)
}

fn protected_tool(path: &str) -> Result<File, LabError> {
    protected_executable(Path::new(path), 8_000_000).map_err(|_| error(Stage::Preflight))
}

fn command(binary: &File, namespace: Option<&File>, args: &[&str]) -> Command {
    let mut cmd = Command::new(format!("/proc/self/fd/{}", binary.as_raw_fd()));
    cmd.args(args).env_clear();
    let namespace = namespace.map(AsRawFd::as_raw_fd);
    // SAFETY: only async-signal-safe syscalls in the fork child, no allocations.
    // CLOEXEC closes inherited namespace and executable handles after exec.
    unsafe {
        cmd.pre_exec(move || {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = namespace {
                if libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    cmd
}

fn read(binary: &File, namespace: Option<&File>, args: &[&str]) -> Result<Vec<u8>, LabError> {
    run_bounded(&mut command(binary, namespace, args), DEADLINE, LIMIT)
        .map_err(|_| error(Stage::Preflight))
}
fn snapshot(ip: &File, ss: &File, namespace: Option<&File>) -> Result<Snapshot, LabError> {
    Ok(Snapshot {
        routes4: read(
            ip,
            namespace,
            &["-j", "-4", "route", "show", "table", "all"],
        )?,
        routes6: read(
            ip,
            namespace,
            &["-j", "-6", "route", "show", "table", "all"],
        )?,
        udp: read(ss, namespace, &["-H", "-l", "-u", "-n"])?,
        links: read(ip, namespace, &["-j", "link", "show"])?,
    })
}
fn fresh_namespace() -> Result<File, LabError> {
    // unshare affects only this short-lived thread; the caller never changes ns.
    // There is no persistent namespace process and no named mount to clean up.
    std::thread::spawn(|| {
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(error(Stage::Namespace));
        }
        File::open("/proc/thread-self/ns/net").map_err(|_| error(Stage::Namespace))
    })
    .join()
    .map_err(|_| error(Stage::Namespace))?
}
fn label(handle: &File) -> Result<String, LabError> {
    std::fs::read_link(format!("/proc/self/fd/{}", handle.as_raw_fd()))
        .map(|s| s.to_string_lossy().into_owned())
        .map_err(|_| error(Stage::Namespace))
}
fn public_key(data: &[u8]) -> Result<String, LabError> {
    let value = std::str::from_utf8(data)
        .map_err(|_| error(Stage::Keys))?
        .trim_end_matches('\n');
    let decoded = STANDARD.decode(value).map_err(|_| error(Stage::Keys))?;
    if decoded.len() != 32 || decoded.iter().all(|b| *b == 0) || STANDARD.encode(&decoded) != value
    {
        return Err(error(Stage::Keys));
    }
    Ok(value.into())
}

impl LinuxLabPair {
    pub fn prepare(
        path: &Path,
        expected: &[u8; 32],
        opt_in: &str,
    ) -> Result<PreparedLinuxLabPair, LabError> {
        require_opt_in(opt_in)?;
        let wg = protected_binary(path, expected).map_err(|_| error(Stage::Preflight))?;
        Self::prepare_inner(wg, opt_in, None)
    }

    pub fn start(path: &Path, expected: &[u8; 32], opt_in: &str) -> Result<Self, LabError> {
        require_opt_in(opt_in)?;
        let wg = protected_binary(path, expected).map_err(|_| error(Stage::Preflight))?;
        Self::start_inner(wg, opt_in, None)
    }

    /// Alternative for filesystems without trustworthy Unix path permissions:
    /// only a sealed, root-owned regular memfd matching the trusted hash passes.
    pub fn start_sealed(mut wg: File, expected: &[u8; 32], opt_in: &str) -> Result<Self, LabError> {
        Self::validate_sealed(&mut wg, expected, opt_in)?;
        Self::start_inner(wg, opt_in, None)
    }

    pub fn prepare_sealed(
        mut wg: File,
        expected: &[u8; 32],
        opt_in: &str,
    ) -> Result<PreparedLinuxLabPair, LabError> {
        Self::validate_sealed(&mut wg, expected, opt_in)?;
        Self::prepare_inner(wg, opt_in, None)
    }

    fn validate_sealed(wg: &mut File, expected: &[u8; 32], opt_in: &str) -> Result<(), LabError> {
        require_opt_in(opt_in)?;
        let required =
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
        let seals = unsafe { libc::fcntl(wg.as_raw_fd(), libc::F_GET_SEALS) };
        let md = wg.metadata().map_err(|_| error(Stage::Preflight))?;
        if seals < 0
            || seals & required != required
            || !md.is_file()
            || md.uid() != 0
            || md.len() > 2_000_000
        {
            return Err(error(Stage::Preflight));
        }
        wg.seek(SeekFrom::Start(0))
            .map_err(|_| error(Stage::Preflight))?;
        let mut image = Vec::new();
        Read::by_ref(wg)
            .take(2_000_001)
            .read_to_end(&mut image)
            .map_err(|_| error(Stage::Preflight))?;
        if !image.starts_with(b"\x7fELF") || digest(&SHA256, &image).as_ref() != expected {
            return Err(error(Stage::Preflight));
        }
        Ok(())
    }

    fn start_inner(wg: File, opt_in: &str, fail_at: Option<Stage>) -> Result<Self, LabError> {
        let PreparedLinuxLabPair { mut pair, keys } = Self::prepare_inner(wg, opt_in, fail_at)?;
        if let Err(mut failure) = pair.configure(keys, fail_at) {
            failure.rollback = pair.cleanup();
            return Err(failure);
        }
        Ok(pair)
    }

    fn prepare_inner(
        wg: File,
        opt_in: &str,
        fail_at: Option<Stage>,
    ) -> Result<PreparedLinuxLabPair, LabError> {
        require_opt_in(opt_in)?;
        if unsafe { libc::geteuid() } != 0 || !Path::new("/sys/module/wireguard").is_dir() {
            return Err(error(Stage::Preflight));
        }
        let ip = protected_tool("/usr/bin/ip")?;
        let ss = protected_tool("/usr/bin/ss")?;
        let ping = protected_tool("/usr/bin/ping")?;
        let host = snapshot(&ip, &ss, None)?;
        let mut pair = Self {
            wg,
            ip,
            ss,
            ping,
            host,
            namespaces: vec![],
            owned: [None, None],
            veth_owned: vec![],
            quarantined: false,
            process_uncertain: false,
            closed: false,
        };
        match pair.setup_keys(fail_at) {
            Ok(keys) => Ok(PreparedLinuxLabPair { pair, keys }),
            Err(mut failure) => {
                failure.rollback = pair.cleanup();
                Err(failure)
            }
        }
    }

    fn run(
        &mut self,
        namespace: usize,
        wg: bool,
        args: &[&str],
        stage: Stage,
    ) -> Result<Vec<u8>, LabError> {
        let tool = if wg { &self.wg } else { &self.ip };
        let result = read(tool, Some(&self.namespaces[namespace].handle), args);
        if result.is_err() {
            self.process_uncertain = true;
            self.quarantined = true;
        }
        result.map_err(|_| error(stage))
    }
    fn checkpoint(fail_at: Option<Stage>, stage: Stage) -> Result<(), LabError> {
        if fail_at == Some(stage) {
            Err(error(stage))
        } else {
            Ok(())
        }
    }
    fn setup_keys(&mut self, fail_at: Option<Stage>) -> Result<[LabKey; 2], LabError> {
        let host_label = std::fs::read_link("/proc/thread-self/ns/net")
            .map_err(|_| error(Stage::Namespace))?
            .to_string_lossy()
            .into_owned();
        for _ in 0..3 {
            let handle = fresh_namespace()?;
            let name = label(&handle)?;
            if name == host_label || self.namespaces.iter().any(|n| n.label == name) {
                return Err(error(Stage::Namespace));
            }
            // Own the handle before launching any child. Even a failed initial
            // observation must remain included in release/reference evidence.
            self.namespaces.push(Namespace {
                handle,
                label: name,
                baseline: None,
            });
            let handle = &self.namespaces.last().unwrap().handle;
            // Prove the initial namespace has only down loopback and no route.
            let initial = snapshot(&self.ip, &self.ss, Some(handle)).inspect_err(|_| {
                self.process_uncertain = true;
            })?;
            let links: serde_json::Value =
                serde_json::from_slice(&initial.links).map_err(|_| error(Stage::Namespace))?;
            if initial.routes4 != b"[]\n"
                || initial.routes6 != b"[]\n"
                || !initial.udp.is_empty()
                || links
                    .as_array()
                    .is_none_or(|a| a.len() != 1 || a[0]["ifname"] != "lo")
            {
                return Err(error(Stage::Namespace));
            }
            read(&self.ip, Some(handle), &["link", "set", "lo", "up"]).inspect_err(|_| {
                self.process_uncertain = true;
            })?;
            let baseline = snapshot(&self.ip, &self.ss, Some(handle)).inspect_err(|_| {
                self.process_uncertain = true;
            })?;
            self.namespaces.last_mut().unwrap().baseline = Some(baseline);
        }
        Self::checkpoint(fail_at, Stage::Namespace)?;
        let (a_private, a_public) = self.generate_key(0)?;
        let (b_private, b_public) = self.generate_key(1)?;
        Self::checkpoint(fail_at, Stage::Keys)?;
        let make_key = |private, public: String| {
            let raw = STANDARD
                .decode(&public)
                .map_err(|_| error(Stage::Keys))?
                .try_into()
                .map_err(|_| error(Stage::Keys))?;
            Ok(LabKey {
                private,
                public,
                raw,
            })
        };
        Ok([
            make_key(a_private, a_public)?,
            make_key(b_private, b_public)?,
        ])
    }

    pub(crate) fn configure(
        &mut self,
        keys: [LabKey; 2],
        fail_at: Option<Stage>,
    ) -> Result<(), LabError> {
        self.configure_checked(keys, fail_at, &mut || Ok(()))
    }

    pub(crate) fn configure_checked(
        &mut self,
        keys: [LabKey; 2],
        fail_at: Option<Stage>,
        check: &mut impl FnMut() -> Result<(), LabError>,
    ) -> Result<(), LabError> {
        // Preparation can remain pending while an external issuer signs keys.
        // Refuse any change during that gap before creating native resources.
        self.check_prepared()?;
        let [a, b] = keys;
        let (a_private, a_public) = (a.private, a.public);
        let (b_private, b_public) = (b.private, b.public);
        check()?;
        self.run(
            2,
            false,
            &[
                "link", "add", VETHS[0], "type", "veth", "peer", "name", VETHS[1],
            ],
            Stage::Underlay,
        )?;
        for veth in VETHS {
            let mut nonce = [0u8; 16];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| error(Stage::Ownership))?;
            let alias = format!("KermariaVPN:LAB_ONLY:{}", STANDARD.encode(nonce));
            self.run(
                2,
                false,
                &["link", "set", veth, "alias", &alias],
                Stage::Ownership,
            )?;
            let index = self.device_identity(2, veth, "veth")?.0;
            self.veth_owned.push(OwnedLink {
                namespace: 2,
                name: veth,
                index,
                alias,
            });
        }
        // ip opens the target path after exec, so use the parent's pinned FD.
        for (i, veth) in VETHS.iter().enumerate() {
            check()?;
            let target = format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                self.namespaces[i].handle.as_raw_fd()
            );
            self.run(
                2,
                false,
                &["link", "set", veth, "netns", &target],
                Stage::Underlay,
            )?;
            self.veth_owned[i].namespace = i;
        }
        Self::checkpoint(fail_at, Stage::Underlay)?;
        for (i, veth) in VETHS.iter().enumerate() {
            check()?;
            let address = if i == 0 {
                "198.18.20.1/30"
            } else {
                "198.18.20.2/30"
            };
            self.run(
                i,
                false,
                &["address", "add", address, "dev", veth],
                Stage::Underlay,
            )?;
            check()?;
            self.run(i, false, &["link", "set", veth, "up"], Stage::Underlay)?;
        }
        for (i, private, local, peer) in [
            (0, a_private, a_public.clone(), b_public.clone()),
            (1, b_private, b_public, a_public),
        ] {
            check()?;
            self.run(
                i,
                false,
                &["link", "add", IFACES[i], "type", "wireguard"],
                Stage::Interface,
            )?;
            let mut nonce = [0u8; 16];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| error(Stage::Ownership))?;
            let alias = format!("KermariaVPN:LAB_ONLY:{}", STANDARD.encode(nonce));
            self.run(
                i,
                false,
                &["link", "set", IFACES[i], "alias", &alias],
                Stage::Ownership,
            )?;
            let index = self.link_identity(i)?.0;
            // Record the created instance before configuration for rollback.
            self.owned[i] = Some(OwnedInterface {
                index,
                alias,
                public_key: String::new(),
                peer: peer.clone(),
            });
            check()?;
            let mut cmd = command(
                &self.wg,
                Some(&self.namespaces[i].handle),
                &[
                    "set",
                    IFACES[i],
                    "private-key",
                    "/proc/self/fd/0",
                    "listen-port",
                    PORTS[i],
                    "peer",
                    &peer,
                    "allowed-ips",
                    ADDRESSES[1 - i],
                    "endpoint",
                    ENDPOINTS[i],
                ],
            );
            if run_bounded_input(&mut cmd, DEADLINE, LIMIT, Stdio::from(private)).is_err() {
                self.process_uncertain = true;
                return Err(error(Stage::Interface));
            }
            self.owned[i].as_mut().unwrap().public_key = local;
            self.check_owner(i)?;
            check()?;
            self.run(
                i,
                false,
                &["address", "add", ADDRESSES[i], "dev", IFACES[i]],
                Stage::Interface,
            )?;
            check()?;
            self.run(
                i,
                false,
                &["link", "set", IFACES[i], "up"],
                Stage::Interface,
            )?;
            check()?;
            self.run(
                i,
                false,
                &["route", "add", ADDRESSES[1 - i], "dev", IFACES[i]],
                Stage::Interface,
            )?;
            Self::checkpoint(fail_at, Stage::Interface)?;
        }
        self.check_owner(0)?;
        self.check_owner(1)?;
        Ok(())
    }

    fn check_prepared(&mut self) -> Result<(), LabError> {
        let intact = !self.closed
            && !self.quarantined
            && !self.process_uncertain
            && self.namespaces.len() == 3
            && self.owned.iter().all(Option::is_none)
            && self.veth_owned.is_empty()
            && self.namespaces.iter().all(|n| {
                snapshot(&self.ip, &self.ss, Some(&n.handle))
                    .is_ok_and(|s| Some(&s) == n.baseline.as_ref())
            })
            && snapshot(&self.ip, &self.ss, None).is_ok_and(|s| s == self.host);
        if !intact {
            self.quarantined = true;
            return Err(error(Stage::Ownership));
        }
        Ok(())
    }

    fn generate_key(&mut self, i: usize) -> Result<(File, String), LabError> {
        let mut private = memfile(c"kvp-wg-private")?;
        let mut cmd = command(&self.wg, Some(&self.namespaces[i].handle), &["genkey"]);
        // A faulty genkey must not fill memory through its redirected stdout.
        unsafe {
            cmd.pre_exec(|| {
                let limit = libc::rlimit {
                    rlim_cur: 45,
                    rlim_max: 45,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                private.try_clone().map_err(|_| error(Stage::Keys))?,
            ))
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| error(Stage::Keys))?;
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(None) if start.elapsed() < DEADLINE => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    terminate(child);
                    self.process_uncertain = true;
                    return Err(error(Stage::Keys));
                }
            }
        }
        if private.metadata().map_err(|_| error(Stage::Keys))?.len() != 45 {
            return Err(error(Stage::Keys));
        }
        seal(&private)?;
        private
            .seek(SeekFrom::Start(0))
            .map_err(|_| error(Stage::Keys))?;
        let data = run_bounded_input(
            &mut command(&self.wg, Some(&self.namespaces[i].handle), &["pubkey"]),
            DEADLINE,
            45,
            Stdio::from(private.try_clone().map_err(|_| error(Stage::Keys))?),
        );
        let data = data.map_err(|_| {
            self.process_uncertain = true;
            error(Stage::Keys)
        })?;
        private
            .seek(SeekFrom::Start(0))
            .map_err(|_| error(Stage::Keys))?;
        Ok((private, public_key(&data)?))
    }

    fn link_identity(&mut self, i: usize) -> Result<(u64, String), LabError> {
        self.device_identity(i, IFACES[i], "wireguard")
    }
    fn device_identity(
        &mut self,
        i: usize,
        name: &str,
        kind: &str,
    ) -> Result<(u64, String), LabError> {
        let data = self.run(
            i,
            false,
            &["-j", "-d", "link", "show", "dev", name],
            Stage::Ownership,
        )?;
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(&data).map_err(|_| error(Stage::Ownership))?;
        if rows.len() != 1 || rows[0]["ifname"] != name || rows[0]["linkinfo"]["info_kind"] != kind
        {
            return Err(error(Stage::Ownership));
        }
        Ok((
            rows[0]["ifindex"].as_u64().ok_or(error(Stage::Ownership))?,
            rows[0]["ifalias"].as_str().unwrap_or("").into(),
        ))
    }
    fn check_owner(&mut self, i: usize) -> Result<(), LabError> {
        let result = (|| {
            let (index, alias) = self.link_identity(i)?;
            let own = self.owned[i].as_ref().ok_or(error(Stage::Ownership))?;
            if index != own.index || alias != own.alias {
                return Err(error(Stage::Ownership));
            }
            let expected_local = own.public_key.clone();
            let expected_peer = own.peer.clone();
            if !expected_local.is_empty() {
                let key = self.run(
                    i,
                    true,
                    &["show", IFACES[i], "public-key"],
                    Stage::Ownership,
                )?;
                if public_key(&key)? != expected_local {
                    return Err(error(Stage::Ownership));
                }
                let peers = self.run(i, true, &["show", IFACES[i], "peers"], Stage::Ownership)?;
                if peers != format!("{expected_peer}\n").as_bytes() {
                    return Err(error(Stage::Ownership));
                }
                for (field, expected) in [
                    (
                        "allowed-ips",
                        format!("{expected_peer}\t{}\n", ADDRESSES[1 - i]),
                    ),
                    ("endpoints", format!("{expected_peer}\t{}\n", ENDPOINTS[i])),
                    ("listen-port", format!("{}\n", PORTS[i])),
                ] {
                    if self.run(i, true, &["show", IFACES[i], field], Stage::Ownership)?
                        != expected.as_bytes()
                    {
                        return Err(error(Stage::Ownership));
                    }
                }
            }
            Ok(())
        })();
        if result.is_err() {
            self.quarantined = true;
        }
        result
    }

    /// Real kernel traffic and peer-correlated observations, not Kermaria identity
    /// or possession attestation. A failed operation quarantines this instance.
    pub fn exercise(&mut self) -> Result<TrafficEvidence, LabError> {
        self.exercise_checked(&mut || Ok(()))
    }
    pub(crate) fn exercise_checked(
        &mut self,
        check: &mut impl FnMut() -> Result<(), LabError>,
    ) -> Result<TrafficEvidence, LabError> {
        if self.closed || self.quarantined {
            return Err(error(Stage::Ownership));
        }
        let result = (|| {
            for (i, destination) in DESTINATIONS.iter().enumerate() {
                self.check_owner(i)?;
                check()?;
                let output = read(
                    &self.ping,
                    Some(&self.namespaces[i].handle),
                    &[
                        "-n",
                        "-q",
                        "-I",
                        IFACES[i],
                        "-c",
                        "2",
                        "-W",
                        "1",
                        destination,
                    ],
                );
                if output.is_err() {
                    self.process_uncertain = true;
                    return Err(error(Stage::Traffic));
                }
                check_ping(&output?)?;
                self.check_owner(i)?;
                check()?;
            }
            for (i, interface) in IFACES.iter().enumerate() {
                let peer = self.owned[i]
                    .as_ref()
                    .ok_or(error(Stage::Ownership))?
                    .peer
                    .clone();
                for field in ["latest-handshakes", "transfer"] {
                    let data = self.run(i, true, &["show", interface, field], Stage::Traffic)?;
                    check_counters(&data, &peer, if field == "transfer" { 2 } else { 1 })?;
                }
                self.check_owner(i)?;
            }
            Ok(TrafficEvidence {
                correlated_handshakes: 2,
                bidirectional_transfer: true,
                bidirectional_icmp: true,
            })
        })();
        if result
            .as_ref()
            .is_err_and(|e| e.stage != Stage::PolicyBinding)
        {
            self.quarantined = true;
        }
        result
    }

    pub fn close(mut self) -> Result<TeardownEvidence, LabError> {
        let evidence = self.cleanup();
        if evidence.verified() {
            Ok(evidence)
        } else {
            Err(LabError {
                stage: Stage::Teardown,
                rollback: evidence,
            })
        }
    }
    pub(crate) fn cleanup(&mut self) -> TeardownEvidence {
        if self.closed {
            return TeardownEvidence::default();
        }
        let mut evidence = TeardownEvidence::default();
        // A failed bounded process might still be in an uninterruptible syscall.
        // Never issue a destructive retry or claim a confirmed rollback then.
        let mut safe = !self.quarantined && !self.process_uncertain;
        if safe {
            for i in 0..2 {
                if self.owned[i].is_some() && self.check_owner(i).is_err() {
                    safe = false;
                    break;
                }
            }
        }
        if safe {
            for (i, interface) in IFACES.iter().enumerate() {
                if self.owned[i].is_some()
                    && self
                        .run(i, false, &["link", "delete", interface], Stage::Teardown)
                        .is_err()
                {
                    safe = false;
                    break;
                }
            }
            if safe && !self.veth_owned.is_empty() {
                for i in 0..self.veth_owned.len() {
                    let link = &self.veth_owned[i];
                    let (namespace, name, expected_index, expected_alias) =
                        (link.namespace, link.name, link.index, link.alias.clone());
                    if self.device_identity(namespace, name, "veth").ok()
                        != Some((expected_index, expected_alias))
                    {
                        safe = false;
                        break;
                    }
                }
                if safe {
                    let link = &self.veth_owned[0];
                    let (namespace, name) = (link.namespace, link.name);
                    safe = self
                        .run(namespace, false, &["link", "delete", name], Stage::Teardown)
                        .is_ok();
                }
            }
        }

        evidence.namespace_baselines_restored = safe
            && self.namespaces.iter().all(|n| {
                snapshot(&self.ip, &self.ss, Some(&n.handle))
                    .is_ok_and(|s| Some(&s) == n.baseline.as_ref())
            });
        let labels: Vec<_> = self.namespaces.iter().map(|n| n.label.clone()).collect();
        self.namespaces.clear();
        evidence.handles_released = true;
        evidence.no_namespace_process_references = no_references(&labels);
        evidence.host_routes_and_udp_unchanged =
            snapshot(&self.ip, &self.ss, None).is_ok_and(|s| s == self.host);
        self.closed = true;
        evidence
    }
}
impl Drop for LinuxLabPair {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.cleanup();
        }
    }
}

fn require_opt_in(value: &str) -> Result<(), LabError> {
    if value == "LAB_ONLY" && std::env::var("KVP_WG_NATIVE_ADAPTER").as_deref() == Ok("LAB_ONLY") {
        Ok(())
    } else {
        Err(error(Stage::OptIn))
    }
}
fn check_counters(data: &[u8], peer: &str, count: usize) -> Result<(), LabError> {
    let text = std::str::from_utf8(data).map_err(|_| error(Stage::Traffic))?;
    let lines: Vec<_> = text.lines().collect();
    if lines.len() != 1 {
        return Err(error(Stage::Traffic));
    }
    let values: Vec<_> = lines[0].split('\t').collect();
    if values.len() != count + 1
        || values[0] != peer
        || values[1..].iter().any(|n| {
            n.is_empty()
                || !n.bytes().all(|b| b.is_ascii_digit())
                || n.parse::<u64>().map_or(true, |n| n == 0)
        })
    {
        return Err(error(Stage::Traffic));
    }
    Ok(())
}

fn check_ping(data: &[u8]) -> Result<(), LabError> {
    // ping exit 0 alone can mean partial delivery. Require both replies in the
    // fixed C-locale summary; raw output is never included in the error.
    let text = std::str::from_utf8(data).map_err(|_| error(Stage::Traffic))?;
    let mut summaries = text
        .lines()
        .filter(|line| line.starts_with("2 packets transmitted,"));
    if !summaries
        .next()
        .is_some_and(|line| line.starts_with("2 packets transmitted, 2 received, 0% packet loss,"))
        || summaries.next().is_some()
    {
        return Err(error(Stage::Traffic));
    }
    Ok(())
}

fn no_references(labels: &[String]) -> bool {
    // Bounded /proc inspection, including thread namespaces and open handles.
    // Privileged concurrent writers and invisible kernel references stay outside
    // this observation; unreadable entries conservatively mean incomplete.
    fn check_dir(path: &Path, labels: &[String], budget: &mut usize) -> Option<bool> {
        for entry in std::fs::read_dir(path).ok()? {
            let entry = entry.ok()?;
            *budget = budget.checked_sub(1)?;
            match std::fs::read_link(entry.path()) {
                Ok(link) if labels.iter().any(|s| link.as_os_str() == s.as_str()) => {
                    return Some(false)
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
        }
        Some(true)
    }
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return false;
    };
    let mut budget = 131_072usize;
    for process in processes {
        let Ok(process) = process else {
            return false;
        };
        if !process
            .file_name()
            .to_string_lossy()
            .bytes()
            .all(|b| b.is_ascii_digit())
        {
            continue;
        }
        for directory in [process.path().join("fd"), process.path().join("task")] {
            if !directory.exists() {
                continue;
            }
            if directory.ends_with("fd") {
                if check_dir(&directory, labels, &mut budget) != Some(true) {
                    return false;
                }
            } else {
                let Ok(tasks) = std::fs::read_dir(directory) else {
                    return false;
                };
                for task in tasks {
                    let Ok(task) = task else {
                        return false;
                    };
                    if check_dir(&task.path().join("ns"), labels, &mut budget) != Some(true) {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opt_in_is_exact_and_precedes_any_path_access() {
        assert_eq!(
            LinuxLabPair::start(Path::new("/missing/wg"), &[0; 32], "true")
                .err()
                .unwrap()
                .stage,
            Stage::OptIn
        );
    }
    #[test]
    fn counters_require_exact_peer_nonzero_values_and_single_row() {
        assert!(check_counters(b"peer\t1\t2\n", "peer", 2).is_ok());
        for data in [
            b"other\t1\t2\n".as_slice(),
            b"peer\t0\t2\n",
            b"peer\t1\n",
            b"peer\t1\t2\npeer\t1\t2\n",
            b"peer\t-1\t2\n",
        ] {
            assert!(check_counters(data, "peer", 2).is_err());
        }
    }
    #[test]
    fn ping_requires_two_replies_even_when_exit_status_is_success() {
        assert!(
            check_ping(b"2 packets transmitted, 2 received, 0% packet loss, time 1001ms\n").is_ok()
        );
        assert!(
            check_ping(b"2 packets transmitted, 1 received, 50% packet loss, time 1001ms\n")
                .is_err()
        );
        assert!(check_ping(b"").is_err());
    }
    #[test]
    fn sealed_image_rejects_bad_hash_and_prevents_writes() {
        assert!(sealed_wg_image(b"not ELF", &[0; 32]).is_err());
        let image = b"\x7fELFtest fixture, never executed";
        let hash: [u8; 32] = digest(&SHA256, image).as_ref().try_into().unwrap();
        assert!(sealed_wg_image(image, &[0; 32]).is_err());
        let mut file = sealed_wg_image(image, &hash).unwrap();
        assert!(file.write_all(b"overwrite").is_err());
        assert!(file.set_len(0).is_err());
    }

    fn real_binary() -> File {
        assert_eq!(
            std::env::var("KVP_WG_NATIVE_ADAPTER").as_deref(),
            Ok("LAB_ONLY")
        );
        let image =
            std::fs::read(std::env::var_os("KVP_WG_LAB_BINARY").expect("external wg required"))
                .unwrap();
        let hex = "8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4";
        let mut expected = [0u8; 32];
        for (i, byte) in expected.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        sealed_wg_image(&image, &expected).expect("external wg digest mismatch")
    }
    #[test]
    #[ignore = "LAB_ONLY: actual external wg and kernel, runs sequential rollback stages"]
    fn real_partial_setup_rolls_back_and_ownership_loss_quarantines() {
        for stage in [
            Stage::Namespace,
            Stage::Keys,
            Stage::Underlay,
            Stage::Interface,
        ] {
            let failure = LinuxLabPair::start_inner(real_binary(), "LAB_ONLY", Some(stage))
                .err()
                .expect("injected failure");
            assert_eq!(failure.stage, stage);
            println!(
                "native_rollback stage={stage:?} evidence={:?}",
                failure.rollback
            );
            assert!(
                failure.rollback.verified(),
                "rollback evidence incomplete at {stage:?}: {:?}",
                failure.rollback
            );
        }
        for lose_peer in [false, true] {
            let mut pair = LinuxLabPair::start_inner(real_binary(), "LAB_ONLY", None).unwrap();
            if lose_peer {
                let peer = pair.owned[0].as_ref().unwrap().peer.clone();
                pair.run(
                    0,
                    true,
                    &["set", IFACES[0], "peer", &peer, "remove"],
                    Stage::Ownership,
                )
                .unwrap();
            } else {
                // Actual privileged reconfiguration: lose the instance marker.
                pair.run(
                    0,
                    false,
                    &["link", "set", IFACES[0], "alias", "foreign-owner"],
                    Stage::Ownership,
                )
                .unwrap();
            }
            assert_eq!(pair.exercise().unwrap_err().stage, Stage::Ownership);
            assert!(pair.quarantined);
            let failure = pair
                .close()
                .expect_err("must never claim owned deletion after ownership loss");
            assert!(!failure.rollback.namespace_baselines_restored);
            assert!(
                failure.rollback.handles_released && failure.rollback.host_routes_and_udp_unchanged
            );
            assert!(failure.rollback.no_namespace_process_references);
            println!(
                "native_ownership_loss peer_removed={lose_peer} quarantined=true evidence={:?}",
                failure.rollback
            );
        }
    }
}
