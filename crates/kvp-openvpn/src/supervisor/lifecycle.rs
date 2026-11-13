//! Primitives partagées : enfant direct, SO_PEERCRED, image/namespace et délais.
use super::{LabConfig, SupervisorEvent};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const O_NOFOLLOW: i32 = 0o400000;
const O_NONBLOCK: i32 = 0o4000;

#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}
unsafe extern "C" {
    fn getsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *mut std::ffi::c_void,
        len: *mut u32,
    ) -> i32;
    fn geteuid() -> u32;
    fn getppid() -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "backend ownership unavailable or changed",
    )
}
fn timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "management absolute deadline")
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
}
impl Identity {
    fn of(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
}

struct SocketDirectory {
    path: PathBuf,
    directory: Identity,
    socket: Option<Identity>,
    removed: bool,
}
impl SocketDirectory {
    fn cleanup(&mut self) -> io::Result<()> {
        if self.removed {
            return Ok(());
        }
        let meta = fs::symlink_metadata(&self.path)?;
        if !meta.is_dir() || Identity::of(&meta) != self.directory {
            return Err(denied());
        }
        if let Some(expected) = self.socket {
            let socket = self.path.join("management.sock");
            if Identity::of(&fs::symlink_metadata(&socket)?) != expected {
                return Err(denied());
            }
            fs::remove_file(socket)?;
            self.socket = None;
        }
        fs::remove_dir(&self.path)?;
        self.removed = true;
        Ok(())
    }
}
impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

struct OwnedChild(Child);
impl OwnedChild {
    fn stop(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            if let Err(error) = self.0.kill() {
                if self.0.try_wait()?.is_none() {
                    return Err(error);
                }
            }
            self.0.wait()?;
        }
        Ok(())
    }
    fn live(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_some() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "backend exited"));
        }
        Ok(())
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Chaque syscall recalcule le temps restant ; un pair qui envoie au compte-
/// gouttes ou un flot de lignes valides ne renouvelle jamais le budget.
pub(super) struct DeadlineStream {
    stream: UnixStream,
    deadline: Instant,
}
impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(timeout)
    }
}
impl Read for DeadlineStream {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(data)
    }
}
impl Write for DeadlineStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}

pub(super) struct ManagedBackend {
    // Child drops before the directory. Fields stay private; no raw channel API.
    child: OwnedChild,
    directory: SocketDirectory,
    _executable: File,
    _config: File,
    _namespace: File,
    image: Identity,
    namespace: Identity,
    pub(super) input: BufReader<DeadlineStream>,
    pub(super) output: DeadlineStream,
}

fn verify_peer(stream: &UnixStream, pid: u32) -> io::Result<()> {
    let mut cred = UCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<UCred>() as u32;
    // Linux SOL_SOCKET/SO_PEERCRED ; buffer et taille valides.
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<UCred>()
        || cred.pid <= 0
        || cred.pid as u32 != pid
        || cred.uid != unsafe { geteuid() }
    {
        return Err(denied());
    }
    Ok(())
}

fn validate(config: &LabConfig<'_>) -> io::Result<()> {
    if !config.executable.is_absolute()
        || !config.config_file.is_absolute()
        || !config.socket_parent.is_absolute()
        || config.startup_timeout.is_zero()
        || config.startup_timeout > Duration::from_secs(60)
        || config.idle_timeout.is_zero()
        || config.idle_timeout > Duration::from_secs(300)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid LAB_ONLY configuration",
        ));
    }
    let meta = fs::symlink_metadata(config.socket_parent)?;
    if !meta.is_dir()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != unsafe { geteuid() }
    {
        return Err(denied());
    }
    Ok(())
}

fn sealed_config(config: &LabConfig<'_>) -> io::Result<File> {
    let source = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(config.config_file)?;
    let meta = source.metadata()?;
    if !meta.is_file()
        || meta.len() > 65536
        || meta.uid() != unsafe { geteuid() }
        || meta.mode() & 0o022 != 0
    {
        return Err(denied());
    }
    // MFD_CLOEXEC | MFD_ALLOW_SEALING ; pas de contenu privé dans le nom.
    let raw = unsafe { memfd_create(c"kvp-openvpn-config".as_ptr(), 3) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut target = unsafe { File::from_raw_fd(raw) };
    let copied = io::copy(&mut source.take(65537), &mut target)?;
    if copied != meta.len() || copied > 65536 {
        return Err(denied());
    }
    // F_ADD_SEALS ; SEAL_SEAL | SEAL_SHRINK | SEAL_GROW | SEAL_WRITE.
    if unsafe { fcntl(raw, 1033, 15) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(target)
}

impl ManagedBackend {
    pub(super) fn launch(
        config: &LabConfig<'_>,
        audit: &mut impl FnMut(SupervisorEvent),
    ) -> io::Result<Self> {
        Self::launch_checked(config, audit, true, |_, _, _| Ok(()))
    }

    // Vérifie les FD effectivement détenus avant tout spawn. Le chemin actif
    // n'accepte jamais une configuration vérifiée puis rouverte par son nom.
    pub(super) fn launch_checked(
        config: &LabConfig<'_>,
        audit: &mut impl FnMut(SupervisorEvent),
        client_auth: bool,
        check: impl FnOnce(&File, &File, &File) -> io::Result<()>,
    ) -> io::Result<Self> {
        validate(config)?;
        let executable = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(config.executable)?;
        let meta = executable.metadata()?;
        if !meta.is_file() || meta.mode() & 0o022 != 0 {
            return Err(denied());
        }
        let image = Identity::of(&meta);
        let sealed = sealed_config(config)?;
        let config_fd = sealed.as_raw_fd();
        let namespace = File::open("/proc/self/ns/net")?;
        let namespace_id = Identity::of(&namespace.metadata()?);
        check(&executable, &sealed, &namespace)?;
        let dir = config.socket_parent.join(format!(
            "kvp-openvpn-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let mut directory = SocketDirectory {
            directory: Identity::of(&fs::symlink_metadata(&dir)?),
            path: dir,
            socket: None,
            removed: false,
        };
        let socket = directory.path.join("management.sock");
        let listener = UnixListener::bind(&socket)?;
        directory.socket = Some(Identity::of(&fs::symlink_metadata(&socket)?));
        listener.set_nonblocking(true)?;
        let mut command = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
        command
            .arg("--config")
            .arg(format!("/proc/self/fd/{config_fd}"))
            .arg("--management")
            .arg(&socket)
            .arg("unix")
            .arg("--management-client");
        if client_auth {
            command.arg("--management-client-auth");
        }
        command
            .args(["--management-hold", "--management-query-passwords"])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin")
            .env("LC_ALL", "C")
            .current_dir(&directory.path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let parent = std::process::id() as i32;
        // Uniquement des syscalls async-signal-safe entre fork et exec. Le FD de
        // configuration doit survivre à exec ; l'image est résolue avant CLOEXEC.
        unsafe {
            command.pre_exec(move || {
                if prctl(
                    1,
                    9 as std::ffi::c_ulong,
                    0 as std::ffi::c_ulong,
                    0 as std::ffi::c_ulong,
                    0 as std::ffi::c_ulong,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if getppid() != parent {
                    // Aucune allocation dans le hook post-fork.
                    return Err(io::Error::from_raw_os_error(1));
                }
                if fcntl(config_fd, 2, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = OwnedChild(command.spawn()?);
        audit(SupervisorEvent::ProcessStarted { pid: child.0.id() });
        let accepted = (|| {
            let deadline = Instant::now() + config.startup_timeout;
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        verify_peer(&stream, child.0.id())?;
                        return Ok(stream);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        child.live()?;
                        if Instant::now() >= deadline {
                            return Err(timeout());
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => return Err(error),
                }
            }
        })();
        let stream = match accepted {
            Ok(stream) => stream,
            Err(error) => {
                child.stop()?;
                directory.cleanup()?;
                audit(SupervisorEvent::Stopped);
                return Err(error);
            }
        };
        let deadline = Instant::now() + config.idle_timeout;
        let mut backend = Self {
            child,
            directory,
            _executable: executable,
            _config: sealed,
            _namespace: namespace,
            image,
            namespace: namespace_id,
            input: BufReader::new(DeadlineStream {
                stream: stream.try_clone()?,
                deadline,
            }),
            output: DeadlineStream { stream, deadline },
        };
        backend.verify_identity()?;
        audit(SupervisorEvent::ManagementPeerVerified);
        Ok(backend)
    }

    pub(super) fn pid(&self) -> u32 {
        self.child.0.id()
    }

    #[cfg(feature = "lab-probe")]
    pub(super) fn bound_deadline(&mut self, deadline: Instant) {
        self.output.deadline = self.output.deadline.min(deadline);
        self.input.get_mut().deadline = self.input.get_mut().deadline.min(deadline);
    }

    pub(super) fn verify_identity(&mut self) -> io::Result<()> {
        self.output.remaining()?;
        self.child.live()?;
        verify_peer(&self.output.stream, self.pid())?;
        let root = PathBuf::from(format!("/proc/{}", self.pid()));
        if Identity::of(&fs::metadata(root.join("exe"))?) != self.image
            || Identity::of(&fs::metadata(root.join("ns/net"))?) != self.namespace
        {
            return Err(denied());
        }
        self.child.live()
    }

    /// Pendant HOLD, aucun handle TUN ou socket IP ne doit appartenir à cet
    /// enfant. Les sockets d'autres processus du namespace ne sont pas assimilées
    /// à celles du backend. Les lectures /proc sont bornées et non atomiques.
    pub(super) fn verify_no_datapath(&mut self) -> io::Result<()> {
        fn read_limited(path: PathBuf, limit: u64) -> io::Result<String> {
            let mut text = String::new();
            File::open(path)?
                .take(limit + 1)
                .read_to_string(&mut text)?;
            if text.len() as u64 > limit {
                return Err(denied());
            }
            Ok(text)
        }
        self.verify_identity()?;
        let root = PathBuf::from(format!("/proc/{}", self.pid()));
        let mut sockets = std::collections::HashSet::new();
        for (count, entry) in fs::read_dir(root.join("fd"))?.enumerate() {
            if count >= 256 {
                return Err(denied());
            }
            let entry = entry?;
            let info = read_limited(root.join("fdinfo").join(entry.file_name()), 8192)?;
            if info.lines().any(|line| line.starts_with("iff:")) {
                return Err(denied());
            }
            let target = fs::read_link(entry.path())?;
            let text = target.to_str().ok_or_else(denied)?;
            if let Some(inode) = text
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
            {
                sockets.insert(inode.parse::<u64>().map_err(|_| denied())?);
            }
        }
        for table in ["udp", "udp6", "tcp", "tcp6"] {
            let text = read_limited(root.join("net").join(table), 262144)?;
            if text.lines().next().is_none() {
                return Err(denied());
            }
            for line in text.lines().skip(1) {
                let inode = line
                    .split_whitespace()
                    .nth(9)
                    .ok_or_else(denied)?
                    .parse::<u64>()
                    .map_err(|_| denied())?;
                if sockets.contains(&inode) {
                    return Err(denied());
                }
            }
        }
        self.verify_identity()
    }

    pub(super) fn stop(&mut self) -> io::Result<()> {
        // Fermer explicitement les deux clones avant kill/wait. Pas de confiance
        // dans un SUCCESS management pour attester la fin du processus.
        let _ = self.output.stream.shutdown(std::net::Shutdown::Both);
        self.child.stop()?;
        self.directory.cleanup()
    }
}

impl Drop for ManagedBackend {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
