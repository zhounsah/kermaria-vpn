//! Supervision LAB_ONLY sur Linux. Le backend reste en `management-hold`.
use crate::{run, Event};
use std::fs::{self, DirBuilder};
use std::io::{self, BufReader};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Le binaire et la configuration sont des entrées de confiance du laboratoire.
/// La configuration ne doit pas lancer de sous-processus, daemoniser ou modifier
/// le canal management. Aucune validation de son contenu n'est effectuée.
pub struct LabConfig<'a> {
    pub executable: &'a Path,
    pub config_file: &'a Path,
    /// Dossier préexistant réservé au compte du superviseur, non partagé.
    pub socket_parent: &'a Path,
    pub startup_timeout: Duration,
    pub idle_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorEvent {
    ProcessStarted { pid: u32 },
    ManagementPeerVerified,
    Management(Event),
    Stopped,
}

struct SocketDirectory(PathBuf);
impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("management.sock"));
        let _ = fs::remove_dir(&self.0);
    }
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        // Toujours moissonner le processus que nous avons créé, même en erreur.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// SO_PEERCRED est une API Linux, non une donnée fournie par le protocole.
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
}

fn verify_peer(stream: &UnixStream, pid: u32) -> io::Result<()> {
    let mut cred = UCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<UCred>() as u32;
    // SOL_SOCKET=1, SO_PEERCRED=17 sous Linux. Buffer et longueur sont valides.
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            (&mut cred as *mut UCred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let uid = unsafe { geteuid() };
    if len as usize != std::mem::size_of::<UCred>()
        || cred.pid <= 0
        || cred.pid as u32 != pid
        || cred.uid != uid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected management peer",
        ));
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
    if !meta.file_type().is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "management parent must be private",
        ));
    }
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != unsafe { geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "management parent has unexpected owner",
        ));
    }
    Ok(())
}

/// Lance et surveille un unique enfant. Ne libère jamais `management-hold`.
/// Tout retour, y compris perte du canal ou délai dépassé, provoque kill + wait.
/// Les callbacks ne reçoivent pas les octets de configuration ni les secrets.
pub fn supervise(config: &LabConfig<'_>, mut audit: impl FnMut(SupervisorEvent)) -> io::Result<()> {
    validate(config)?;
    let dir = config.socket_parent.join(format!(
        "kvp-openvpn-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    DirBuilder::new().mode(0o700).create(&dir)?;
    let directory = SocketDirectory(dir);
    let socket = directory.0.join("management.sock");
    let listener = UnixListener::bind(&socket)?;
    listener.set_nonblocking(true)?;
    let child = Command::new(config.executable)
        .arg("--config")
        .arg(config.config_file)
        .arg("--management")
        .arg(&socket)
        .arg("unix")
        .args([
            "--management-client",
            "--management-client-auth",
            "--management-hold",
            "--management-query-passwords",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child = OwnedChild(child);
    audit(SupervisorEvent::ProcessStarted { pid: child.0.id() });
    let result = (|| {
        let deadline = Instant::now() + config.startup_timeout;
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    verify_peer(&stream, child.0.id())?;
                    break stream;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if child.0.try_wait()?.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "backend exited before management connection",
                        ));
                    }
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "management startup timeout",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        };
        audit(SupervisorEvent::ManagementPeerVerified);
        stream.set_read_timeout(Some(config.idle_timeout))?;
        stream.set_write_timeout(Some(config.idle_timeout))?;
        run(BufReader::new(stream.try_clone()?), stream, |event| {
            audit(SupervisorEvent::Management(event))
        })
    })();
    if child.0.try_wait()?.is_none() {
        if let Err(error) = child.0.kill() {
            if child.0.try_wait()?.is_none() {
                return Err(error);
            }
        }
        child.0.wait()?;
    }
    drop(child);
    audit(SupervisorEvent::Stopped);
    result
}
