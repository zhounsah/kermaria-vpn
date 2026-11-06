//! LAB_ONLY Linux observer. No admission, peer creation, or revocation.
//!
//! A pinned executable and an externally enforced ownership lease are required.
//! An isolated netns is necessary but not sufficient proof of LAB isolation.
//! Missing/invalid data, lost ownership, or any process uncertainty quarantine.
use crate::{
    backend::Ownership,
    observation::{self, ObserveError},
};
use ring::digest::{Context, SHA256};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const LIMIT: usize = 65_536;
const BINARY_LIMIT: u64 = 2_000_000;
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Present,
    Quarantine,
}

/// Holds a pinned file descriptor. The expected digest must come from a trusted
/// configuration, not from the executable itself. Root and mount administration
/// remain trusted; no protection against a privileged writer is claimed.
pub struct LinuxObserver<O> {
    binary: File,
    ownership: O,
    netns: std::path::PathBuf,
    _netns_handle: File,
    poisoned: bool,
}

fn protected_binary(path: &Path, expected: &[u8; 32]) -> Result<File, ()> {
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(());
    }
    let names: Vec<_> = parts.collect();
    if names.is_empty() || names.iter().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(());
    }
    if names.last().and_then(|c| match c {
        Component::Normal(s) => Some(*s),
        _ => None,
    }) != Some(std::ffi::OsStr::new("wg"))
    {
        return Err(());
    }
    let mut current = File::open("/").map_err(|_| ())?;
    for (index, name) in names.iter().enumerate() {
        let directory = current.metadata().map_err(|_| ())?;
        let mode = directory.mode();
        if !directory.is_dir() || directory.uid() != 0 || (mode & 0o022 != 0 && mode & 0o1000 == 0)
        {
            return Err(());
        }
        let Component::Normal(name) = name else {
            return Err(());
        };
        let name = CString::new(name.as_bytes()).map_err(|_| ())?;
        let is_last = index + 1 == names.len();
        let flags = libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if is_last {
                libc::O_RDONLY
            } else {
                libc::O_PATH | libc::O_DIRECTORY
            };
        // SAFETY: descriptor and C string are valid; ownership transfers on success.
        let raw = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if raw < 0 {
            return Err(());
        }
        current = unsafe { File::from_raw_fd(raw) };
    }
    let metadata = current.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() == 0
        || metadata.len() > BINARY_LIMIT
    {
        return Err(());
    }
    let mut hash = Context::new(&SHA256);
    let mut buf = [0; 8192];
    loop {
        let n = current.read(&mut buf).map_err(|_| ())?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    if hash.finish().as_ref() != expected {
        return Err(());
    }
    current.seek(SeekFrom::Start(0)).map_err(|_| ())?;
    Ok(current)
}

fn isolated_namespace() -> Result<std::path::PathBuf, ()> {
    let current = std::fs::read_link("/proc/thread-self/ns/net").map_err(|_| ())?;
    if current == std::fs::read_link("/proc/1/ns/net").map_err(|_| ())? {
        return Err(());
    }
    Ok(current)
}
impl<O: Ownership> LinuxObserver<O> {
    /// Opens but does not execute the file. The caller must provide a trustworthy
    /// digest, authorization lease, and an independently isolated LAB namespace.
    pub fn new(
        path: &Path,
        expected_sha256: &[u8; 32],
        ownership: O,
    ) -> Result<Self, ObserveError> {
        let netns = isolated_namespace().map_err(|_| ObserveError::Unavailable)?;
        let netns_handle =
            File::open("/proc/thread-self/ns/net").map_err(|_| ObserveError::Unavailable)?;
        if isolated_namespace().ok().as_ref() != Some(&netns) {
            return Err(ObserveError::Unavailable);
        }
        let binary =
            protected_binary(path, expected_sha256).map_err(|_| ObserveError::Unavailable)?;
        Ok(Self {
            binary,
            ownership,
            netns,
            _netns_handle: netns_handle,
            poisoned: false,
        })
    }
    /// Presence is only a read-only observation. It is never Connected, a policy
    /// authorization, ownership proof, or proof that an omitted peer is absent.
    /// Any quarantine is sticky for this observer instance.
    pub fn observe(&mut self, organization: &str, interface: &str, key: &[u8; 32]) -> State {
        if self.poisoned {
            return State::Quarantine;
        }
        let path = format!("/proc/self/fd/{}", self.binary.as_raw_fd());
        let (state, process_failed) = observe_checked(
            &mut self.ownership,
            organization,
            interface,
            key,
            || isolated_namespace().ok().as_ref() == Some(&self.netns),
            || {
                let mut command = Command::new(path);
                command
                    .args(["show", interface, "latest-handshakes"])
                    .env_clear();
                run_bounded(&mut command, DEADLINE, LIMIT)
            },
        );
        self.poisoned |= process_failed || state == State::Quarantine;
        state
    }
}

fn observe_checked<O: Ownership>(
    ownership: &mut O,
    organization: &str,
    interface: &str,
    key: &[u8; 32],
    namespace_current: impl Fn() -> bool,
    read: impl FnOnce() -> Result<Vec<u8>, ()>,
) -> (State, bool) {
    if !crate::valid_id(organization)
        || !observation::valid_interface(interface)
        || *key == [0; 32]
        || !namespace_current()
        || ownership.check(interface, organization, key).is_err()
    {
        return (State::Quarantine, false);
    }
    let data = match read() {
        Ok(data) => data,
        Err(()) => return (State::Quarantine, true),
    };
    let snapshot = match observation::parse(&data) {
        Ok(s) => s,
        Err(_) => return (State::Quarantine, false),
    };
    if !namespace_current() || ownership.check(interface, organization, key).is_err() {
        return (State::Quarantine, false);
    }
    if snapshot.peers.iter().any(|peer| &peer.public_key == key) {
        (State::Present, false)
    } else {
        (State::Quarantine, false)
    }
}

// Reap failed children asynchronously so an uninterruptible process cannot
// block the caller indefinitely. The observer is poisoned after any failure.
fn terminate(mut child: Child) {
    let _ = child.kill();
    let _ = std::thread::Builder::new()
        .name("kvp-wg-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
}
fn run_bounded(command: &mut Command, deadline: Duration, limit: usize) -> Result<Vec<u8>, ()> {
    let start = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    let result = (|| {
        let mut out = child.stdout.take().ok_or(())?;
        let fd = out.as_raw_fd();
        // SAFETY: fd belongs to the live pipe, flags are passed to fcntl as specified.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(());
        }
        let mut data = Vec::new();
        let mut buffer = [0u8; 4096];
        let mut eof = false;
        loop {
            if start.elapsed() >= deadline {
                return Err(());
            }
            if !eof {
                match out.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if n > limit.saturating_sub(data.len()) {
                            return Err(());
                        }
                        data.extend_from_slice(&buffer[..n]);
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(()),
                }
            }
            if let Some(status) = child.try_wait().map_err(|_| ())? {
                if eof {
                    return if status.success() { Ok(data) } else { Err(()) };
                }
            }
            let mut pollfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pollfd is valid for the duration of this synchronous call.
            let result = unsafe { libc::poll(&mut pollfd, 1, 20) };
            if result < 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                return Err(());
            }
        }
    })();
    if result.is_err() {
        terminate(child);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendError;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::{
        cell::Cell,
        os::unix::fs::{symlink, PermissionsExt},
    };
    struct Lease {
        calls: usize,
        fail_at: Option<usize>,
    }
    impl Ownership for Lease {
        fn check(&mut self, iface: &str, org: &str, key: &[u8; 32]) -> Result<(), BackendError> {
            self.calls += 1;
            if iface != "lab-wg"
                || org != "org-a"
                || key != &[1; 32]
                || self.fail_at == Some(self.calls)
            {
                return Err(BackendError::OwnershipLost);
            }
            Ok(())
        }
    }
    fn row(key: u8, stamp: &str) -> Vec<u8> {
        format!("{}\t{}\n", STANDARD.encode([key; 32]), stamp).into_bytes()
    }
    #[test]
    fn only_present_with_both_ownership_checks() {
        let mut lease = Lease {
            calls: 0,
            fail_at: None,
        };
        assert_eq!(
            observe_checked(
                &mut lease,
                "org-a",
                "lab-wg",
                &[1; 32],
                || true,
                || Ok(row(1, "5"))
            ),
            (State::Present, false)
        );
        assert_eq!(lease.calls, 2);
        for data in [vec![], row(2, "5"), b"malformed".to_vec()] {
            let mut lease = Lease {
                calls: 0,
                fail_at: None,
            };
            assert_eq!(
                observe_checked(
                    &mut lease,
                    "org-a",
                    "lab-wg",
                    &[1; 32],
                    || true,
                    || Ok(data)
                ),
                (State::Quarantine, false)
            );
        }
        for fail in [1, 2] {
            let mut lease = Lease {
                calls: 0,
                fail_at: Some(fail),
            };
            assert_eq!(
                observe_checked(
                    &mut lease,
                    "org-a",
                    "lab-wg",
                    &[1; 32],
                    || true,
                    || Ok(row(1, "5"))
                ),
                (State::Quarantine, false)
            );
        }
        let checks = Cell::new(0);
        let mut lease = Lease {
            calls: 0,
            fail_at: None,
        };
        assert_eq!(
            observe_checked(
                &mut lease,
                "org-a",
                "lab-wg",
                &[1; 32],
                || {
                    checks.set(checks.get() + 1);
                    checks.get() == 1
                },
                || Ok(row(1, "5"))
            ),
            (State::Quarantine, false)
        );
        let mut lease = Lease {
            calls: 0,
            fail_at: None,
        };
        assert_eq!(
            observe_checked(&mut lease, "org-a", "lab-wg", &[1; 32], || true, || Err(())),
            (State::Quarantine, true)
        );
        assert_eq!(
            observe_checked(
                &mut lease,
                "org-a",
                "all",
                &[1; 32],
                || true,
                || panic!("must not spawn")
            ),
            (State::Quarantine, false)
        );
    }
    #[test]
    fn quarantine_is_sticky_for_the_observer_instance() {
        let handle = File::open("/proc/thread-self/ns/net").unwrap();
        let mut observer = LinuxObserver {
            binary: File::open("/dev/null").unwrap(),
            ownership: Lease {
                calls: 0,
                fail_at: None,
            },
            netns: std::fs::read_link("/proc/thread-self/ns/net").unwrap(),
            _netns_handle: handle,
            poisoned: false,
        };
        assert_eq!(
            observer.observe("org-a", "all", &[1; 32]),
            State::Quarantine
        );
        assert!(observer.poisoned);
        assert_eq!(
            observer.observe("org-a", "lab-wg", &[1; 32]),
            State::Quarantine
        );
        assert_eq!(observer.ownership.calls, 0);
    }
    #[test]
    fn bounds_output_time_and_exit_status() {
        let mut normal = Command::new("/usr/bin/printf");
        normal.arg("ok");
        assert_eq!(
            run_bounded(&mut normal, Duration::from_secs(2), 2),
            Ok(b"ok".to_vec())
        );
        let mut failure = Command::new("/usr/bin/false");
        assert!(run_bounded(&mut failure, Duration::from_secs(2), 100).is_err());
        let start = Instant::now();
        let mut hang = Command::new("/usr/bin/sleep");
        hang.arg("2");
        assert!(run_bounded(&mut hang, Duration::from_millis(100), 100).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        let mut flood = Command::new("/usr/bin/yes");
        assert!(run_bounded(&mut flood, Duration::from_secs(2), 1024).is_err());
    }
    #[test]
    fn pins_file_and_rejects_untrusted_paths_and_digest() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("wg");
        std::fs::copy("/usr/bin/true", &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let mut hash = [0u8; 32];
        hash.copy_from_slice(ring::digest::digest(&SHA256, &bytes).as_ref());
        assert!(protected_binary(&path, &[0; 32]).is_err());
        let pinned = protected_binary(&path, &hash).unwrap();
        let mut command = Command::new(format!("/proc/self/fd/{}", pinned.as_raw_fd()));
        assert_eq!(
            run_bounded(&mut command, Duration::from_secs(2), 100),
            Ok(vec![])
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(protected_binary(&path, &hash).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("linked");
        symlink(dir.path(), &link).unwrap();
        assert!(protected_binary(&link.join("wg"), &hash).is_err());
    }
}
