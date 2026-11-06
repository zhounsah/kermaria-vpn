#![cfg(all(target_os = "linux", feature = "test-backend"))]
use kvp_openvpn::{
    supervisor::{supervise, HeldBackend, LabConfig, SupervisorEvent},
    Event,
};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf, PathBuf);
impl Fixture {
    fn new(mode: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "kvp-supervisor-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let config = path.join("config");
        fs::write(&config, mode).unwrap();
        Self(path, config)
    }
    fn config(&self) -> LabConfig<'_> {
        LabConfig {
            executable: std::path::Path::new(env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend")),
            config_file: &self.1,
            socket_parent: &self.0,
            startup_timeout: Duration::from_secs(1),
            idle_timeout: Duration::from_millis(150),
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_file(self.0.join("config")).unwrap();
        fs::remove_dir(&self.0).unwrap();
    }
}

#[test]
fn authenticates_child_denies_and_cleans_up_after_disconnect() {
    let fixture = Fixture::new("deny");
    let mut events = Vec::new();
    let err = supervise(&fixture.config(), |event| events.push(event)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(matches!(
        events.as_slice(),
        [
            SupervisorEvent::ProcessStarted { pid: 1.. },
            SupervisorEvent::ManagementPeerVerified,
            SupervisorEvent::Management(Event::AdmissionDenied {
                client_id: 7,
                key_id: 8
            }),
            SupervisorEvent::Stopped
        ]
    ));
}

#[test]
fn digest_and_reauth_remain_denied_on_real_unix_socket_with_fake_backend() {
    let fixture = Fixture::new("digest-reauth");
    let mut events = Vec::new();
    let err = supervise(&fixture.config(), |event| events.push(event)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(
        events.contains(&SupervisorEvent::Management(Event::AdmissionDenied {
            client_id: 7,
            key_id: 8
        }))
    );
    assert!(events.contains(&SupervisorEvent::Management(
        Event::ReauthenticationDeniedAndKillRequested {
            client_id: 7,
            key_id: 9
        }
    )));
    assert!(events.contains(&SupervisorEvent::Stopped));
}

#[test]
fn timeout_kills_child_and_cleans_socket() {
    let fixture = Fixture::new("idle");
    let mut events = Vec::new();
    let started = std::time::Instant::now();
    let err = supervise(&fixture.config(), |event| events.push(event)).unwrap_err();
    assert!(matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(events.contains(&SupervisorEvent::Stopped));
}

#[test]
fn startup_timeout_stops_child_before_connection() {
    let fixture = Fixture::new("delay");
    let mut config = fixture.config();
    config.startup_timeout = Duration::from_millis(120);
    let mut events = Vec::new();
    let err = supervise(&config, |event| events.push(event)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(matches!(
        events.as_slice(),
        [
            SupervisorEvent::ProcessStarted { pid: 1.. },
            SupervisorEvent::Stopped
        ]
    ));
}

#[test]
fn refuses_untrusted_peer_and_stops_child() {
    let fixture = Fixture::new("delay");
    std::thread::scope(|scope| {
        let handle = scope.spawn(|| supervise(&fixture.config(), |_| {}));
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let socket = loop {
            if let Some(path) = fs::read_dir(&fixture.0)
                .unwrap()
                .filter_map(Result::ok)
                .map(|e| e.path().join("management.sock"))
                .find(|p| p.exists())
            {
                break path;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        };
        let _intruder = std::os::unix::net::UnixStream::connect(socket).unwrap();
        assert_eq!(
            handle.join().unwrap().unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    });
}

#[test]
fn rejects_world_accessible_parent() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new("deny");
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        supervise(&fixture.config(), |_| {}).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

fn assert_reaped(pid: u32) {
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "child not reaped"
    );
}

#[test]
fn held_session_reuses_rust_parsers_and_sealed_configuration() {
    for mode in ["held", "sealed"] {
        let fixture = Fixture::new(mode);
        let mut config = fixture.config();
        config.idle_timeout = Duration::from_secs(2);
        let mut backend = HeldBackend::launch(&config).unwrap();
        let pid = backend.pid().unwrap();
        for _ in 0..2 {
            let observation = backend.observe().unwrap();
            assert_eq!(observation.management_version, 5);
            assert_eq!(
                observation.state.state,
                kvp_openvpn::state_probe::BackendState::Initial
            );
        }
        backend.stop().unwrap();
        assert_reaped(pid);
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
}

#[test]
fn unexpected_or_ambiguous_state_poison_and_reap_held_session() {
    for mode in ["bad-state", "duplicate-state", "state-trickle"] {
        let fixture = Fixture::new(mode);
        let mut backend = HeldBackend::launch(&fixture.config()).unwrap();
        let pid = backend.pid().unwrap();
        assert!(backend.observe().is_err());
        assert_eq!(backend.pid(), None);
        assert_eq!(
            backend.observe().unwrap_err().kind(),
            std::io::ErrorKind::NotConnected
        );
        assert_reaped(pid);
    }
}

#[test]
fn slow_bytes_and_continuous_valid_lines_do_not_renew_supervision_budget() {
    for mode in ["trickle", "flood"] {
        let fixture = Fixture::new(mode);
        let start = std::time::Instant::now();
        let mut events = Vec::new();
        assert!(supervise(&fixture.config(), |event| events.push(event)).is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(events.contains(&SupervisorEvent::Stopped));
        if let SupervisorEvent::ProcessStarted { pid } = events[0] {
            assert_reaped(pid);
        } else {
            panic!("child missing");
        }
    }
}

#[test]
fn missing_or_invalid_hold_is_closed_and_cleaned() {
    for mode in ["trickle", "bad-hold", "flood", "deny"] {
        let fixture = Fixture::new(mode);
        assert!(HeldBackend::launch(&fixture.config()).is_err());
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    }
}

#[test]
fn budget_cannot_be_renewed_by_repeated_observations() {
    let fixture = Fixture::new("held");
    let mut backend = HeldBackend::launch(&fixture.config()).unwrap();
    let pid = backend.pid().unwrap();
    backend.observe().unwrap();
    std::thread::sleep(Duration::from_millis(180));
    assert_eq!(
        backend.observe().unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(backend.pid(), None);
    assert_reaped(pid);
}

#[test]
fn replaced_socket_is_quarantined_instead_of_deleted() {
    let fixture = Fixture::new("held");
    let backend = HeldBackend::launch(&fixture.config()).unwrap();
    let pid = backend.pid().unwrap();
    let dir = fs::read_dir(&fixture.0)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let socket = dir.join("management.sock");
    // Garde l'ancien inode vivant, pour exclure sa réutilisation dans la fixture.
    let old = dir.join("old.sock");
    fs::rename(&socket, &old).unwrap();
    fs::write(&socket, b"foreign").unwrap();
    assert_eq!(
        backend.stop().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_reaped(pid);
    assert_eq!(fs::read(&socket).unwrap(), b"foreign");
    fs::remove_file(socket).unwrap();
    fs::remove_file(old).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn same_pid_and_peer_credentials_do_not_hide_an_exec_image_change() {
    let fixture = Fixture::new("image-change");
    let mut config = fixture.config();
    config.idle_timeout = Duration::from_secs(2);
    let mut backend = HeldBackend::launch(&config).unwrap();
    let pid = backend.pid().unwrap();
    let proc_exe = std::path::PathBuf::from(format!("/proc/{pid}/exe"));
    let image = fs::read_link(&proc_exe).unwrap();
    fs::write(fixture.0.join("swap"), b"go").unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while fs::read_link(&proc_exe).unwrap() == image {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    // Le PID est encore vivant ; le refus provient de l'image native différente.
    assert_eq!(
        backend.observe().unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(backend.pid(), None);
    assert_reaped(pid);
    fs::remove_file(fixture.0.join("swap")).unwrap();
}

#[test]
fn fifo_configuration_or_executable_is_rejected_without_waiting_for_a_writer() {
    let fixture = Fixture::new("held");
    let fifo = fixture.0.join("fifo");
    assert!(std::process::Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    for executable in [false, true] {
        let mut config = fixture.config();
        if executable {
            config.executable = &fifo;
        } else {
            config.config_file = &fifo;
        }
        let start = std::time::Instant::now();
        let mut events = Vec::new();
        assert_eq!(
            supervise(&config, |event| events.push(event))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(events.is_empty(), "must reject before spawn");
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    fs::remove_file(fifo).unwrap();
}
