#![cfg(all(target_os = "linux", feature = "test-backend"))]
use kvp_openvpn::{
    supervisor::{supervise, LabConfig, SupervisorEvent},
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
