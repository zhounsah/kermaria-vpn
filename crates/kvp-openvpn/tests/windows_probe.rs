#![cfg(all(windows, feature = "test-backend"))]
use kvp_openvpn::windows_probe::{probe, supervise_backend, Event, ProbeConfig};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    directory: PathBuf,
    executable: PathBuf,
}
impl Fixture {
    fn new(mode: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "kvp-openvpn-winprobe-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let executable = directory.join(format!("{mode}.exe"));
        std::fs::copy(env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend"), &executable).unwrap();
        Self {
            directory,
            executable,
        }
    }
    fn config(&self, timeout: Duration) -> ProbeConfig<'_> {
        ProbeConfig {
            executable: &self.executable,
            timeout,
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_file(&self.executable).unwrap();
        std::fs::remove_dir(&self.directory).unwrap();
    }
}

#[test]
fn successful_process_is_reaped() {
    let f = Fixture::new("ok");
    let mut events = Vec::new();
    probe(&f.config(Duration::from_secs(3)), |e| events.push(e)).unwrap();
    assert!(matches!(
        events.as_slice(),
        [
            Event::Started { pid: 1.. },
            Event::Stopped { success: true }
        ]
    ));
}

#[test]
fn timeout_terminates_and_reaps_child() {
    let f = Fixture::new("idle");
    let start = Instant::now();
    let mut events = Vec::new();
    assert_eq!(
        probe(&f.config(Duration::from_millis(300)), |e| events.push(e))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(4));
    assert!(matches!(
        events.as_slice(),
        [
            Event::Started { pid: 1.. },
            Event::TimedOut,
            Event::Stopped { .. }
        ]
    ));
}

#[test]
fn nonzero_exit_and_bad_input_fail() {
    let f = Fixture::new("error");
    let mut events = Vec::new();
    assert!(probe(&f.config(Duration::from_secs(3)), |e| events.push(e)).is_err());
    assert!(matches!(
        events.as_slice(),
        [Event::Started { .. }, Event::Stopped { success: false }]
    ));
    events.clear();
    assert_eq!(
        probe(&f.config(Duration::ZERO), |e| events.push(e))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert!(events.is_empty());
    assert_eq!(
        supervise_backend().unwrap_err().kind(),
        std::io::ErrorKind::Unsupported
    );
}

#[test]
fn nonexistent_process_fails_without_start() {
    let f = Fixture::new("ok");
    let missing = f.directory.join("missing.exe");
    let mut events = Vec::new();
    let config = ProbeConfig {
        executable: &missing,
        timeout: Duration::from_secs(1),
    };
    assert_eq!(
        probe(&config, |e| events.push(e)).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(events.is_empty());
}

#[test]
fn panic_in_observer_reaps_child() {
    let f = Fixture::new("idle");
    let start = Instant::now();
    let result = std::panic::catch_unwind(|| {
        let _ = probe(&f.config(Duration::from_secs(3)), |_| {
            panic!("test observer")
        });
    });
    assert!(result.is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
    // Vérifie aussi que la fixture est récupérable après le déroulement.
    std::fs::remove_file(&f.executable).unwrap();
    std::fs::copy(
        env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend"),
        &f.executable,
    )
    .unwrap();
}
