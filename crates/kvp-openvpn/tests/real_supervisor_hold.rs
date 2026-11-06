//! Essai opt-in du vrai superviseur contre le binaire Community qualifié.
#![cfg(target_os = "linux")]
#[path = "support/supervisor_lab.rs"]
mod supervisor_lab;
use kvp_openvpn::{
    supervisor::{supervise, LabConfig, SupervisorEvent},
    Event,
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    time::{Duration, Instant},
};

const SAMPLE_FINGERPRINT: &str = "18:0A:6D:FA:3D:5C:B5:D4:8F:FF:2C:7F:45:53:14:FD:71:99:D8:0C:EE:07:68:0D:4A:00:EE:95:D9:59:C9:1B";

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("config"));
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
#[ignore = "LAB_ONLY : binaire Community qualifié et namespace isolé requis"]
fn real_supervisor_observes_hold_and_cleans_up() {
    let binary = supervisor_lab::preflight();
    let parent = std::env::temp_dir().join(format!("kvp-supervisor-real-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&parent)
        .expect("répertoire LAB exclusif");
    let fixture = Fixture(parent);
    let config_path = fixture.0.join("config");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&config_path)
        .unwrap();
    // Aucun fichier de certificat, clé, CA, endpoint ou identifiant.
    write!(file, "dev null\ntls-client\npeer-fingerprint {SAMPLE_FINGERPRINT}\npull\nauth-user-pass\nbind\nroute-noexec\nifconfig-noexec\nverb 1\n").unwrap();
    drop(file);
    let config = LabConfig {
        executable: std::path::Path::new(&binary),
        config_file: &config_path,
        socket_parent: &fixture.0,
        startup_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_millis(600),
    };
    let mut events = Vec::new();
    let start = Instant::now();
    let err = supervise(&config, |event| events.push(event))
        .expect_err("la fin par inactivité reste indisponible");
    assert!(matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    let pid = match events.as_slice() {
        [SupervisorEvent::ProcessStarted { pid }, SupervisorEvent::ManagementPeerVerified, SupervisorEvent::Management(Event::ManagementHoldObserved), SupervisorEvent::Stopped] => {
            *pid
        }
        _ => panic!("événements superviseur inattendus : {events:?}"),
    };
    assert!(start.elapsed() < Duration::from_secs(8));
    assert!(
        !PathBuf::from(format!("/proc/{pid}")).exists(),
        "enfant non récolté"
    );
    let entries = fs::read_dir(&fixture.0)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1, "socket ou répertoire résiduel");
    assert_eq!(entries[0].path(), config_path);
    fs::remove_file(&config_path).unwrap();
    fs::remove_dir(&fixture.0).unwrap();
    assert!(!fixture.0.exists());
    println!("LAB_ONLY : SO_PEERCRED vérifié ; HOLD observé ; délai fermé ; enfant récolté ; socket et répertoire supprimés");
}
