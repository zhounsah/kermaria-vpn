//! Ephemeral fixture signatures + the real Rust inspector/source. No CNG, DPAPI,
//! socket, VM, production key, approval, grant or installation is exercised.
use kvp_policy::production::*;
use kvp_server::PolicySource;
use std::{fs, process::Command};
#[path = "support/production_fixture.rs"]
mod support;
use support::Fixture;

#[test]
fn production_source_accepts_genesis_and_refuses_changed_independent_floor_before_journal() {
    let f = Fixture::new();
    let root = f.directory.path();
    let state = root.join("fixture-journal");
    fs::write(&state, b"").unwrap();
    let (source, p) =
        PolicySource::open_production(f.files.clone(), state.clone(), &[7; 32]).unwrap();
    assert_eq!(p.document(), f.policy);
    assert_eq!(p.signature(), f.signature);
    drop(source);
    let before = fs::read(&state).unwrap();
    assert!(!before.is_empty());
    fs::write(
        &f.files.checkpoint,
        serde_json::to_vec(&Checkpoint {
            revision: 2,
            publication_sha256: "0".repeat(64),
        })
        .unwrap(),
    )
    .unwrap();
    assert!(PolicySource::open_production(f.files.clone(), state.clone(), &[7; 32]).is_err());
    assert_eq!(fs::read(state).unwrap(), before);
}
#[cfg(windows)]
#[test]
fn real_readonly_inspector_verifies_genesis_and_refuses_raw_substitution_without_private_state() {
    let f = Fixture::new();
    let inspect = || {
        Command::new(env!("CARGO_BIN_EXE_kvp-server-tls-windows"))
            .args(["--check-policy"])
            .arg(&f.config)
            .output()
            .unwrap()
    };
    let valid = inspect();
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    fs::write(f.directory.path().join("policy.sig"), [0; 64]).unwrap();
    assert!(!inspect().status.success());
    fs::write(f.directory.path().join("policy.sig"), &f.signature).unwrap();
    fs::write(&f.files.trust_anchor, b"{}").unwrap();
    assert!(!inspect().status.success());
    for name in [
        "must-not-be-created.state",
        "must-not-be-read.key",
        "must-not-be-created.listeners",
    ] {
        assert!(!f.directory.path().join(name).exists());
    }
}
