//! Ephemeral fixture signatures + the real Rust inspector/source. No CNG, DPAPI,
//! socket, VM, production key, approval, grant or installation is exercised.
use kvp_policy::production::*;
use kvp_server::PolicySource;
use std::fs;
#[cfg(all(windows, feature = "lab-tools"))]
use std::process::Command;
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
#[cfg(all(windows, feature = "lab-tools"))]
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

#[test]
fn legacy_pinned_anchor_reopens_fixture_journal_without_rewrite_or_reset() {
    let mut f = Fixture::new();
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&f.files.trust_anchor).unwrap()).unwrap();
    value["version"] = 1.into();
    value.as_object_mut().unwrap().remove("excluded_authority_sha256");
    let anchor_bytes = serde_json::to_vec_pretty(&value).unwrap();
    // Provision an isolated old-format fixture once; all checks use its original pin.
    fs::write(&f.files.trust_anchor, &anchor_bytes).unwrap();
    f.files.trust_anchor_sha256 = kvp_policy::fingerprint(&anchor_bytes);
    let checkpoint_bytes = fs::read(&f.files.checkpoint).unwrap();
    let state = f.directory.path().join("legacy-fixture-journal");
    fs::write(&state, b"").unwrap();
    let (source, _) = PolicySource::open_production(f.files.clone(), state.clone(), &[7; 32]).unwrap();
    drop(source);
    let journal_before = fs::read(&state).unwrap();
    assert!(!journal_before.is_empty());
    let (source, _) = PolicySource::open_production(f.files.clone(), state.clone(), &[7; 32]).unwrap();
    drop(source);
    assert_eq!(fs::read(&state).unwrap(), journal_before);
    assert_eq!(fs::read(&f.files.trust_anchor).unwrap(), anchor_bytes);
    assert_eq!(fs::read(&f.files.checkpoint).unwrap(), checkpoint_bytes);
}
