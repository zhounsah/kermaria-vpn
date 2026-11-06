//! Vrai OpenVPN TUN configuré, HOLD maintenu par les composants Rust Kermaria.
#![cfg(all(target_os = "linux", feature = "lab-probe"))]
use std::{path::Path, process::Command};

#[test]
#[ignore = "LAB_ONLY, root, namespaces neufs, OpenSSL et binaire externe qualifié"]
fn real_tun_config_rust_lifecycle_without_release() {
    assert_eq!(
        std::env::var("KVP_OPENVPN_RUST_HELD").as_deref(),
        Ok("LAB_ONLY")
    );
    for mode in ["observe", "deadline", "backend-exit"] {
        let output = Command::new("/usr/bin/timeout")
            .args([
                "--signal=TERM",
                "--kill-after=5s",
                "35s",
                "/usr/bin/python3",
            ])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/rust_held_lab.py"))
            .arg(env!("CARGO_BIN_EXE_kvp-openvpn-held-probe"))
            .arg(mode)
            .output()
            .expect("outils LAB Linux requis");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains(
            "backends=2 held=true rollback_verified=true material_removed=true hold_released=false"
        ));
        println!("mode={mode} {}", stdout.trim());
    }
}
