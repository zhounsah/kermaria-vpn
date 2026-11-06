#![cfg(all(windows, feature = "lab-probe"))]
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

#[test]
fn mtls_mode_refuses_without_service_before_accessing_paths_or_falling_back() {
    let output = Command::new(env!("CARGO_BIN_EXE_kvp-openvpn-windows-tunnel-lab"))
        .args([
            "LAB_ONLY",
            "PRIVATE_ROOT_DOES_NOT_EXIST",
            "PRIVATE_ANCHOR_DOES_NOT_EXIST",
            "policy-v2-mtls",
        ])
        .stdin(Stdio::null())
        .creation_flags(0x0800_0000)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim(),
        "LAB_ONLY rust_tunnel=failed error=NotConnected"
    );
}
