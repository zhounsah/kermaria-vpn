#![cfg(all(windows, feature = "lab-probe"))]
use std::process::Command;

#[test]
fn native_cli_refuses_missing_opt_in_invalid_mode_and_non_dev_host() {
    let binary = env!("CARGO_BIN_EXE_kvp-openvpn-windows-community-held");
    for args in [
        vec![],
        vec!["PRIVATE_INPUT_DO_NOT_ECHO", "observe"],
        vec!["LAB_ONLY", "PRIVATE_MODE_DO_NOT_ECHO"],
    ] {
        let output = Command::new(binary).args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("community_held=failed"));
        assert!(!error.contains("PRIVATE_"));
        assert!(!error.contains("child_pid="));
    }
}
