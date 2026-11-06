#![cfg(all(windows, feature = "lab-probe"))]
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

#[test]
fn diagnostic_cli_refuses_invalid_inputs_without_echoing_them() {
    for args in [
        vec![],
        vec![
            "PRODUCTION",
            "PRIVATE_PATH_SENTINEL",
            "PRIVATE_DIGEST_SENTINEL",
        ],
        vec![
            "LAB_ONLY",
            "PRIVATE_PATH_SENTINEL",
            "PRIVATE_DIGEST_SENTINEL",
        ],
        vec!["LAB_ONLY", "PRIVATE_PATH_SENTINEL", "00", "EXTRA"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_kvp-openvpn-windows-held-preflight"))
            .args(args)
            .stdin(Stdio::null())
            .creation_flags(0x0800_0000)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let text = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            text.trim(),
            "LAB_ONLY preflight=unavailable launch=blocked hold=unobserved error=InvalidInput"
        );
        assert!(!text.contains("PRIVATE"));
    }
}
