#![cfg(windows)]
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn invoke(input: &[u8]) -> std::process::Output {
    let mut p = Command::new(env!("CARGO_BIN_EXE_kvp-ipsec"))
        .args(["vici-managed-lease", "unix://C:/nonexistent-vici-test.sock"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin.take().unwrap().write_all(input).unwrap();
    p.wait_with_output().unwrap()
}

#[test]
fn malformed_and_oversized_requests_fail_without_stdout() {
    for request in [
        br#"{"operation":"close","leaseId":"secret-in-invalid-request"}"#.to_vec(),
        br#"{"operation":"stage","protocol":"ikev2","leaseId":"00112233445566778899aabbccddeeff"}"#
            .to_vec(),
        vec![b' '; 128 * 1024 + 1],
    ] {
        let output = invoke(&request);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-in-invalid-request"));
    }
}
