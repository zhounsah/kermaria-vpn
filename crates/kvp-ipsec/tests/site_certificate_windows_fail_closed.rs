#![cfg(any(windows, target_os = "linux"))]

use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn certificate_site_requests_are_refused_before_any_vici_connection() {
    let path = std::env::temp_dir().join(format!("kvp-cert-gate-{}.sock", std::process::id()));
    assert!(!path.exists(), "isolated fixture path already exists");
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    #[cfg(windows)]
    let listener = {
        use socket2::{Domain, SockAddr, Socket, Type};
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        socket.listen(4).unwrap();
        socket
    };
    listener.set_nonblocking(true).unwrap();
    let document = serde_json::json!({
        "tunnel_id":"fixture-cert", "local_address":"192.0.2.10", "wan_interface":"wan0",
        "remote_endpoint":"203.0.113.10", "local_identity":"local.example", "remote_identity":"peer.example",
        "request_id_base":1200, "ike_version":"ikev2",
        "authentication":{"type":"certificate","certificate":"fixture.pem","remote_ca":"ca.pem"},
        "network":{"mode":"policy_based"}, "local_subnets":["192.0.2.0/24"],
        "remote_subnets":["198.51.100.0/24"], "profile":{"mode":"auto"}
    });
    let configuration = serde_json::to_string(&document).unwrap();
    let uri = format!("unix://{}", path.to_string_lossy().replace('\\', "/"));
    for operation in [
        "load_secret",
        "load_connection",
        "withdraw_connection",
        "withdraw_secret",
    ] {
        let header = serde_json::to_vec(&serde_json::json!({
            "operation":operation, "configurationJson":configuration,
            "secretId":"kvp-s2s-0123456789abcdef0123456789abcdef", "initiateOnNatPort":false
        }))
        .unwrap();
        let mut request = (header.len() as u32).to_be_bytes().to_vec();
        request.extend_from_slice(&header);
        if operation == "load_secret" {
            request.extend_from_slice(b"synthetic-not-a-private-key");
        }
        let mut child = Command::new(env!("CARGO_BIN_EXE_kvp-ipsec"))
            .args(["vici-site", &uri])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&request).unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2), "operation {operation}");
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "operation {operation}"
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "operation {operation} contacted VICI"
        );
    }
    drop(listener);
    std::fs::remove_file(path).unwrap();
}
