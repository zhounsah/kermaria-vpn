#![cfg(any(windows, target_os = "linux"))]
use std::io::Write;
use std::process::{Command, Stdio};

fn invoke(data: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kvp-ipsec"))
        .args(["vici-site", "unix://C:/nonexistent-vici-test.sock"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn malformed_site_frames_are_rejected_without_leaking_input() {
    for data in [
        vec![],
        vec![0, 0, 0, 100, 123],
        vec![0; 65537],
        b"\0\0\0\x02{}fixture-secret".to_vec(),
    ] {
        let output = invoke(&data);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
    }
    let metadata = br#"{"operation":"load_secret","configurationJson":"{}","secretId":"foreign","initiateOnNatPort":false}"#;
    let mut request = (metadata.len() as u32).to_be_bytes().to_vec();
    request.extend_from_slice(metadata);
    request.extend_from_slice(b"fixture-secret");
    let output = invoke(&request);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    let configuration = r#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
    let metadata = serde_json::to_vec(&serde_json::json!({"operation":"load_secret","configurationJson":configuration,"secretId":"kvp-s2s-0123456789abcdef0123456789abcdef","initiateOnNatPort":false})).unwrap();
    let mut request = (metadata.len() as u32).to_be_bytes().to_vec();
    request.extend_from_slice(&metadata);
    request.extend_from_slice(b"fixture-secret");
    let output = invoke(&request);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}

#[test]
fn helper_loads_only_named_fixture_secret_and_preserves_foreign_inventory() {
    use std::io::Read;
    let path = std::env::temp_dir().join(format!(
        "kvp-site-cli-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    #[cfg(windows)]
    let listener = {
        use socket2::{Domain, SockAddr, Socket, Type};
        let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        s.listen(3).unwrap();
        s
    };
    let worker = std::thread::spawn(move || {
        for step in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0; 4];
            stream.read_exact(&mut len).unwrap();
            let mut request = vec![0; u32::from_be_bytes(len) as usize];
            stream.read_exact(&mut request).unwrap();
            let reply = if step == 1 {
                assert!(request.starts_with(b"\0\x0bload-shared"));
                assert!(request
                    .windows(b"fixture-secret".len())
                    .any(|p| p == b"fixture-secret"));
                let mut reply = vec![1, 3, 7];
                reply.extend_from_slice(b"success");
                reply.extend_from_slice(&[0, 3]);
                reply.extend_from_slice(b"yes");
                reply
            } else {
                assert_eq!(request, b"\0\x0aget-shared");
                let mut reply = vec![1, 4, 4];
                reply.extend_from_slice(b"keys");
                let keys: &[&str] = if step == 0 {
                    &["foreign"]
                } else {
                    &["foreign", "kvp-s2s-0123456789abcdef0123456789abcdef"]
                };
                for key in keys {
                    reply.push(5);
                    reply.extend_from_slice(&(key.len() as u16).to_be_bytes());
                    reply.extend_from_slice(key.as_bytes());
                }
                reply.push(6);
                reply
            };
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&reply).unwrap();
        }
    });
    let config = r#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
    let metadata = serde_json::to_vec(&serde_json::json!({"operation":"load_secret","configurationJson":config,"secretId":"kvp-s2s-0123456789abcdef0123456789abcdef","initiateOnNatPort":false})).unwrap();
    let uri = format!("unix://{}", path.to_string_lossy().replace('\\', "/"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_kvp-ipsec"))
        .args(["vici-site", &uri])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(&(metadata.len() as u32).to_be_bytes())
        .unwrap();
    stdin.write_all(&metadata).unwrap();
    stdin.write_all(b"fixture-secret").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    worker.join().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"{\"ok\":true}\n");
    assert!(output.stderr.is_empty());
}

#[test]
fn helper_full_targeted_lifecycle_preserves_foreign_fixture() {
    for version in ["ikev1", "ikev2"] {
        exercise_lifecycle(version);
    }
}

fn exercise_lifecycle(version: &'static str) {
    use std::{
        collections::BTreeSet,
        io::Read,
        time::{Duration, Instant},
    };
    let path = std::env::temp_dir().join(format!(
        "kvp-site-lifecycle-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    #[cfg(windows)]
    let listener = {
        use socket2::{Domain, SockAddr, Socket, Type};
        let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        s.listen(3).unwrap();
        s
    };
    listener.set_nonblocking(true).unwrap();
    let worker = std::thread::spawn(move || {
        fn recv(stream: &mut impl Read) -> Vec<u8> {
            let mut len = [0; 4];
            stream.read_exact(&mut len).unwrap();
            let mut data = vec![0; u32::from_be_bytes(len) as usize];
            stream.read_exact(&mut data).unwrap();
            data
        }
        fn send(stream: &mut impl Write, reply: &[u8]) {
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(reply).unwrap();
        }
        fn names(field: &str, values: &BTreeSet<String>) -> Vec<u8> {
            let mut reply = vec![1, 4, field.len() as u8];
            reply.extend_from_slice(field.as_bytes());
            for value in values {
                reply.push(5);
                reply.extend_from_slice(&(value.len() as u16).to_be_bytes());
                reply.extend_from_slice(value.as_bytes());
            }
            reply.push(6);
            reply
        }
        let owned_secret = "kvp-s2s-0123456789abcdef0123456789abcdef";
        let mut connections = BTreeSet::from(["foreign-connection".to_string()]);
        let mut secrets = BTreeSet::from(["foreign-secret".to_string()]);
        let until = Instant::now() + Duration::from_secs(10);
        for _ in 0..15 {
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(value) => break value,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < until =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(error) => panic!("fixture listener: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            let request = recv(&mut stream);
            if request == b"\x03\x07list-sa" {
                send(&mut stream, &[5]);
                let list = recv(&mut stream);
                assert!(
                    list.starts_with(b"\0\x08list-sas")
                        && list
                            .windows(b"kvp-fixture".len())
                            .any(|x| x == b"kvp-fixture")
                );
                send(&mut stream, &[1]);
            } else if request == b"\0\x09get-conns" {
                send(&mut stream, &names("conns", &connections));
            } else if request == b"\0\x0aget-shared" {
                send(&mut stream, &names("keys", &secrets));
            } else {
                let accepted = if request.starts_with(b"\0\x0bload-shared") {
                    assert!(request
                        .windows(owned_secret.len())
                        .any(|x| x == owned_secret.as_bytes()));
                    assert!(request
                        .windows(b"fixture-secret".len())
                        .any(|x| x == b"fixture-secret"));
                    secrets.insert(owned_secret.to_string())
                } else if request.starts_with(b"\0\x09load-conn") {
                    assert!(request
                        .windows(b"kvp-fixture".len())
                        .any(|x| x == b"kvp-fixture"));
                    let (ike, esp, child, version_field): (&[u8], &[u8], &[u8], &[u8]) =
                        if version == "ikev2" {
                            (
                                b"aes256gcm16-prfsha256-ecp256",
                                b"aes256gcm16-ecp256",
                                b"kvp-fixture-net",
                                b"\x03\x07version\x00\x012",
                            )
                        } else {
                            (
                                b"aes256-sha256-modp2048",
                                b"aes256-sha256-modp2048",
                                b"kvp-fixture-net-1",
                                b"\x03\x07version\x00\x011",
                            )
                        };
                    for expected in [ike, esp, child, version_field] {
                        assert!(
                            request.windows(expected.len()).any(|x| x == expected),
                            "incorrect {version} VICI profile"
                        );
                    }
                    connections.insert("kvp-fixture".into())
                } else if request.starts_with(b"\0\x0bunload-conn") {
                    assert!(request
                        .windows(b"kvp-fixture".len())
                        .any(|x| x == b"kvp-fixture"));
                    connections.remove("kvp-fixture")
                } else if request.starts_with(b"\0\x0dunload-shared") {
                    assert!(request
                        .windows(owned_secret.len())
                        .any(|x| x == owned_secret.as_bytes()));
                    secrets.remove(owned_secret)
                } else {
                    panic!("unexpected fixture command");
                };
                assert!(
                    accepted
                        && connections.contains("foreign-connection")
                        && secrets.contains("foreign-secret")
                );
                let mut reply = vec![1, 3, 7];
                reply.extend_from_slice(b"success");
                reply.extend_from_slice(&[0, 3]);
                reply.extend_from_slice(b"yes");
                send(&mut stream, &reply);
            }
        }
        assert_eq!(
            connections,
            BTreeSet::from(["foreign-connection".to_string()])
        );
        assert_eq!(secrets, BTreeSet::from(["foreign-secret".to_string()]));
    });
    let config = r#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#.replace("ikev1", version);
    let uri = format!("unix://{}", path.to_string_lossy().replace('\\', "/"));
    for operation in [
        "load_secret",
        "load_connection",
        "withdraw_connection",
        "withdraw_secret",
    ] {
        let metadata = serde_json::to_vec(&serde_json::json!({"operation":operation,"configurationJson":config,"secretId":"kvp-s2s-0123456789abcdef0123456789abcdef","initiateOnNatPort":false})).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_kvp-ipsec"))
            .args(["vici-site", &uri])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input
            .write_all(&(metadata.len() as u32).to_be_bytes())
            .unwrap();
        input.write_all(&metadata).unwrap();
        if operation == "load_secret" {
            input.write_all(b"fixture-secret").unwrap();
        }
        drop(input);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{operation}: {:?}", output.status);
        assert_eq!(output.stdout, b"{\"ok\":true}\n");
        assert!(output.stderr.is_empty());
    }
    worker.join().unwrap();
    std::fs::remove_file(path).unwrap();
}
