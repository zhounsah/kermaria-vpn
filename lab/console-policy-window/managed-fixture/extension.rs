// Appended to an isolated copy of ssl_tls_fabric.rs by Prepare-ManagedFixture.ps1.
// The C# fixture writes managed-policy.json; those exact bytes are signed.
#[tokio::test]
async fn managed_compiler_bytes_are_signed_observed_and_used_by_tls() {
    use std::process::{Command, Stdio};
    let compiler = std::env::var_os("KVP_FIXTURE_COMPILER_DLL").expect("KVP_FIXTURE_COMPILER_DLL required");
    let f = Fixture::new();
    let original = std::fs::read(&f.paths[3]).unwrap();
    let lab_root = std::env::var_os("KVP_FIXTURE_LAB_ROOT").expect("KVP_FIXTURE_LAB_ROOT required");
    let console_root = tempfile::Builder::new().prefix("managed-console-").tempdir_in(lab_root).unwrap();
    let output_dir = console_root.path().join("console-snapshot");
    // Rust omits empty subject bindings, while the C# DTO requires an array.
    // Normalize only the compiler input, never the resulting signed bytes.
    let mut compiler_baseline: serde_json::Value = serde_json::from_slice(&original).unwrap();
    compiler_baseline["subject_bindings"] = serde_json::json!([]);
    let baseline_path = console_root.path().join("baseline.json");
    std::fs::write(&baseline_path, serde_json::to_vec(&compiler_baseline).unwrap()).unwrap();
    assert!(!output_dir.exists());
    let output = Command::new("dotnet")
        .arg(compiler).arg("--compile-managed-console-fixture")
        .arg(&baseline_path).arg(&output_dir)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .output().expect("start managed console fixture");
    assert!(output.status.success(), "managed fixture failed: {}", String::from_utf8_lossy(&output.stderr));
    let document = std::fs::read(output_dir.join("managed-policy.json")).expect("fixture policy missing");
    let compiled: serde_json::Value = serde_json::from_slice(&document).expect("fixture policy must be JSON");
    assert_eq!(compiled["organization_id"], "org-a");
    assert_eq!(compiled["revision"], 2);
    assert_eq!(compiled["lab_only"], true);
    assert!(compiled["bindings"].as_array().is_some_and(|bindings| bindings.iter().any(|binding|
        binding["hub_id"] == "lab" && binding["vlan_id"] == 55)));
    assert!(compiled["ip_access_rules"].as_array().is_some_and(|rules| rules.iter().any(|rule|
        rule["hub_id"] == "lab" && rule["action"] == "allow" && rule["protocol"] == "udp" && rule["port"] == 5300)),
        "managed fixture did not compile the expected UDP ACL");
    assert_ne!(document, original);
    let hash = kvp_policy::fingerprint(&document);

    let (source, initial) = kvp_server::PolicySource::open(
        f.paths[3].clone().into(), f.paths[4].clone().into(),
        f.signing.public_key().as_ref().to_vec(), "org-a".into(),
        f._dir.path().join("reload-revisions"), &[7; 32],
    ).unwrap();
    let (mut server, addr) = start_server(&f, initial).await;
    server.set_policy_source(source);
    let token = "b".repeat(32);
    let journal = f._dir.path().join("managed-control-journal");
    std::fs::File::create(&journal).unwrap();
    server.enable_control(kvp_server::ControlConfig { organization_id: "org-a".into(), token: token.clone(), journal_path: journal }).unwrap();
    let status = server.status_service(kvp_server::StatusConfig { organization_id: "org-a".into(), token: "a".repeat(32), port: 0 }).unwrap();
    let listener = status.bind().await.unwrap();
    let status_addr = listener.local_addr().unwrap();
    let status_task = tokio::spawn(status.serve(listener));
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async { let _ = shutdown.await; }));
    assert_eq!(observed_policy(status_addr, &token).await["policySha256"], kvp_policy::fingerprint(&original));
    async fn response_status(addr: std::net::SocketAddr, token: &str, org: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(format!("GET /internal/v1/provider-planning-evidence?organization={org} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply)).await.unwrap().unwrap();
        String::from_utf8(reply).unwrap().lines().next().unwrap().to_string()
    }
    assert!(response_status(status_addr, &"a".repeat(32), "org-a").await.starts_with("HTTP/1.1 401"));
    assert!(response_status(status_addr, &token, "org-b").await.starts_with("HTTP/1.1 403"));

    // Sign the exact bytes emitted by C#, without reserialization.
    let signature = f.signing.sign(&document);
    std::fs::write(&f.paths[4], signature.as_ref()).unwrap();
    std::fs::write(&f.paths[3], &document).unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let observed = observed_policy(status_addr, &token).await;
            if observed["policyRevision"] == "2" {
                assert_eq!(observed["policySha256"], hash);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("compiled signed policy not observed");
    let mut proof = TlsV3::connect(&f, addr, 12).await;
    proof.request("org-a", "lab", [31; 16]).await;
    use tokio::io::AsyncReadExt;
    let mut admission = [0; 110];
    tokio::time::timeout(Duration::from_secs(3), proof.0.read_exact(&mut admission)).await.unwrap().unwrap();
    assert_eq!(&admission[..8], b"KVA3\x03\x01\0\0");
    assert_eq!(&admission[8..24], &[31; 16]);
    assert_eq!(&admission[30..32], &55u16.to_be_bytes());
    assert_eq!(&admission[36..44], &2u64.to_be_bytes());
    let allocated = u32::from_be_bytes(admission[32..36].try_into().unwrap());
    assert!(allocated >= 0x8000_0000);
    assert_eq!(&admission[68..100], ring::digest::digest(&ring::digest::SHA256, &std::fs::read(&f.paths[12]).unwrap()).as_ref());
    drop(proof);
    let (mut a_tx, _) = peer(&f, addr, 6, "lab").await.split();
    let (_, mut b_rx) = peer(&f, addr, 8, "lab").await.split();
    let (mut c_tx, mut c_rx) = peer(&f, addr, 10, "lab").await.split();
    c_tx.send_frame(&ethernet(3, 1, 0xc1)).await.unwrap();
    let ab = ethernet(1, 2, 0xa1);
    a_tx.send_frame(&ab).await.unwrap();
    receive(&mut b_rx, &ab).await;
    a_tx.send_frame(&ethernet(1, 3, 0xa3)).await.unwrap();
    no_frame(&mut c_rx).await;
    let mut udp = ethernet(1, 2, 0);
    udp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    udp[14] = 0x45;
    udp[16..18].copy_from_slice(&28u16.to_be_bytes());
    udp[23] = 17;
    udp[26..30].copy_from_slice(&[192, 0, 2, 10]);
    udp[30..34].copy_from_slice(&[192, 0, 2, 20]);
    udp[36..38].copy_from_slice(&5300u16.to_be_bytes());
    udp[38..40].copy_from_slice(&8u16.to_be_bytes());
    let sum = checksum(&udp[14..34]); udp[24..26].copy_from_slice(&sum.to_be_bytes());
    a_tx.send_frame(&udp).await.unwrap();
    receive(&mut b_rx, &udp).await;
    let mut denied = udp.clone();
    denied[36..38].copy_from_slice(&5301u16.to_be_bytes());
    a_tx.send_frame(&denied).await.unwrap();
    no_frame(&mut b_rx).await;
    a_tx.send_frame(&udp).await.unwrap();
    receive(&mut b_rx, &udp).await;
    println!("managed-policy revision=2 sha256={hash} udp 192.0.2.10->192.0.2.20:5300=allowed :5301=denied");
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), task).await.unwrap().unwrap();
    status_task.abort();
    let _ = status_task.await;
}
