//! Non-distributed independent fixture runner using the actual TLS/KVP3/fabric.
//! The owning campaign verifies Hyper-V and guest identities before launch.
use std::{path::PathBuf, time::Duration};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use kvp_server::{listeners::Identity, PolicySource, Server, StatusConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--check-independent-lab-fixture" {
        let dir = PathBuf::from(&args[2]);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        kvp_policy::VerifiedPolicy::verify_active_candidate_readonly(&std::fs::read(dir.join("policy.json"))?,
            &std::fs::read(dir.join("policy.sig"))?, &std::fs::read(dir.join("public.bin"))?,
            "independent-g1g2-fixture", now, kvp_server::prepare_policy)?;
        println!("independent fixture policy verified; no journal, socket or private key opened");
        return Ok(());
    }
    if args.len() != 6 || args[1] != "--independent-lab-fixture" {
        return Err("usage: --independent-lab-fixture DIRECTORY EXPECTED_MACHINE STATUS_PORT MAX_SECONDS".into());
    }
    if std::env::var("COMPUTERNAME")? != args[3] || !args[3].starts_with("KVP-") {
        return Err("independent LAB guest required".into());
    }
    let dir = PathBuf::from(&args[2]);
    let read = |name: &str| std::fs::read(dir.join(name));
    let provenance: serde_json::Value = serde_json::from_slice(&read("provenance.json")?)?;
    if provenance["mode"] != "INDEPENDENT_LAB_FIXTURE_ONLY" || provenance["productionAuthorization"] != false {
        return Err("fixture provenance required".into());
    }
    let ttl: u64 = args[5].parse()?;
    if ttl == 0 || ttl > 3600 { return Err("fixture runtime must be 1..3600s".into()); }
    let (source, verified) = PolicySource::open_active_candidate(dir.join("policy.json"), dir.join("policy.sig"),
        read("public.bin")?, "independent-g1g2-fixture".into(), dir.join("revisions"), &read("journal-key")?)?;
    let identity = Identity {
        certificate: kvp_transport_quic::server_identity::from_pkcs8(
            vec![CertificateDer::from(read("server.der")?)],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(read("server-key.der")?)))?,
        ca: CertificateDer::from(read("ca.der")?),
        crl: Some(CertificateRevocationListDer::from(read("ca.crl")?)),
        delta_crl: None, active: true, lab_active_alpn: false,
    };
    let peers: Vec<std::net::IpAddr> = serde_json::from_slice(&read("allowed-peers.json")?)?;
    let mut server = Server::with_listener_config(dir.join("listeners.json"), identity, verified, Some(peers))
        .await.map_err(|e| e.to_string())?;
    server.set_policy_source(source);
    let status = server.status_service(StatusConfig { organization_id: "independent-g1g2-fixture".into(),
        token: String::from_utf8(read("status-token")?)?, port: args[4].parse()? })?;
    let listener = status.bind().await?;
    let task = tokio::spawn(status.serve(listener));
    eprintln!("{{\"event\":\"fixture_engine_start\",\"productionAuthorization\":false}}");
    let stop_file = dir.join("stop");
    let requested = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let signal = requested.clone();
    server.run(async move { let deadline = tokio::time::Instant::now() + Duration::from_secs(ttl);
        while tokio::time::Instant::now() < deadline && !stop_file.exists() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        signal.store(true, std::sync::atomic::Ordering::Release);
    }).await;
    task.abort();
    if !requested.load(std::sync::atomic::Ordering::Acquire) {
        return Err("fixture engine stopped without a requested shutdown".into());
    }
    eprintln!("{{\"event\":\"fixture_engine_stopped\"}}");
    Ok(())
}
