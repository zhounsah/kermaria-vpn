//! ACTIVE_CANDIDATE: no independent antirollback anchor; never production ready.
use kvp_server::{ControlConfig, PolicySource, Server, StatusConfig};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use std::{
    io::Read,
    net::{IpAddr, SocketAddr},
};

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("--verify-policy") {
        let valid = verify_policy(std::env::args().skip(2).collect()).is_ok();
        println!("{{\"mode\":\"verify-policy-readonly\",\"valid\":{valid}}}");
        if !valid {
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--verify-provision") {
        let valid = verify_provision(std::env::args().skip(2).collect()).is_ok();
        println!("{{\"mode\":\"verify-provision\",\"valid\":{valid}}}");
        if !valid {
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = run().await {
        eprintln!("ACTIVE_CANDIDATE failed: {e}");
        std::process::exit(1);
    }
}
// Vérification publique isolée : aucun journal, listener, certificat privé ou état moteur.
fn verify_policy(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() != 4 {
        return Err("invalid arguments".into());
    }
    let read = |i: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let meta = std::fs::metadata(&args[i])?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > 1_048_576 {
            return Err("invalid file".into());
        }
        Ok(std::fs::read(&args[i])?)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    kvp_policy::VerifiedPolicy::verify_active_candidate_readonly(
        &read(0)?,
        &read(1)?,
        &read(2)?,
        &args[3],
        now,
        kvp_server::prepare_policy,
    )?;
    Ok(())
}
// Paths only; no secret contents or detailed errors are emitted.
fn verify_provision(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    if args.len() != 8 {
        return Err("invalid arguments".into());
    }
    let read = |i: usize| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let meta = std::fs::metadata(&args[i])?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > 1_048_576 {
            return Err("invalid file".into());
        }
        Ok(std::fs::read(&args[i])?)
    };
    let cert = CertificateDer::from(read(0)?);
    let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(read(1)?).into();
    let ca = CertificateDer::from(read(2)?);
    let crl = CertificateRevocationListDer::from(read(3)?);
    let doc = read(4)?;
    let sig = read(5)?;
    let public = read(6)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let policy = kvp_policy::VerifiedPolicy::verify_active_candidate_readonly(
        &doc,
        &sig,
        &public,
        &args[7],
        now,
        kvp_server::prepare_policy,
    )?;
    let signed = rustls::sign::CertifiedKey::from_der(
        vec![cert.clone()],
        key,
        &rustls::crypto::ring::default_provider(),
    )?;
    signed.keys_match()?;
    let anchors = [webpki::anchor_from_trusted_cert(&ca)?];
    webpki::EndEntityCert::try_from(&cert)?.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors,
        &[],
        rustls::pki_types::UnixTime::now(),
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )?;
    if !policy.policy().bindings.iter().any(|b| {
        !policy
            .policy()
            .revoked_subjects
            .contains(&kvp_policy::fingerprint(&b.certificate_der))
            && kvp_transport_quic::validate_active_crl_with_client(
                ca.clone(),
                crl.clone(),
                CertificateDer::from(b.certificate_der.clone()),
            )
            .is_ok()
    }) {
        return Err("invalid CRL or no valid client".into());
    }
    Ok(())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let var = |key: &str| -> Result<String, Box<dyn std::error::Error>> { Ok(std::env::var(key)?) };
    let admin = active_admin_config([
        optional_env("KVPN_ACTIVE_STATUS_PORT")?,
        optional_env("KVPN_ACTIVE_STATUS_TOKEN")?,
        optional_env("KVPN_ACTIVE_CONTROL_TOKEN")?,
        optional_env("KVPN_ACTIVE_CONTROL_JOURNAL")?,
    ])?;
    if var("KVPN_ACTIVE_REQUIRE_CLIENT_CRL")? != "ACTIVE"
        || var("KVPN_ACTIVE_SHUTDOWN_STDIN")? != "ACTIVE"
        || std::env::var("KVPN_ACTIVE_MODE").is_ok_and(|v| v != "ACTIVE")
    {
        return Err("ACTIVE flags required".into());
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 8 && !(args.len() == 10 && args[8] == "--second-listen") {
        return Err("usage: kvp-server-active LISTEN CERT KEY CA POLICY SIGNATURE PUBLIC [--second-listen ADDR]".into());
    }
    let address = ssl_listen_address(&args[1])?;
    let peers: Vec<IpAddr> = var("KVPN_ACTIVE_ALLOWED_PEERS")?
        .split(',')
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    if !kvp_transport_quic::is_active_candidate_ip(address.ip())
        || address.port() == 0
        || peers.is_empty()
        || peers.len() > 32
        || !peers
            .iter()
            .all(|x| kvp_transport_quic::is_active_candidate_ip(*x))
    {
        return Err("invalid listener or peers".into());
    }
    let cert = CertificateDer::from(std::fs::read(&args[2])?);
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(std::fs::read(&args[3])?));
    let ca = CertificateDer::from(std::fs::read(&args[4])?);
    let crl_path = var("KVPN_ACTIVE_CLIENT_CRL")?;
    let crl_bytes = std::fs::read(&crl_path)?;
    let crl = CertificateRevocationListDer::from(crl_bytes.clone());
    kvp_transport_quic::validate_client_crl_lab(ca.clone(), crl.clone())?;
    let delta_path = optional_env("KVPN_ACTIVE_CLIENT_DELTA_CRL")?;
    let delta_crl = kvp_server::listeners::load_delta_crl(
        delta_path.as_deref().map(std::path::Path::new),
        true,
    )?;
    let (source, policy) = PolicySource::open_active_candidate(
        args[5].clone().into(),
        args[6].clone().into(),
        std::fs::read(&args[7])?,
        var("KVPN_ACTIVE_POLICY_ORGANIZATION")?,
        var("KVPN_ACTIVE_POLICY_STATE")?.into(),
        &std::fs::read(var("KVPN_ACTIVE_POLICY_JOURNAL_KEY")?)?,
    )?;
    let witnesses: Vec<_> = policy
        .policy()
        .bindings
        .iter()
        .map(|b| CertificateDer::from(b.certificate_der.clone()))
        .collect();
    if !witnesses.iter().any(|leaf| {
        kvp_transport_quic::validate_active_crl_with_client(ca.clone(), crl.clone(), leaf.clone())
            .is_ok()
    }) {
        return Err("CRL signature, freshness or client chain invalid".into());
    }
    let legacy_quic = match optional_env("KVPN_ACTIVE_LEGACY_QUIC")?.as_deref() {
        None => false,
        Some("ACTIVE") => true,
        _ => return Err("invalid explicit legacy QUIC mode".into()),
    };
    if legacy_quic && delta_crl.is_some() {
        return Err("delta CRL is only supported by TLS listeners".into());
    }
    let explicit_listeners = optional_env("KVPN_ACTIVE_LISTENERS_FILE")?;
    if legacy_quic && explicit_listeners.is_some() {
        return Err(
            "legacy QUIC and explicit listener configuration are mutually exclusive".into(),
        );
    }
    let mut server = if !legacy_quic {
        if explicit_listeners.is_some() && args.len() != 8 {
            return Err("listener JSON and second-listen are mutually exclusive".into());
        }
        let path = if let Some(path) = explicit_listeners {
            std::path::PathBuf::from(path)
        } else {
            // PolicySource holds the journal open exclusively on Windows.
            // Resolve its path without opening that journal again.
            let path = std::path::absolute(var("KVPN_ACTIVE_POLICY_STATE")?)?
                .with_extension("tls-listeners.json");
            let mut addresses = vec![address];
            if args.len() == 10 {
                addresses.push(args[9].parse()?);
            }
            kvp_server::listeners::ListenerConfig::provision_ssl_tls(&path, &addresses, true)?;
            path
        };
        Server::with_listener_config(
            path,
            kvp_server::listeners::Identity {
                certificate: kvp_transport_quic::server_identity::from_pkcs8(
                    vec![cert.clone()],
                    key,
                )?,
                ca: ca.clone(),
                crl: Some(crl.clone()),
                delta_crl,
                active: true,
                lab_active_alpn: false,
            },
            policy,
            Some(peers),
        )
        .await
        .map_err(|e| e.to_string())?
    } else {
        let mut endpoints = Vec::new();
        let mut addresses = vec![address];
        if args.len() == 10 {
            let second: SocketAddr = args[9].parse()?;
            if !kvp_transport_quic::is_active_candidate_ip(second.ip())
                || second.port() == 0
                || second.ip() == address.ip()
            {
                return Err("invalid second listener".into());
            }
            addresses.push(second);
        }
        for addr in addresses {
            endpoints.push(kvp_transport_quic::server_endpoint_active_candidate(
                addr,
                vec![cert.clone()],
                key.clone_key(),
                ca.clone(),
                crl.clone(),
            )?);
        }
        Server::new_active_candidate(endpoints, policy, peers)?
    };
    server.set_policy_source(source);
    let mut status_stop = None;
    let mut status_task = if let Some((port, status_token, control_token, journal)) = admin {
        let organization_id = var("KVPN_ACTIVE_POLICY_ORGANIZATION")?;
        server.enable_control(ControlConfig {
            organization_id: organization_id.clone(),
            token: control_token,
            journal_path: journal.into(),
        })?;
        let service = server.status_service(StatusConfig {
            organization_id,
            token: status_token,
            port,
        })?;
        let listener = service.bind().await?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        status_stop = Some(stop_tx);
        let task = tokio::spawn(service.serve_with_shutdown(listener, async {
            let _ = stop_rx.await;
        }));
        tokio::task::yield_now().await;
        if task.is_finished() {
            task.await.map_err(std::io::Error::other)??;
            return Err("status stopped before ready".into());
        }
        Some(task)
    } else {
        None
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut b = [0];
        let result = std::io::stdin().lock().read(&mut b);
        let _ = tx.send(matches!(result, Ok(0)) || matches!(result, Ok(1) if b[0]==1));
    });
    eprintln!("{{\"event\":\"ready\",\"mode\":\"ACTIVE_CANDIDATE\"}}");
    let mut shutdown_ok = true;
    let mut status_result = Ok(());
    server
        .run(async {
            tokio::select! {
                command = rx => { shutdown_ok = matches!(command, Ok(true)); },
                signal = tokio::signal::ctrl_c() => { shutdown_ok = signal.is_ok(); },
                result = async { status_task.as_mut().unwrap().await }, if status_task.is_some() => {
                    status_result = result.map_err(std::io::Error::other).and_then(|r| r);
                    if status_result.is_ok() { status_result = Err(std::io::Error::other("status stopped")); }
                    status_task = None;
                },
            }
        })
        .await;
    if let Some(task) = status_task {
        if let Some(stop) = status_stop {
            let _ = stop.send(());
        }
        status_result = task.await.map_err(std::io::Error::other).and_then(|r| r);
    }
    status_result?;
    if !shutdown_ok {
        return Err("invalid shutdown command".into());
    }
    Ok(())
}

fn ssl_listen_address(value: &str) -> Result<SocketAddr, std::net::AddrParseError> {
    value
        .parse()
        .or_else(|_| value.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 443)))
}

fn optional_env(key: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    match std::env::var(key) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("invalid active administration environment".into()),
    }
}

fn active_admin_config(
    values: [Option<String>; 4],
) -> Result<Option<(u16, String, String, String)>, Box<dyn std::error::Error>> {
    match values {
        [None, None, None, None] => Ok(None),
        [Some(port), Some(read), Some(control), Some(journal)] => {
            let port: u16 = port.parse()?;
            let valid_token =
                |s: &str| (32..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic());
            if port == 0
                || !valid_token(&read)
                || !valid_token(&control)
                || read == control
                || journal.is_empty()
            {
                return Err("invalid active administration configuration".into());
            }
            Ok(Some((port, read, control, journal)))
        }
        _ => Err("incomplete active administration configuration".into()),
    }
}
#[cfg(test)]
mod provision_tests {
    use super::*;
    #[test]
    fn ssl_listen_defaults_to_443_and_preserves_explicit_ports() {
        assert_eq!(
            ssl_listen_address("10.1.0.1").unwrap(),
            "10.1.0.1:443".parse().unwrap()
        );
        assert_eq!(ssl_listen_address("10.1.0.1:8443").unwrap().port(), 8443);
        assert!(ssl_listen_address("https://vpn.example/").is_err());
    }
    #[test]
    fn admin_configuration_is_all_or_nothing() {
        assert!(active_admin_config([None, None, None, None])
            .unwrap()
            .is_none());
        assert!(active_admin_config([Some("5090".into()), None, None, None]).is_err());
        let config = |port: &str, read: String, control: String, journal: &str| {
            [
                Some(port.into()),
                Some(read),
                Some(control),
                Some(journal.into()),
            ]
        };
        assert!(
            active_admin_config(config("5090", "a".repeat(32), "b".repeat(32), "journal"))
                .unwrap()
                .is_some()
        );
        assert!(
            active_admin_config(config("0", "a".repeat(32), "b".repeat(32), "journal")).is_err()
        );
        assert!(
            active_admin_config(config("5090", "a".repeat(31), "b".repeat(32), "journal")).is_err()
        );
        assert!(
            active_admin_config(config("5090", "a".repeat(32), "a".repeat(32), "journal")).is_err()
        );
        assert!(
            active_admin_config(config("5090", "a".repeat(32), "b".repeat(257), "journal"))
                .is_err()
        );
    }
    #[test]
    #[ignore = "requires KVPN_ACTIVE_TEST_PKI fixture"]
    fn fixture_positive_and_invalid_signature_or_crl_are_readonly() {
        let root = std::path::PathBuf::from(std::env::var("KVPN_ACTIVE_TEST_PKI").unwrap());
        let file = |name: &str| root.join(name).to_string_lossy().into_owned();
        let mut args = vec![
            file("server.der"),
            file("server-key.der"),
            file("ca.der"),
            file("ca.crl"),
            file("policy.json"),
            file("policy.sig"),
            file("public.bin"),
            "kvp-v12".into(),
        ];
        let state_before = std::fs::read(root.join("policy-state")).unwrap();
        assert!(verify_provision(args.clone()).is_ok());
        let tmp = tempfile::tempdir().unwrap();
        let corrupt = |name: &str| {
            let mut b = std::fs::read(root.join(name)).unwrap();
            let last = b.len() - 1;
            b[last] ^= 1;
            let path = tmp.path().join(name);
            std::fs::write(&path, b).unwrap();
            path.to_string_lossy().into_owned()
        };
        args[5] = corrupt("policy.sig");
        assert!(verify_provision(args.clone()).is_err());
        args[5] = file("policy.sig");
        args[3] = corrupt("ca.crl");
        assert!(verify_provision(args).is_err());
        assert_eq!(
            state_before,
            std::fs::read(root.join("policy-state")).unwrap()
        );
    }
}
