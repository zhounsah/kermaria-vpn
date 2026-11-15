//! Service autonome LAB_ONLY. Toutes les entrées proviennent de fichiers explicites.
use kvp_server::{ControlConfig, PolicySource, Server, StatusConfig};
use kvp_transport_quic::{
    server_endpoint_policy_isolated_lab, server_endpoint_policy_isolated_lab_with_client_crl,
    server_endpoint_policy_lab, server_endpoint_policy_lab_with_client_crl,
    validate_client_crl_lab,
};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use std::io::{IsTerminal, Read};

fn optional_env_for_key() -> Result<bool, Box<dyn std::error::Error>> {
    match std::env::var("KVPN_LAB_SERVER_KEY_STDIN") {
        Ok(value) if value == "LAB_ONLY" => Ok(true),
        Err(std::env::VarError::NotPresent) => Ok(false),
        _ => Err("LAB_ONLY : configuration de clé stdin invalide".into()),
    }
}

fn shutdown_stdin_mode(
    value: Result<String, std::env::VarError>,
    key_stdin: bool,
) -> Result<bool, &'static str> {
    match value {
        Err(std::env::VarError::NotPresent) => Ok(false),
        Ok(mode) if mode == "LAB_ONLY" && !key_stdin => Ok(true),
        _ => Err("LAB_ONLY : mode d'arrêt stdin invalide ou incompatible avec la clé stdin"),
    }
}

fn read_shutdown_command(mut input: impl Read) -> std::io::Result<()> {
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(1) if byte[0] == 1 => return Ok(()),
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "commande stdin invalide",
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

async fn wait_shutdown(stdin_enabled: bool) -> std::io::Result<()> {
    if let Some(path) = std::env::var_os("KVPN_LAB_SHUTDOWN_FILE") {
        let path = std::path::PathBuf::from(path);
        if !path.is_absolute() || stdin_enabled {
            return Err(std::io::Error::other("arrêt LAB_ONLY incohérent"));
        }
        return tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = async { while !path.exists() { tokio::time::sleep(std::time::Duration::from_millis(200)).await; } } => Ok(())
        };
    }
    if !stdin_enabled {
        return tokio::signal::ctrl_c().await;
    }
    // A dedicated OS thread avoids Tokio's blocking-stdin worker keeping the runtime alive
    // if another shutdown source wins while the pipe remains open.
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("kvp-lab-shutdown-stdin".into())
        .spawn(move || {
            let _ = tx.send(read_shutdown_command(std::io::stdin().lock()));
        })?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => result,
        result = rx => result.map_err(|_| std::io::Error::other("lecture stdin interrompue"))?,
    }
}

// The Core launcher may supply one decrypted key through a pipe. No cleartext
// key file or secret command-line argument is needed for two listeners sharing
// the same server certificate. Old explicit file inputs remain supported.
fn load_server_key<R: Read>(
    path: &str,
    input: &mut R,
) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let bytes = if path == "-" {
        let mut bytes = Vec::new();
        input.take(16_385).read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() > 16_384 {
            return Err("LAB_ONLY : clé PKCS#8 sur stdin absente ou trop volumineuse".into());
        }
        bytes
    } else {
        std::fs::read(path)?
    };
    Ok(PrivateKeyDer::from(PrivatePkcs8KeyDer::from(bytes)))
}

#[cfg(test)]
mod key_input_tests {
    use super::{load_server_key, read_shutdown_command, shutdown_stdin_mode};
    use std::io::Cursor;

    #[test]
    fn piped_key_is_bounded_and_not_taken_from_a_file() {
        let secret = [0x30, 0x03, 0x01, 0x02, 0x03];
        let mut input = Cursor::new(secret);
        let key = load_server_key("-", &mut input).expect("piped key");
        assert_eq!(key.secret_der(), secret);
        assert!(load_server_key("-", &mut Cursor::new(Vec::<u8>::new())).is_err());
        assert!(load_server_key("-", &mut Cursor::new(vec![0u8; 16_385])).is_err());
        assert!(load_server_key("nonexistent-key.der", &mut Cursor::new(secret)).is_err());
    }

    #[test]
    fn shutdown_command_is_one_byte_or_eof_and_invalid_data_fails() {
        assert!(read_shutdown_command(Cursor::new([1, 2, 3])).is_ok());
        assert!(read_shutdown_command(Cursor::new([])).is_ok());
        assert!(read_shutdown_command(Cursor::new([0])).is_err());
        assert!(read_shutdown_command(Cursor::new([2, 1])).is_err());
        let mut cursor = Cursor::new([1, 2, 3]);
        read_shutdown_command(&mut cursor).unwrap();
        assert_eq!(cursor.position(), 1);
        struct FailedReader;
        impl std::io::Read for FailedReader {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("fixture"))
            }
        }
        assert!(read_shutdown_command(FailedReader).is_err());
    }

    #[test]
    fn shutdown_mode_requires_explicit_lab_flag_and_excludes_key_stdin() {
        use std::env::VarError;
        assert!(!shutdown_stdin_mode(Err(VarError::NotPresent), false).unwrap());
        assert!(!shutdown_stdin_mode(Err(VarError::NotPresent), true).unwrap());
        assert!(shutdown_stdin_mode(Ok("LAB_ONLY".into()), false).unwrap());
        assert!(shutdown_stdin_mode(Ok("LAB_ONLY".into()), true).is_err());
        assert!(shutdown_stdin_mode(Ok("".into()), false).is_err());
        assert!(shutdown_stdin_mode(Ok("other".into()), false).is_err());
        assert!(
            shutdown_stdin_mode(Err(VarError::NotUnicode(std::ffi::OsString::new())), false)
                .is_err()
        );
    }
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{{\"event\":\"startup_failed\",\"mode\":\"LAB_ONLY\",\"reason\":{:?}}}",
            error.to_string()
        );
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 8
        && !(args.len() == 10 && args[8] == "--second-listen")
        && !(args.len() == 14
            && args[8] == "--second-listen"
            && args[10] == "--second-server-cert"
            && args[12] == "--second-server-key")
    {
        return Err("Usage : kvp-server-lab ADRESSE CERT_SERVEUR_DER CLE_PKCS8_DER|'-'|cng:SHA256 CA_CLIENT_DER POLITIQUE_JSON SIGNATURE_ED25519 CLE_PUBLIQUE_ED25519 [--second-listen ADRESSE [--second-server-cert DER --second-server-key DER]]".into());
    }
    let stdin_mode = optional_env_for_key()?;
    let shutdown_stdin = shutdown_stdin_mode(std::env::var("KVPN_LAB_SHUTDOWN_STDIN"), stdin_mode)?;
    if (args[3] == "-") != stdin_mode || (args.len() == 14 && args[13] == "-") {
        return Err(
            "LAB_ONLY : mode de clé stdin absent, incohérent ou utilisé pour deux clés".into(),
        );
    }
    if stdin_mode && std::io::stdin().is_terminal() {
        return Err("LAB_ONLY : une conduite binaire est requise pour la clé serveur".into());
    }
    let optional_env = |name| match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error),
    };
    let client_crl = match (
        optional_env("KVPN_LAB_REQUIRE_CLIENT_CRL")?,
        optional_env("KVPN_LAB_CLIENT_CRL")?,
    ) {
        (None, None) => None,
        (Some(mode), Some(path)) if mode == "LAB_ONLY" && !path.is_empty() => {
            let crl = CertificateRevocationListDer::from(std::fs::read(path)?);
            validate_client_crl_lab(CertificateDer::from(std::fs::read(&args[4])?), crl.clone())?;
            Some(crl)
        }
        _ => return Err("LAB_ONLY : mode CRL client incomplet ou invalide".into()),
    };
    let delta_path = optional_env("KVPN_LAB_CLIENT_DELTA_CRL")?;
    let client_delta_crl = kvp_server::listeners::load_delta_crl(
        delta_path.as_deref().map(std::path::Path::new),
        client_crl.is_some(),
    )?;
    if client_delta_crl.is_some() && optional_env("KVPN_LAB_LISTENERS_FILE")?.is_none() {
        return Err("delta CRL requires TLS listener configuration".into());
    }
    let organization = std::env::var("KVPN_LAB_POLICY_ORGANIZATION")?;
    let state_path = std::env::var("KVPN_LAB_POLICY_STATE")?;
    let journal_key = std::fs::read(std::env::var("KVPN_LAB_POLICY_JOURNAL_KEY")?)?;
    let (source, policy) = PolicySource::open(
        args[5].clone().into(),
        args[6].clone().into(),
        std::fs::read(&args[7])?,
        organization,
        state_path.into(),
        &journal_key,
    )?;
    let allowed_peers = std::env::var("KVPN_LAB_ALLOWED_PEERS")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(|item| item.parse::<std::net::IpAddr>())
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let address_arg = args[1].parse()?;
    let chain = vec![CertificateDer::from(std::fs::read(&args[2])?)];
    let cng_pin = args[3].strip_prefix("cng:");
    if cng_pin.is_some()
        && (stdin_mode
            || args.len() != 8
            || client_crl.is_none()
            || optional_env("KVPN_LAB_LISTENERS_FILE")?.is_none())
    {
        return Err(
            "LAB_ONLY : CNG exige CRL et listeners JSON, sans clé stdin ni deuxième identité"
                .into(),
        );
    }
    let key = if cng_pin.is_none() {
        Some(load_server_key(&args[3], &mut std::io::stdin().lock())?)
    } else {
        None
    };
    let certificate = if let Some(pin) = cng_pin {
        #[cfg(windows)]
        {
            kvp_transport_quic::server_identity::from_cng(chain.clone(), pin)?
        }
        #[cfg(not(windows))]
        {
            let _ = pin;
            return Err("CNG exige Windows".into());
        }
    } else {
        kvp_transport_quic::server_identity::from_pkcs8(
            chain.clone(),
            key.as_ref().unwrap().clone_key(),
        )?
    };
    let ca = CertificateDer::from(std::fs::read(&args[4])?);
    let mut addresses = Vec::new();
    if let Some(key) = &key {
        addresses.push((address_arg, chain.clone(), key.clone_key()));
    }
    if args.len() >= 10 {
        let (second_chain, second_key) = if args.len() == 14 {
            (
                vec![CertificateDer::from(std::fs::read(&args[11])?)],
                load_server_key(&args[13], &mut std::io::empty())?,
            )
        } else {
            (
                chain.clone(),
                key.as_ref()
                    .ok_or("CNG : seconde identité interdite")?
                    .clone_key(),
            )
        };
        addresses.push((args[9].parse()?, second_chain, second_key));
    }
    let (mut server, local_addresses) = if let Some(path) = optional_env("KVPN_LAB_LISTENERS_FILE")?
    {
        if args.len() != 8 {
            return Err(
                "LAB_ONLY : listeners JSON et arguments second-listen incompatibles".into(),
            );
        }
        let server = Server::with_listener_config(
            path.into(),
            kvp_server::listeners::Identity {
                certificate,
                ca,
                crl: client_crl.clone(),
                delta_crl: client_delta_crl.clone(),
                active: false,
                lab_active_alpn: match optional_env("KVPN_LAB_WINDOWS_ALPN")? {
                    None => false,
                    Some(x) if x == "LAB_ONLY" => true,
                    _ => return Err("mode ALPN LAB_ONLY invalide".into()),
                },
            },
            policy,
            allowed_peers.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;
        {
            let addresses = server.listener_addresses();
            (server, addresses)
        }
    } else {
        let mut endpoints = Vec::new();
        for (address, chain, key) in addresses {
            let endpoint = match (allowed_peers.is_some(), client_crl.as_ref()) {
                (true, Some(crl)) => server_endpoint_policy_isolated_lab_with_client_crl(
                    address,
                    chain,
                    key,
                    ca.clone(),
                    crl.clone(),
                )?,
                (false, Some(crl)) => server_endpoint_policy_lab_with_client_crl(
                    address,
                    chain,
                    key,
                    ca.clone(),
                    crl.clone(),
                )?,
                (true, None) => {
                    server_endpoint_policy_isolated_lab(address, chain, key, ca.clone())?
                }
                (false, None) => server_endpoint_policy_lab(address, chain, key, ca.clone())?,
            };
            endpoints.push(endpoint);
        }
        let local_addresses = endpoints
            .iter()
            .map(|endpoint| endpoint.local_addr())
            .collect::<Result<Vec<_>, _>>()?;
        let server = if let Some(peers) = allowed_peers.clone() {
            Server::new_isolated_multi_lab(endpoints, policy, peers)?
        } else {
            Server::new_multi_lab(endpoints, policy)?
        };
        (server, local_addresses)
    };
    server.set_policy_source(source);
    if cng_pin.is_some() {
        server.require_windows_trust();
    }
    if let Some(path) = optional_env("KVPN_LAB_WINDOWS_HOST_PORT")? {
        if cng_pin.is_none() {
            return Err("port Windows exige identité CNG LAB_ONLY".into());
        }
        let bytes = std::fs::read(&path)?;
        if bytes.len() > 8192 {
            return Err("configuration de port local trop volumineuse".into());
        }
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            std::fs::read(&args[7])?,
        )
        .verify(&bytes, &std::fs::read(format!("{path}.sig"))?)
        .map_err(|_| "signature port local invalide")?;
        server.set_windows_host_port(serde_json::from_slice(&bytes)?, chain[0].clone())?;
    }
    eprintln!(
        "{{\"event\":\"client_crl_mode\",\"enforced\":{}}}",
        client_crl.is_some()
    );
    match (
        std::env::var("KVPN_LAB_CONTROL_TOKEN").ok(),
        std::env::var("KVPN_LAB_CONTROL_ORGANIZATION").ok(),
        std::env::var("KVPN_LAB_CONTROL_JOURNAL").ok(),
    ) {
        (Some(token), Some(organization_id), Some(journal_path)) => {
            if std::env::var("KVPN_LAB_ENGINE_TOKEN").ok().as_deref() == Some(token.as_str()) {
                return Err("LAB_ONLY : jetons de contrôle et de lecture distincts requis".into());
            }
            server.enable_control(ControlConfig {
                token,
                organization_id,
                journal_path: journal_path.into(),
            })?;
        }
        (None, None, None) => {}
        _ => return Err("LAB_ONLY : contrôle incomplet".into()),
    }
    let status = match (
        std::env::var("KVPN_LAB_ENGINE_TOKEN").ok(),
        std::env::var("KVPN_LAB_ENGINE_ORGANIZATION").ok(),
    ) {
        (Some(token), Some(organization_id)) => {
            let port = std::env::var("KVPN_LAB_ENGINE_PORT")
                .ok()
                .map(|value| value.parse::<u16>())
                .transpose()?
                .unwrap_or(5090);
            let service = server.status_service(StatusConfig {
                organization_id,
                token,
                port,
            })?;
            let listener = service.bind().await?;
            Some((service, listener))
        }
        (None, None) => None,
        _ => {
            return Err(
                "LAB_ONLY : jeton et organisation du statut doivent être fournis ensemble".into(),
            )
        }
    };
    println!("LAB_ONLY READY {}", local_addresses[0]);
    if local_addresses.len() == 2 {
        println!("LAB_ONLY LISTEN {}", local_addresses[1]);
    }
    let mut shutdown_result = Ok(());
    if let Some((service, listener)) = status {
        println!("LAB_ONLY STATUS {}", listener.local_addr()?);
        server
            .run(async {
                shutdown_result = tokio::select! {
                    result = wait_shutdown(shutdown_stdin) => result,
                    result = service.serve(listener) => result,
                };
            })
            .await;
    } else {
        server
            .run(async {
                shutdown_result = wait_shutdown(shutdown_stdin).await;
            })
            .await;
    }
    shutdown_result?;
    Ok(())
}
