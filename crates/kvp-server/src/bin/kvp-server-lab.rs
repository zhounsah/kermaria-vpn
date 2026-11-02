//! Service autonome LAB_ONLY. Toutes les entrées proviennent de fichiers explicites.
use kvp_server::{ControlConfig, PolicySource, Server, StatusConfig};
use kvp_transport_quic::{server_endpoint_policy_isolated_lab, server_endpoint_policy_lab};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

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
    if args.len() != 8 && !(args.len() == 10 && args[8] == "--second-listen") {
        return Err("Usage : kvp-server-lab ADRESSE CERT_SERVEUR_DER CLE_PKCS8_DER CA_CLIENT_DER POLITIQUE_JSON SIGNATURE_ED25519 CLE_PUBLIQUE_ED25519 [--second-listen ADRESSE]".into());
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
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(std::fs::read(&args[3])?));
    let ca = CertificateDer::from(std::fs::read(&args[4])?);
    let mut endpoints = Vec::new();
    let mut addresses = vec![address_arg];
    if args.len() == 10 {
        addresses.push(args[9].parse()?);
    }
    for address in addresses {
        let endpoint = if allowed_peers.is_some() {
            server_endpoint_policy_isolated_lab(
                address,
                chain.clone(),
                key.clone_key(),
                ca.clone(),
            )?
        } else {
            server_endpoint_policy_lab(address, chain.clone(), key.clone_key(), ca.clone())?
        };
        endpoints.push(endpoint);
    }
    let local_addresses = endpoints
        .iter()
        .map(|endpoint| endpoint.local_addr())
        .collect::<Result<Vec<_>, _>>()?;
    let mut server = if let Some(peers) = allowed_peers {
        Server::new_isolated_multi_lab(endpoints, policy, peers)?
    } else {
        Server::new_multi_lab(endpoints, policy)?
    };
    server.set_policy_source(source);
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
                    result = tokio::signal::ctrl_c() => result,
                    result = service.serve(listener) => result,
                };
            })
            .await;
    } else {
        server
            .run(async {
                shutdown_result = tokio::signal::ctrl_c().await;
            })
            .await;
    }
    shutdown_result?;
    Ok(())
}
