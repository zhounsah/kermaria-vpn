//! Service autonome LAB_ONLY. Toutes les entrées proviennent de fichiers explicites.
use kvp_server::{Server, StatusConfig, VerifiedPolicy};
use kvp_transport_quic::{server_endpoint, server_endpoint_isolated_lab};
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
    if args.len() != 8 {
        return Err("Usage : kvp-server-lab ADRESSE CERT_SERVEUR_DER CLE_PKCS8_DER CA_CLIENT_DER POLITIQUE_JSON SIGNATURE_ED25519 CLE_PUBLIQUE_ED25519".into());
    }
    let policy = VerifiedPolicy::verify(
        &std::fs::read(&args[5])?,
        &std::fs::read(&args[6])?,
        &std::fs::read(&args[7])?,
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
    let endpoint = if allowed_peers.is_some() {
        server_endpoint_isolated_lab(address_arg, chain, key, ca)?
    } else {
        server_endpoint(address_arg, chain, key, ca)?
    };
    let address = endpoint.local_addr()?;
    let server = if let Some(peers) = allowed_peers {
        Server::new_isolated_lab(endpoint, policy, peers)?
    } else {
        Server::new(endpoint, policy)?
    };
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
    println!("LAB_ONLY READY {address}");
    if let Some((service, listener)) = status {
        println!("LAB_ONLY STATUS {}", listener.local_addr()?);
        tokio::select! {
            _ = server.run(std::future::pending()) => {},
            result = service.serve(listener) => result?,
        }
    } else {
        server.run(std::future::pending()).await;
    }
    Ok(())
}
