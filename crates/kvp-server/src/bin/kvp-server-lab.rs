//! Service autonome LAB_ONLY. Toutes les entrées proviennent de fichiers explicites.
use kvp_server::{Server, VerifiedPolicy};
use kvp_transport_quic::server_endpoint;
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
    let endpoint = server_endpoint(
        args[1].parse()?,
        vec![CertificateDer::from(std::fs::read(&args[2])?)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(std::fs::read(&args[3])?)),
        CertificateDer::from(std::fs::read(&args[4])?),
    )?;
    let address = endpoint.local_addr()?;
    let server = Server::new(endpoint, policy)?;
    println!("LAB_ONLY READY {address}");
    server.run(std::future::pending()).await;
    Ok(())
}
