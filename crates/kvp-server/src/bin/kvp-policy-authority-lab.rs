//! Processus d'autorité séparé ; aucune intégration implicite au serveur VPN.
use kvp_server::policy_authority_lab::{transport, Authority, Config};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 4 || args[0] != "--lab-only" || args[1] != "LAB_ONLY" || args[2] != "--config"
    {
        return Err("usage : --lab-only LAB_ONLY --config CHEMIN_JSON".into());
    }
    let config: Config = serde_json::from_slice(&transport::read(std::path::Path::new(&args[3]))?)?;
    let authority = Authority::open(config.clone())?;
    // Port éphémère uniquement ; pas d'exposition hors du poste de laboratoire.
    let endpoint = transport::bind(&config, "127.0.0.1:0".parse()?)?;
    println!(
        "{}",
        serde_json::json!({"event":"policy_authority_ready", "mode":"LAB_ONLY", "address":endpoint.local_addr()?, "activation":"unavailable"})
    );
    transport::serve(endpoint, authority).await;
    Ok(())
}
