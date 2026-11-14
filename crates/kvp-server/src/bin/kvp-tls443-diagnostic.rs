//! Diagnostic only: no fabric, policy, grants or VPN session.
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use std::{net::IpAddr, time::Duration};

const SERVER_PIN: &str = "2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66";
const CLIENT_PIN: &str = "9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED";
const CA_PIN: &str = "FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319";

fn ttl(value: &str) -> Result<u64, &'static str> {
    let seconds: u64 = value.parse().map_err(|_| "TTL invalide")?;
    if !(1..=300).contains(&seconds) {
        return Err("TTL doit être compris entre 1 et 300 secondes");
    }
    Ok(seconds)
}
fn public_der(
    path: &str,
    pin: &str,
) -> Result<CertificateDer<'static>, Box<dyn std::error::Error>> {
    let data = std::fs::read(path)?;
    if data.is_empty()
        || data.len() > 65536
        || ring::digest::digest(&ring::digest::SHA256, &data).as_ref()
            != kvp_transport_quic::server_identity::parse_sha256(pin)?
    {
        return Err("DER public ou empreinte invalide".into());
    }
    Ok(CertificateDer::from(data))
}

#[cfg(windows)]
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!(
            "{{\"event\":\"diagnostic_failed\",\"reason\":{:?}}}",
            e.to_string()
        );
        std::process::exit(1);
    }
}

#[cfg(windows)]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        return Err(
            "Usage : kvp-tls443-diagnostic SERVEUR_DER CLIENT_DER CA_DER CRL_DER TTL_SECONDES"
                .into(),
        );
    }
    let seconds = ttl(&args[5])?;
    let server = public_der(&args[1], SERVER_PIN)?;
    let client = public_der(&args[2], CLIENT_PIN)?;
    let ca = public_der(&args[3], CA_PIN)?;
    let data = std::fs::read(&args[4])?;
    if data.is_empty() || data.len() > 16 * 1024 * 1024 {
        return Err("CRL absente ou trop volumineuse".into());
    }
    let crl = CertificateRevocationListDer::from(data);
    kvp_transport_quic::validate_active_crl_with_client(ca.clone(), crl.clone(), client.clone())?;
    kvp_transport_quic::windows_chain::verify(&client)?;
    println!("{{\"event\":\"client_windows_chain_preflight_passed\",\"scope\":\"known_client_only_not_per_handshake\"}}");
    let certificate = kvp_transport_quic::server_identity::from_cng(vec![server], SERVER_PIN)?;
    let address = "198.18.10.1:443".parse()?;
    let endpoint = kvp_transport_quic::tls_tcp::Endpoint::bind_certified_windows_lab(
        address,
        certificate,
        ca,
        crl,
    )
    .await?;
    let peers: [IpAddr; 1] = ["198.18.10.2".parse()?];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    println!("{{\"event\":\"diagnostic_listening\",\"mode\":\"LAB_ONLY\",\"bind\":\"198.18.10.1:443\",\"ttl_seconds\":{seconds},\"grants\":0}}");
    loop {
        match tokio::time::timeout_at(deadline, endpoint.accept(&[], Some(&peers))).await {
            Err(_) => {
                println!("{{\"event\":\"diagnostic_expired\"}}");
                break;
            }
            Ok(Err(e)) => eprintln!(
                "{{\"event\":\"request_refused\",\"reason\":{:?}}}",
                format!("{e:?}")
            ),
            Ok(Ok(_)) => return Err("INVARIANT : admission malgré grants vides".into()),
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows CNG requis");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_ttl() {
        for value in ["0", "301", "-1", "", "1.5"] {
            assert!(ttl(value).is_err());
        }
        assert_eq!(ttl("1"), Ok(1));
        assert_eq!(ttl("300"), Ok(300));
    }
    #[test]
    fn pins_are_fixed_and_distinct() {
        let a = kvp_transport_quic::server_identity::parse_sha256(SERVER_PIN).unwrap();
        let b = kvp_transport_quic::server_identity::parse_sha256(CLIENT_PIN).unwrap();
        let c = kvp_transport_quic::server_identity::parse_sha256(CA_PIN).unwrap();
        assert!(a != b && a != c && b != c);
    }
    #[cfg(windows)]
    #[test]
    fn windows_preflight_rejects_invalid_der() {
        for value in [vec![], vec![1, 2, 3]] {
            assert!(
                kvp_transport_quic::windows_chain::verify(&CertificateDer::from(value)).is_err()
            );
        }
    }
}
