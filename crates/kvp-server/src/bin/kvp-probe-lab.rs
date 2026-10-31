//! Client de test à commandes stdin/stdout ; aucune carte réseau n'est ouverte.
use kvp_transport_quic::connect;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{self, BufRead, Write};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("LAB_ONLY ERREUR {error}");
        std::process::exit(1);
    }
}
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 8 {
        return Err("Usage : kvp-probe-lab ADRESSE NOM_SERVEUR CA_DER CERT_CLIENT_DER CLE_PKCS8_DER ORGANISATION HUB".into());
    }
    let mut session = connect(
        a[1].parse()?,
        &a[2],
        CertificateDer::from(std::fs::read(&a[3])?),
        vec![CertificateDer::from(std::fs::read(&a[4])?)],
        PrivateKeyDer::from(PrivatePkcs8KeyDer::from(std::fs::read(&a[5])?)),
        &a[6],
        &a[7],
    )
    .await?;
    session.await_admission().await?;
    println!("LAB_ONLY CONNECTED");
    for line in io::stdin().lock().lines() {
        let line = line?;
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("SEND") => {
                let hex = parts.next().ok_or("trame absente")?;
                if hex.len() % 2 != 0
                    || hex.len() > 3044
                    || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("trame hexadécimale invalide".into());
                }
                let frame: Result<Vec<_>, _> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                    .collect();
                session.send_frame(&frame?).await?;
                println!("SENT");
            }
            Some("RECV") => {
                let frame = session.receive_frame().await?;
                let hex: String = frame.iter().map(|b| format!("{b:02x}")).collect();
                println!("FRAME {hex}");
            }
            Some("CLOSE") => {
                session.close_and_wait().await;
                println!("CLOSED");
                break;
            }
            _ => return Err("commande inconnue".into()),
        }
        io::stdout().flush()?;
    }
    Ok(())
}
