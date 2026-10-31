//! Démonstrateur interprocessus LAB_ONLY, certificats fournis par l'appelant.
use kvp_transport_quic::{accept, connect, server_endpoint, Grant};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    env, fs,
    io::{self, Write},
    net::SocketAddr,
};

fn cert(path: &str) -> Result<CertificateDer<'static>, Box<dyn std::error::Error>> {
    Ok(CertificateDer::from(fs::read(path)?))
}
fn key(path: &str) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    Ok(PrivatePkcs8KeyDer::from(fs::read(path)?).into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 7 {
        return Err("usage LAB_ONLY : kvp-quic-lab server|client adresse ca.der certificat.der cle-pkcs8.der certificat-client-autorise.der|ignored".into());
    }
    let addr: SocketAddr = args[2].parse()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        match args[1].as_str() {
            "server" => {
                let endpoint =
                    server_endpoint(addr, vec![cert(&args[4])?], key(&args[5])?, cert(&args[3])?)?;
                let grants = [Grant {
                    certificate: cert(&args[6])?,
                    organization_id: "lab-org".into(),
                    hub_id: "lab".into(),
                }];
                println!("{}", endpoint.local_addr()?);
                io::stdout().flush()?;
                let (_, _, mut session) = accept(&endpoint, &grants).await?;
                if session.receive_frame().await? != vec![0x42; 64] {
                    return Err("trame inattendue".into());
                }
                session.send_frame(&[0x43; 64]).await?;
                // Let QUIC acknowledge the response before dropping the endpoint.
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                Ok(())
            }
            "client" => {
                let mut session = connect(
                    addr,
                    "localhost",
                    cert(&args[3])?,
                    vec![cert(&args[4])?],
                    key(&args[5])?,
                    "lab-org",
                    "lab",
                )
                .await?;
                session.send_frame(&[0x42; 64]).await?;
                if session.receive_frame().await? != vec![0x43; 64] {
                    return Err("trame inattendue".into());
                }
                println!("échange LAB_ONLY réussi");
                Ok(())
            }
            _ => Err("rôle inconnu".into()),
        }
    })
}
