//! LAB_ONLY: local KVP2 interoperability peer; no adapter, routes, or production network.
use kvp_transport_quic::{accept, server_endpoint, Grant};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{
    env, fs,
    io::{self, Write},
    net::SocketAddr,
    time::Duration,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 5 {
        return Err("usage: interop_server ca.der server.der server-key.der client.der".into());
    }
    let cert = |path: &str| -> io::Result<CertificateDer<'static>> { Ok(fs::read(path)?.into()) };
    let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(fs::read(&args[3])?).into();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let addr: SocketAddr = "127.0.0.1:0".parse()?;
        let endpoint = server_endpoint(addr, vec![cert(&args[2])?], key, cert(&args[1])?)?;
        let grants = [Grant {
            certificate: cert(&args[4])?,
            organization_id: "lab-org".into(),
            hub_id: "lab".into(),
        }];
        println!("READY {}", endpoint.local_addr()?.port());
        io::stdout().flush()?;
        let (_, _, mut session) =
            tokio::time::timeout(Duration::from_secs(15), accept(&endpoint, &grants)).await??;
        session.send_admission(true).await?;
        let incoming = session.receive_frame().await?;
        if incoming != vec![0x42; 64] {
            return Err("trame cliente incorrecte".into());
        }
        session.send_frame(&[0x43; 64]).await?;
        let ack = session.receive_frame().await?;
        if ack != vec![0x44; 64] {
            return Err("acquittement incorrect".into());
        }
        println!("OK KVP2 mTLS deux admissions et trames 42/43/44");
        io::stdout().flush()?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(())
    })
}
