//! Client TAP expérimental ; ne configure ni adresse, ni route, ni bridge.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("LAB_ONLY : ce client nécessite Linux et /dev/net/tun");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!(
            "{{\"event\":\"tap_client_failed\",\"mode\":\"LAB_ONLY\",\"reason\":{:?}}}",
            error.to_string()
        );
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    use kvp_tap_linux::{normalize_frame, TapProvider};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 9 {
        return Err("Usage : kvp-tap-linux NOM_TAP ADRESSE NOM_SERVEUR CA_DER CERT_CLIENT_DER CLE_PKCS8_DER ORGANISATION HUB".into());
    }
    kvp_tap_linux::validate_name(&args[1])?;
    let server_addr = args[2].parse()?;
    let ca = CertificateDer::from(std::fs::read(&args[4])?);
    let chain = vec![CertificateDer::from(std::fs::read(&args[5])?)];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(std::fs::read(&args[6])?));
    let fallback = match std::env::var("KVPN_LAB_TRANSPORT_FALLBACK") {
        Ok(x) if x == "LAB_ONLY" => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => return Err("LAB_ONLY : activation fallback invalide".into()),
    };
    let local_value = std::env::var("KVPN_LAB_LOCAL_IP").ok();
    let tcp_local = local_value
        .as_deref()
        .unwrap_or("127.0.0.1")
        .parse::<std::net::IpAddr>()?;
    let tls_ca = ca.clone();
    let tls_chain = chain.clone();
    let tls_key = key.clone_key();
    let connected = if let Some(value) = local_value {
        let local_ip: std::net::IpAddr = value.parse()?;
        kvp_transport_quic::connect_isolated_lab(
            kvp_transport_quic::IsolatedLabAddresses {
                local: std::net::SocketAddr::new(local_ip, 0),
                server: server_addr,
            },
            &args[3],
            ca,
            chain,
            key,
            &args[7],
            &args[8],
        )
        .await
    } else {
        kvp_transport_quic::connect(server_addr, &args[3], ca, chain, key, &args[7], &args[8]).await
    };
    let mut session = match connected {
        Ok(quic) => kvp_transport_quic::transport::Session::quic(quic),
        Err(kvp_transport_quic::Error::Connectivity) if fallback => {
            eprintln!(
                "{}",
                serde_json::json!({"event":"transport_fallback","mode":"LAB_ONLY","reason":"connectivity","from":"quic_udp","to":"tls_tcp"})
            );
            kvp_transport_quic::tls_tcp::connect(
                std::net::SocketAddr::new(tcp_local, 0),
                server_addr,
                &args[3],
                tls_ca,
                tls_chain,
                tls_key,
                &args[7],
                &args[8],
            )
            .await?
        }
        Err(error) => return Err(error.into()),
    };
    session.await_admission().await?;
    eprintln!(
        "{}",
        serde_json::json!({"event":"transport_connected","mode":"LAB_ONLY","transport":session.kind().as_str()})
    );
    let tap = TapProvider::create(&args[1])?;
    eprintln!(
        "{{\"event\":\"tap_open\",\"mode\":\"LAB_ONLY\",\"interface\":{:?}}}",
        args[1]
    );
    let (mut sender, mut receiver) = session.split();
    let from_tap = async {
        loop {
            let mut frame = tap.read_frame().await?;
            if normalize_frame(&mut frame).is_err() {
                eprintln!("{{\"event\":\"tap_frame_refused\",\"mode\":\"LAB_ONLY\"}}");
                continue;
            }
            sender
                .send_frame(&frame)
                .await
                .map_err(std::io::Error::other)?;
        }
        #[allow(unreachable_code)]
        Ok::<(), std::io::Error>(())
    };
    let to_tap = async {
        loop {
            let frame = receiver
                .receive_frame()
                .await
                .map_err(std::io::Error::other)?;
            if !(14..=1514).contains(&frame.len()) {
                eprintln!("{{\"event\":\"transport_frame_refused\",\"mode\":\"LAB_ONLY\"}}");
                continue;
            }
            tap.write_frame(&frame).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), std::io::Error>(())
    };
    tokio::select! { result = from_tap => result?, result = to_tap => result? }
    Ok(())
}
