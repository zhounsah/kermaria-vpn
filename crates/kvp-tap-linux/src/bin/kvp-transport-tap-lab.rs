//! LAB_ONLY : banc TAP point à point pour comparer Streams et DATAGRAM entre VM.
//! Ne fournit ni admission du serveur Kermaria ni politique de sécurité produit.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("LAB_ONLY : Linux requis");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!(
            "{{\"event\":\"bench_failed\",\"mode\":\"LAB_ONLY\",\"reason\":{:?}}}",
            e.to_string()
        );
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    use kvp_tap_linux::{normalize_frame, TapProvider};
    use kvp_transport_quic::{
        accept_with_identity_isolated_lab, connect_isolated_lab, connect_isolated_lab_fixed_mtu,
        server_endpoint_isolated_lab, server_endpoint_isolated_lab_fixed_mtu, Grant,
        IsolatedLabAddresses, LabPathMtu,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::{
        net::{IpAddr, SocketAddr},
        time::Duration,
    };
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 10
        || !["server", "client"].contains(&a[1].as_str())
        || !["stream", "datagram"].contains(&a[2].as_str())
    {
        return Err("LAB_ONLY usage : bench server|client stream|datagram TAP local-ip:port peer-ip:port ca.der cert.der key.der cert-client-autorise.der".into());
    }
    let local: SocketAddr = a[4].parse()?;
    let remote: SocketAddr = a[5].parse()?;
    if !kvp_transport_quic::is_isolated_lab_ip(local.ip())
        || !kvp_transport_quic::is_isolated_lab_ip(remote.ip())
    {
        return Err("adresses hors réseau LAB_ONLY".into());
    }
    let ca = CertificateDer::from(std::fs::read(&a[6])?);
    let cert = CertificateDer::from(std::fs::read(&a[7])?);
    let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(std::fs::read(&a[8])?).into();
    let path_mtu = match std::env::var("KVP_LAB_PATH_MTU") {
        Ok(value) => {
            let mtu = value.parse::<u16>()?;
            let valid = LabPathMtu::new(mtu)?;
            eprintln!("{{\"event\":\"fixed_path_mtu\",\"mode\":\"LAB_ONLY\",\"declared_ip_mtu\":{},\"quinn_udp_payload_ceiling\":{},\"pmtud\":false}}", mtu, mtu - 48);
            Some(valid)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => return Err(e.into()),
    };
    let endpoint;
    let session = if a[1] == "server" {
        let client = CertificateDer::from(std::fs::read(&a[9])?);
        endpoint = Some(if let Some(mtu) = path_mtu {
            server_endpoint_isolated_lab_fixed_mtu(local, vec![cert], key, ca, mtu)?
        } else {
            server_endpoint_isolated_lab(local, vec![cert], key, ca)?
        });
        let grant = [Grant {
            certificate: client,
            organization_id: "bench-org".into(),
            hub_id: "bench-hub".into(),
        }];
        let peer: IpAddr = remote.ip();
        accept_with_identity_isolated_lab(endpoint.as_ref().unwrap(), &grant, &[peer])
            .await?
            .session
    } else {
        endpoint = None;
        let addresses = IsolatedLabAddresses {
            local,
            server: remote,
        };
        if let Some(mtu) = path_mtu {
            connect_isolated_lab_fixed_mtu(
                addresses,
                "localhost",
                ca,
                vec![cert],
                key,
                "bench-org",
                "bench-hub",
                mtu,
            )
            .await?
        } else {
            connect_isolated_lab(
                addresses,
                "localhost",
                ca,
                vec![cert],
                key,
                "bench-org",
                "bench-hub",
            )
            .await?
        }
    };
    let _keep_endpoint = endpoint;
    let tap = TapProvider::create(&a[3])?;
    eprintln!(
        "{{\"event\":\"tap_open\",\"mode\":\"LAB_ONLY\",\"transport\":{:?},\"interface\":{:?}}}",
        a[2], a[3]
    );
    if a[2] == "stream" {
        let (mut sender, mut receiver) = session.split();
        let send = async {
            loop {
                let mut f = tap.read_frame().await?;
                if normalize_frame(&mut f).is_ok() {
                    sender.send_frame(&f).await.map_err(std::io::Error::other)?;
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        };
        let receive = async {
            loop {
                let f = receiver
                    .receive_frame()
                    .await
                    .map_err(std::io::Error::other)?;
                if (14..=1514).contains(&f.len()) {
                    tap.write_frame(&f).await?;
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        };
        tokio::select! { r = send => r?, r = receive => r? }
    } else {
        let mut d = session.into_datagram_lab().await?;
        let mut diagnostics = tokio::time::interval(Duration::from_secs(2));
        loop {
            tokio::select! {
                _ = diagnostics.tick() => eprintln!("{}", d.diagnostics()),
                r = tap.read_frame() => {
                    let mut f = r?;
                    if normalize_frame(&mut f).is_ok() { d.send_frame(&f)?; }
                }
                r = d.receive_frame(Duration::from_secs(60)) => {
                    match r {
                        Ok(f) if (14..=1514).contains(&f.len()) => tap.write_frame(&f).await?,
                        Ok(_) => (),
                        Err(kvp_transport_quic::Error::Timeout) => (),
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        }
    }
    Ok(())
}
