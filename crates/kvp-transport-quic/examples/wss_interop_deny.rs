//! Local component probe: real WSS endpoint, no policy, grants or fabric.
use kvp_transport_quic::{server_identity, tls_tcp};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::{net::TcpListener, time::Duration};

fn take(input: &mut impl Read) -> Vec<u8> {
    let mut length = [0; 4];
    input.read_exact(&mut length).expect("fixture length");
    let length = u32::from_be_bytes(length) as usize;
    assert!((1..=524288).contains(&length), "fixture size");
    let mut value = vec![0; length];
    input.read_exact(&mut value).expect("fixture input");
    value
}

#[tokio::main]
async fn main() {
    let mut input = std::io::stdin().lock();
    let root = CertificateDer::from(take(&mut input));
    let certificate = CertificateDer::from(take(&mut input));
    let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(take(&mut input)).into();
    let base = CertificateRevocationListDer::from(take(&mut input));
    drop(input);
    let identity = server_identity::from_pkcs8(vec![certificate], key).expect("fixture identity");
    let reservation = TcpListener::bind("127.0.0.1:0").expect("loopback reservation");
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let endpoint = tls_tcp::Endpoint::bind_wss_certified_with_crls(
        address, identity, root, base, None, false,
    )
    .await
    .expect("loopback WSS endpoint");
    println!("{{\"ready\":true,\"port\":{},\"grants\":0,\"policyLoaded\":false}}", address.port());
    std::io::stdout().flush().unwrap();
    // Never add a test grant: successful data admission is deliberately impossible.
    match tokio::time::timeout(Duration::from_secs(8), endpoint.accept(&[], None)).await {
        Ok(Err(error)) => println!("{{\"admitted\":false,\"error\":\"{error:?}\"}}"),
        Err(_) => println!("{{\"admitted\":false,\"error\":\"ProbeTimeout\"}}"),
        Ok(Ok(_)) => panic!("zero-grant endpoint unexpectedly admitted a session"),
    }
}
