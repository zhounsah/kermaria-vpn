//! LAB_ONLY: an authenticated loopback session feeds one in-memory port.
use kvp_switch::{Fabric, FabricError, Limits, Port, PortKind};
use kvp_transport_quic::{accept, connect, server_endpoint, Grant};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn frame(src: [u8; 6], dst: [u8; 6], ether_type: u16) -> Vec<u8> {
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
    frame
}
fn key(der: Vec<u8>) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(der).into()
}

#[tokio::test]
async fn authenticated_ethernet_reaches_only_authorized_simulated_port() {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issue =
        |name: &str, usage: ExtendedKeyUsagePurpose| -> (CertificateDer<'static>, Vec<u8>) {
            let kp = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
            params.extended_key_usages = vec![usage];
            let cert = params.signed_by(&kp, &ca, &ca_key).unwrap();
            (cert.der().clone(), kp.serialize_der())
        };
    let (server_cert, server_key) = issue("localhost", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = issue("client", ExtendedKeyUsagePurpose::ClientAuth);
    let root = ca.der().clone();
    let endpoint = server_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        vec![server_cert],
        key(server_key),
        root.clone(),
    )
    .unwrap();
    let address = endpoint.local_addr().unwrap();
    let grants = vec![Grant {
        certificate: client_cert.clone(),
        organization_id: "org-a".into(),
        hub_id: "lab".into(),
    }];
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let server = async {
        let (organization_id, hub_id, mut session) = accept(&endpoint, &grants).await.unwrap();
        assert_eq!(organization_id, "org-a");
        assert_eq!(hub_id, "lab");
        let mut fabric = Fabric::new(2);
        fabric
            .create_hub("org-a", "org-a", "lab", Limits::default())
            .unwrap();
        fabric
            .create_hub("org-b", "org-b", "lab", Limits::default())
            .unwrap();
        assert!(matches!(
            fabric.hub_mut(&organization_id, "org-b", &hub_id),
            Err(FabricError::OrganizationDenied)
        ));
        let hub = fabric
            .hub_mut(&organization_id, &organization_id, &hub_id)
            .unwrap();
        for id in [1, 2, 3] {
            hub.attach_port(id, Port::access(PortKind::Client, 10))
                .unwrap();
        }
        hub.allow(1, 2).unwrap();
        hub.allow(2, 1).unwrap();
        let incoming = session.receive_frame().await.unwrap();
        let delivery = hub.forward(1, &incoming, 1).unwrap();
        assert_eq!(delivery.len(), 1); // Port 3 is denied by the default ACL.
        assert_eq!(delivery[0].port, 2);
        let reply = frame(b, a, 0x0806);
        let output = hub.forward(2, &reply, 2).unwrap();
        assert_eq!(output.len(), 1);
        assert_eq!(output[0].port, 1);
        session.send_frame(&output[0].frame).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let client = async {
        let mut session = connect(
            address,
            "localhost",
            root,
            vec![client_cert],
            key(client_key),
            "org-a",
            "lab",
        )
        .await
        .unwrap();
        session
            .send_frame(&frame(a, [255; 6], 0x0806))
            .await
            .unwrap();
        assert_eq!(session.receive_frame().await.unwrap(), frame(b, a, 0x0806));
    };
    tokio::join!(server, client);
}
