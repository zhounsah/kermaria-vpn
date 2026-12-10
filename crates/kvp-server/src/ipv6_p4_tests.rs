use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[path = "../tests/support/ipv6_frames.rs"]
mod ipv6_frames;
use ipv6_frames::{dhcpv6, ipv6_frame, neighbor_solicitation, router_advertisement};

fn tag_vlan7(mut frame: Vec<u8>) -> Vec<u8> {
    frame.splice(12..12, [0x81, 0, 0, 7]);
    frame
}

#[test]
fn ipv6_p4_signed_bridge_and_opt_in_guards() {
    const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const LAN: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const ALL_NODES: [u8; 6] = [0x33, 0x33, 0, 0, 0, 1];
    const SOLICITED_NODE: [u8; 6] = [0x33, 0x33, 0xff, 0, 0, 2];
    const ALL_DHCP: [u8; 6] = [0x33, 0x33, 0, 1, 0, 2];

    let signer = Ed25519KeyPair::from_seed_unchecked(&[57; 32]).unwrap();
    let doc = serde_json::to_vec(&serde_json::json!({
        "version":2, "lab_only":false, "organization_id":"org", "revision":1,
        "issued_at":10, "expires_at":100, "max_sessions":2, "queue_capacity":8,
        "revoked_subjects":[], "bindings":[{"certificate_der":[1], "organization_id":"org",
            "hub_id":"hub", "port_id":1, "vlan_id":7, "source_mac":CLIENT}], "rules":[],
        "ethernet_segments":[{"hub_id":"hub","vlan_id":7,"bridge":{
            "port_id":9,"interface_id":"b9612b15-de1c-47b3-9334-fdf681f7e2d0",
            "trunk":{"allowed_vlans":[7],"native_vlan":null}}}],
        "ip_access_rules":[
            {"hub_id":"hub","action":"allow","protocol":"icmp","source":"fe80::/10","destination":"ff02::/16"},
            {"hub_id":"hub","action":"allow","protocol":"udp","source":"fe80::/10","destination":"ff02::/16","port":547},
            {"hub_id":"hub","action":"allow","protocol":"udp","source":"fe80::/10","destination":"fe80::/10","port":546}
        ]
    })).unwrap();
    let verified = VerifiedPolicy::verify_active_candidate_readonly(
        &doc,
        signer.sign(&doc).as_ref(),
        signer.public_key().as_ref(),
        "org",
        20,
        |_| Ok(()),
    )
    .unwrap();
    let server = Server::new_commercial(verified).unwrap();
    let mut state = server.state.lock().unwrap();
    let (client_tx, mut client_rx) = mpsc::channel(8);
    let client = ("org".into(), "hub".into(), 1);
    state.sessions.insert(
        client.clone(),
        ActiveSession {
            sender: client_tx,
            generation: [1; 16],
            certificate_sha256: None,
            identity: SessionIdentity::CommercialCertificate {
                layer: 2,
                local_account_id: None,
            },
            admitted: true,
            admission_expires_at: None,
            closer: None,
            transport: "tls_tcp",
            listener_id: "fixture".into(),
        },
    );
    let (bridge_tx, mut bridge_rx) = mpsc::channel(8);
    let bridge = ("org".into(), "hub".into(), 9);
    state.bridge_senders.insert(bridge.clone(), bridge_tx);

    let nd = ipv6_frame(
        CLIENT,
        SOLICITED_NODE,
        "fe80::1",
        "ff02::1:ff00:2",
        58,
        neighbor_solicitation(),
    );
    let solicit = ipv6_frame(
        CLIENT,
        ALL_DHCP,
        "fe80::1",
        "ff02::1:2",
        17,
        dhcpv6(546, 547, 1),
    );
    let lan_ra = ipv6_frame(
        LAN,
        ALL_NODES,
        "fe80::2",
        "ff02::1",
        58,
        router_advertisement(),
    );
    let lan_reply = ipv6_frame(LAN, CLIENT, "fe80::2", "fe80::1", 17, dhcpv6(547, 546, 7));

    for (time, frame) in [(1, nd.clone()), (2, solicit.clone())] {
        dispatch_frame(
            &mut state,
            AuditMode::Commercial,
            "org",
            "hub",
            1,
            [1; 16],
            frame.clone(),
            time,
            "tls_tcp",
        );
        let queued = bridge_rx.try_recv().unwrap();
        assert_eq!(queued.bytes, tag_vlan7(frame));
        assert!(queued.source_is_admitted(&state, &bridge));
    }
    for (time, frame) in [(3, lan_ra.clone()), (4, lan_reply.clone())] {
        dispatch_frame(
            &mut state,
            AuditMode::Commercial,
            "org",
            "hub",
            9,
            [0; 16],
            tag_vlan7(frame.clone()),
            time,
            "physical_ethernet",
        );
        assert_eq!(client_rx.try_recv().unwrap(), frame);
    }
    let other_source = ipv6_frame(
        LAN,
        ALL_NODES,
        "2001:db8::2",
        "ff02::1",
        58,
        router_advertisement(),
    );
    dispatch_frame(
        &mut state,
        AuditMode::Commercial,
        "org",
        "hub",
        9,
        [0; 16],
        tag_vlan7(other_source),
        5,
        "physical_ethernet",
    );
    assert!(
        client_rx.try_recv().is_err(),
        "signed IPv6 ACL must cover bridge ingress"
    );

    // Explicit fixture-only guard on the client ingress. The signed commercial
    // bridge policy currently carries neither control bit.
    let hub = state.fabric.hub_mut("org", "org", "hub").unwrap();
    let mut guarded = hub.port(1).unwrap().clone();
    assert!(!guarded.block_dhcp_server && !guarded.block_router_advertisement);
    assert!(
        !hub.port(9).unwrap().block_dhcp_server && !hub.port(9).unwrap().block_router_advertisement
    );
    guarded.block_dhcp_server = true;
    guarded.block_router_advertisement = true;
    hub.detach_port(1).unwrap();
    hub.attach_port(1, guarded).unwrap();
    hub.reserve_mac(7, CLIENT, 1).unwrap();
    hub.allow(1, 9).unwrap();
    hub.allow(9, 1).unwrap();

    let endpoint_ra = ipv6_frame(
        CLIENT,
        ALL_NODES,
        "fe80::1",
        "ff02::1",
        58,
        router_advertisement(),
    );
    let endpoint_reply = ipv6_frame(CLIENT, LAN, "fe80::1", "fe80::2", 17, dhcpv6(547, 546, 7));
    for (time, frame) in [(6, endpoint_ra), (7, endpoint_reply)] {
        let dropped = state
            .fabric
            .hub("org", "org", "hub")
            .unwrap()
            .stats()
            .dropped;
        dispatch_frame(
            &mut state,
            AuditMode::Commercial,
            "org",
            "hub",
            1,
            [1; 16],
            frame,
            time,
            "tls_tcp",
        );
        assert!(bridge_rx.try_recv().is_err());
        assert_eq!(
            state
                .fabric
                .hub("org", "org", "hub")
                .unwrap()
                .stats()
                .dropped,
            dropped + 1
        );
    }
    for (time, frame) in [(8, nd), (9, solicit)] {
        dispatch_frame(
            &mut state,
            AuditMode::Commercial,
            "org",
            "hub",
            1,
            [1; 16],
            frame.clone(),
            time,
            "tls_tcp",
        );
        assert_eq!(bridge_rx.try_recv().unwrap().bytes, tag_vlan7(frame));
    }
    for (time, frame) in [(10, lan_ra), (11, lan_reply)] {
        dispatch_frame(
            &mut state,
            AuditMode::Commercial,
            "org",
            "hub",
            9,
            [0; 16],
            tag_vlan7(frame.clone()),
            time,
            "physical_ethernet",
        );
        assert_eq!(client_rx.try_recv().unwrap(), frame);
    }
    assert!(
        bridge_rx.try_recv().is_err(),
        "bridge-origin traffic must not loop back to Npcap"
    );

    let mut echo = vec![0; 1460];
    echo[0] = 128;
    let full_access = ipv6_frame(CLIENT, ALL_NODES, "fe80::1", "ff02::1", 58, echo.clone());
    assert_eq!(full_access.len(), 1514);
    dispatch_frame(
        &mut state,
        AuditMode::Commercial,
        "org",
        "hub",
        1,
        [1; 16],
        full_access.clone(),
        12,
        "tls_tcp",
    );
    let queued = bridge_rx.try_recv().unwrap();
    assert_eq!(queued.bytes, tag_vlan7(full_access));
    assert_eq!(queued.bytes.len(), 1518);
    assert!(queued.source_is_admitted(&state, &bridge));

    // At the dispatcher boundary the same full frame can enter from a signed
    // trunk. A separate capture fixture checks the current 1514-byte ceiling.
    let incoming = ipv6_frame(LAN, ALL_NODES, "fe80::2", "ff02::1", 58, echo);
    let full_trunk = tag_vlan7(incoming.clone());
    assert_eq!(full_trunk.len(), 1518);
    let mut foreign_vlan = full_trunk.clone();
    foreign_vlan[14..16].copy_from_slice(&8u16.to_be_bytes());
    dispatch_frame(
        &mut state,
        AuditMode::Commercial,
        "org",
        "hub",
        9,
        [0; 16],
        foreign_vlan,
        13,
        "physical_ethernet",
    );
    assert!(
        client_rx.try_recv().is_err(),
        "VLAN outside the signed trunk allowlist"
    );
    dispatch_frame(
        &mut state,
        AuditMode::Commercial,
        "org",
        "hub",
        9,
        [0; 16],
        incoming.clone(),
        14,
        "physical_ethernet",
    );
    assert!(
        client_rx.try_recv().is_err(),
        "no untagged ingress without a signed native VLAN"
    );
    dispatch_frame(
        &mut state,
        AuditMode::Commercial,
        "org",
        "hub",
        9,
        [0; 16],
        full_trunk,
        15,
        "physical_ethernet",
    );
    assert_eq!(client_rx.try_recv().unwrap(), incoming);
}
