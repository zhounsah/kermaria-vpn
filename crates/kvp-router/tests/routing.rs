use std::net::Ipv4Addr;

use kvp_router::{Error, Interface, Ipv4Prefix, PermitRule, Route, Router};
use kvp_switch::{Fabric, FabricError, Hub, Limits, Port, PortKind};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}
fn net(c: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(ip(192, 0, c, 0), 24).unwrap()
}
fn interface(id: &str, hub: &str, c: u8, mac: u8, mtu: u16) -> Interface {
    Interface {
        id: id.into(),
        hub_id: hub.into(),
        address: ip(192, 0, c, 1),
        subnet: net(c),
        mac: [2, 0, 0, 0, 0, mac],
        mtu,
    }
}
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn frame(src: Ipv4Addr, dst: Ipv4Addr, ttl: u8, payload_len: usize) -> Vec<u8> {
    let mut out = vec![0; (14 + 20 + payload_len).max(60)];
    out[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    out[6..12].copy_from_slice(&[2, 0, 0, 0, 1, 1]);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    out[14] = 0x45;
    out[16..18].copy_from_slice(&((20 + payload_len) as u16).to_be_bytes());
    out[22] = ttl;
    out[23] = 1; // ICMP is forwarded as IP payload, not executed.
    out[26..30].copy_from_slice(&src.octets());
    out[30..34].copy_from_slice(&dst.octets());
    if payload_len >= 8 {
        out[34] = 8; // ICMP echo request; routing does not execute the protocol.
        out[38..40].copy_from_slice(&0x1234u16.to_be_bytes());
        let sum = checksum(&out[34..34 + payload_len]);
        out[36..38].copy_from_slice(&sum.to_be_bytes());
    }
    let sum = checksum(&out[14..34]);
    out[24..26].copy_from_slice(&sum.to_be_bytes());
    out
}
fn fixture(mtu: u16, permit: bool) -> Router {
    let mut router = Router::new("org-a").unwrap();
    router
        .add_interface(interface("in", "hub-a", 2, 1, 1500))
        .unwrap();
    router
        .add_interface(interface("out", "hub-b", 3, 2, mtu))
        .unwrap();
    router
        .add_route(Route {
            destination: net(3),
            interface_id: "out".into(),
            gateway: None,
        })
        .unwrap();
    if permit {
        router
            .allow(PermitRule {
                ingress_interface: "in".into(),
                egress_interface: "out".into(),
                source: net(2),
                destination: net(3),
            })
            .unwrap();
    }
    router
}

#[test]
fn two_hubs_route_ipv4_only_with_explicit_acl() {
    let mut first = Hub::new(Limits::default());
    let mut second = Hub::new(Limits::default());
    for hub in [&mut first, &mut second] {
        hub.attach_port(1, Port::access(PortKind::Client, 10))
            .unwrap();
        hub.attach_port(2, Port::access(PortKind::Router, 10))
            .unwrap();
        hub.allow(1, 2).unwrap();
        hub.allow(2, 1).unwrap();
    }
    let original = frame(ip(192, 0, 2, 9), ip(192, 0, 3, 9), 64, 8);
    let ingress = first.forward(1, &original, 1).unwrap();
    assert_eq!(ingress.len(), 1);
    let mut denied = fixture(1500, false);
    assert_eq!(
        denied.forward_ethernet("org-a", "hub-a", "in", &ingress[0].frame),
        Err(Error::AccessDenied)
    );
    let mut router = fixture(1500, true);
    let routed = router
        .forward_ethernet("org-a", "hub-a", "in", &ingress[0].frame)
        .unwrap();
    assert_eq!(routed.organization_id, "org-a");
    assert_eq!(routed.hub_id, "hub-b");
    assert_eq!(routed.next_hop, ip(192, 0, 3, 9));
    assert_eq!(routed.packet[8], 63);
    assert_eq!(checksum(&routed.packet[..20]), 0);
    assert_eq!(checksum(&routed.packet[20..]), 0);
    let outgoing = routed.ethernet_frame([2, 0, 0, 0, 3, 9]).unwrap();
    let deliveries = second.forward(2, &outgoing, 1).unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].port, 1);
    assert_eq!(
        &deliveries[0].frame[14..14 + routed.packet.len()],
        routed.packet
    );
    assert_eq!(router.counters().forwarded, 1);
    assert_eq!(
        router.events().last().unwrap().egress_interface.as_deref(),
        Some("out")
    );
}

#[test]
fn organization_hub_and_missing_route_fail_closed() {
    let mut router = fixture(1500, true);
    let bytes = frame(ip(192, 0, 2, 9), ip(192, 0, 3, 9), 64, 8);
    assert_eq!(
        router.forward_ethernet("org-b", "hub-a", "in", &bytes),
        Err(Error::OrganizationDenied)
    );
    assert_eq!(
        router.forward_ethernet("org-a", "hub-other", "in", &bytes),
        Err(Error::HubMismatch)
    );
    let other = frame(ip(192, 0, 2, 9), ip(192, 0, 4, 9), 64, 8);
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &other),
        Err(Error::NoRoute)
    );
    assert_eq!(router.counters().dropped, 3);
    assert_eq!(router.counters().forwarded, 0);
}

#[test]
fn validates_checksum_ttl_fragments_lengths_and_mtu() {
    let mut router = fixture(68, true);
    let src = ip(192, 0, 2, 9);
    let dst = ip(192, 0, 3, 9);
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &frame(src, dst, 1, 8)),
        Err(Error::TtlExpired)
    );
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &frame(src, dst, 64, 49)),
        Err(Error::MtuExceeded {
            mtu: 68,
            packet_len: 69
        })
    );
    let mut bad_checksum = frame(src, dst, 64, 8);
    bad_checksum[22] = 12;
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &bad_checksum),
        Err(Error::InvalidChecksum)
    );
    let mut fragment = frame(src, dst, 64, 8);
    fragment[20] = 0x20;
    fragment[24] = 0;
    fragment[25] = 0;
    let sum = checksum(&fragment[14..34]);
    fragment[24..26].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &fragment),
        Err(Error::UnsupportedFragment)
    );
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &fragment[..20]),
        Err(Error::InvalidEthernet)
    );
    let mut ipv6 = frame(src, dst, 64, 8);
    ipv6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    assert_eq!(
        router.forward_ethernet("org-a", "hub-a", "in", &ipv6),
        Err(Error::UnsupportedEtherType)
    );
}

#[test]
fn longest_prefix_and_gateway_are_explicit() {
    let mut router = fixture(1500, true);
    let all = Ipv4Prefix::new(ip(0, 0, 0, 0), 0).unwrap();
    router
        .add_route(Route {
            destination: all,
            interface_id: "out".into(),
            gateway: Some(ip(192, 0, 3, 254)),
        })
        .unwrap();
    router
        .allow(PermitRule {
            ingress_interface: "in".into(),
            egress_interface: "out".into(),
            source: net(2),
            destination: all,
        })
        .unwrap();
    let local = frame(ip(192, 0, 2, 9), ip(192, 0, 3, 9), 64, 8);
    assert_eq!(
        router
            .forward_ethernet("org-a", "hub-a", "in", &local)
            .unwrap()
            .next_hop,
        ip(192, 0, 3, 9)
    );
    let remote = frame(ip(192, 0, 2, 9), ip(198, 51, 100, 9), 64, 8);
    assert_eq!(
        router
            .forward_ethernet("org-a", "hub-a", "in", &remote)
            .unwrap()
            .next_hop,
        ip(192, 0, 3, 254)
    );
    assert_eq!(
        router.add_route(Route {
            destination: Ipv4Prefix::new(ip(203, 0, 113, 0), 24).unwrap(),
            interface_id: "out".into(),
            gateway: None
        }),
        Err(Error::InvalidGateway)
    );
    assert_eq!(
        Ipv4Prefix::new(ip(192, 0, 2, 1), 24),
        Err(Error::InvalidPrefix)
    );
}

#[test]
fn return_route_and_reverse_acl_are_required() {
    let mut router = fixture(1500, true);
    let mut reply = frame(ip(192, 0, 3, 9), ip(192, 0, 2, 9), 64, 8);
    reply[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    reply[34] = 0; // preconstructed echo reply; no stack is running here.
    reply[36..38].copy_from_slice(&[0, 0]);
    let sum = checksum(&reply[34..42]);
    reply[36..38].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(
        router.forward_ethernet("org-a", "hub-b", "out", &reply),
        Err(Error::NoRoute)
    );
    router
        .add_route(Route {
            destination: net(2),
            interface_id: "in".into(),
            gateway: None,
        })
        .unwrap();
    assert_eq!(
        router.forward_ethernet("org-a", "hub-b", "out", &reply),
        Err(Error::AccessDenied)
    );
    router
        .allow(PermitRule {
            ingress_interface: "out".into(),
            egress_interface: "in".into(),
            source: net(3),
            destination: net(2),
        })
        .unwrap();
    let routed = router
        .forward_ethernet("org-a", "hub-b", "out", &reply)
        .unwrap();
    assert_eq!(routed.hub_id, "hub-a");
    assert_eq!(routed.next_hop, ip(192, 0, 2, 9));
    assert_eq!(routed.packet[8], 63);
    assert_eq!(checksum(&routed.packet[..20]), 0);
}

#[test]
fn configuration_and_event_limits_are_enforced() {
    let mut router = fixture(1500, true);
    assert_eq!(
        router.add_interface(interface("in", "other", 4, 3, 1500)),
        Err(Error::DuplicateInterface)
    );
    assert_eq!(
        router.add_interface(interface("bad", "hub", 4, 3, 67)),
        Err(Error::InvalidInterface)
    );
    let bytes = frame(ip(192, 0, 2, 9), ip(192, 0, 3, 9), 64, 8);
    for _ in 0..300 {
        assert_eq!(
            router.forward_ethernet("org-b", "hub-a", "in", &bytes),
            Err(Error::OrganizationDenied)
        );
    }
    assert_eq!(router.events().count(), 256);
    assert_eq!(router.counters().dropped, 300);
}

#[test]
fn routed_frame_stays_in_authenticated_organization_fabric() {
    let mut fabric = Fabric::new(4);
    for org in ["org-a", "org-b"] {
        for hub in ["hub-a", "hub-b"] {
            fabric.create_hub(org, org, hub, Limits::default()).unwrap();
            let hub = fabric.hub_mut(org, org, hub).unwrap();
            hub.attach_port(1, Port::access(PortKind::Client, 10))
                .unwrap();
            hub.attach_port(2, Port::access(PortKind::Router, 10))
                .unwrap();
            hub.allow(1, 2).unwrap();
            hub.allow(2, 1).unwrap();
        }
    }
    let mut router = fixture(1500, true);
    let packet = frame(ip(192, 0, 2, 9), ip(192, 0, 3, 9), 64, 8);
    let incoming = fabric
        .hub_mut("org-a", "org-a", "hub-a")
        .unwrap()
        .forward(1, &packet, 1)
        .unwrap();
    let routed = router
        .forward_ethernet("org-a", "hub-a", "in", &incoming[0].frame)
        .unwrap();
    let outgoing = routed.ethernet_frame([2, 0, 0, 0, 3, 9]).unwrap();
    let delivered = fabric
        .hub_mut("org-a", &routed.organization_id, &routed.hub_id)
        .unwrap()
        .forward(2, &outgoing, 2)
        .unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].port, 1);
    assert!(matches!(
        fabric.hub_mut("org-a", "org-b", "hub-b"),
        Err(FabricError::OrganizationDenied)
    ));
    assert!(fabric
        .hub("org-b", "org-b", "hub-a")
        .unwrap()
        .fdb()
        .is_empty());
    assert!(fabric
        .hub("org-b", "org-b", "hub-b")
        .unwrap()
        .fdb()
        .is_empty());
}
