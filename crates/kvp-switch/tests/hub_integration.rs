use kvp_switch::{Hub, Limits, Port, PortKind};

fn frame(src: [u8; 6], dst: [u8; 6], ethertype: u16) -> Vec<u8> {
    let mut bytes = vec![0; 60];
    bytes[0..6].copy_from_slice(&dst);
    bytes[6..12].copy_from_slice(&src);
    bytes[12..14].copy_from_slice(&ethertype.to_be_bytes());
    bytes
}

#[test]
fn two_independent_hubs_have_separate_learning_and_acl() {
    let mut first = Hub::new(Limits::default());
    let mut second = Hub::new(Limits::default());
    for hub in [&mut first, &mut second] {
        for port in [1, 2] {
            hub.attach_port(port, Port::access(PortKind::Client, 5))
                .unwrap();
        }
    }
    first.allow(1, 2).unwrap();
    first.allow(2, 1).unwrap();
    let a = [2, 0, 0, 0, 0, 1];
    let b = [2, 0, 0, 0, 0, 2];
    let arp_request = frame(a, [255; 6], 0x0806);
    assert_eq!(first.forward(1, &arp_request, 1).unwrap()[0].port, 2);
    assert!(second.fdb().is_empty());
    assert!(second.forward(1, &arp_request, 1).unwrap().is_empty());
    let arp_reply = frame(b, a, 0x0806);
    assert_eq!(first.forward(2, &arp_reply, 2).unwrap()[0].port, 1);
    let ipv4_frame = frame(a, b, 0x0800);
    assert_eq!(first.forward(1, &ipv4_frame, 3).unwrap()[0].port, 2);
}
