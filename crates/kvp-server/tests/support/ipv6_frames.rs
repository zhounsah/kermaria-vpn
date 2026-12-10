use std::net::Ipv6Addr;

pub(super) fn ipv6_frame(
    source_mac: [u8; 6],
    destination_mac: [u8; 6],
    source: &str,
    destination: &str,
    next_header: u8,
    mut body: Vec<u8>,
) -> Vec<u8> {
    let source = source.parse::<Ipv6Addr>().unwrap().octets();
    let destination = destination.parse::<Ipv6Addr>().unwrap().octets();
    let checksum_offset = match next_header {
        17 => 6,
        58 => 2,
        _ => panic!("fixture protocol"),
    };
    let length = body.len();
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.extend_from_slice(&(length as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, next_header]);
    pseudo.extend_from_slice(&body);
    let mut sum = pseudo.chunks(2).fold(0u32, |acc, pair| {
        acc + u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
    });
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    body[checksum_offset..checksum_offset + 2]
        .copy_from_slice(&if checksum == 0 { 0xffff } else { checksum }.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 40 + length);
    frame.extend_from_slice(&destination_mac);
    frame.extend_from_slice(&source_mac);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0, 0, 0]);
    frame.extend_from_slice(&(length as u16).to_be_bytes());
    frame.extend_from_slice(&[next_header, if next_header == 58 { 255 } else { 64 }]);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&body);
    frame.resize(frame.len().max(60), 0);
    frame
}

pub(super) fn neighbor_solicitation() -> Vec<u8> {
    let mut message = vec![0; 24];
    message[0] = 135;
    message[8..].copy_from_slice(&"fe80::2".parse::<Ipv6Addr>().unwrap().octets());
    message
}

pub(super) fn router_advertisement() -> Vec<u8> {
    let mut message = vec![0; 16];
    message[0] = 134;
    message[4] = 64;
    message
}

pub(super) fn dhcpv6(source_port: u16, destination_port: u16, message: u8) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend_from_slice(&source_port.to_be_bytes());
    datagram.extend_from_slice(&destination_port.to_be_bytes());
    datagram.extend_from_slice(&12u16.to_be_bytes());
    datagram.extend_from_slice(&[0, 0, message, 0, 0, 1]);
    datagram
}
