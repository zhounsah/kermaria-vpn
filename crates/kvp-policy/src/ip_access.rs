//! Signed per-hub IP access rules. An absent or empty hub rule set leaves the
//! historical Ethernet policy unchanged; a configured hub is default-deny.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IpAccessRule {
    pub hub_id: String,
    pub action: Action,
    pub protocol: Protocol,
    pub source: String,
    pub destination: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "non_null"
    )]
    pub port: Option<u16>,
}

pub(crate) fn non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Any,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Clone, Copy)]
struct Network {
    addr: IpAddr,
    prefix: u8,
}

impl Network {
    fn parse(value: &str) -> Option<Self> {
        let (ip, prefix) = value.split_once('/')?;
        if prefix.is_empty()
            || !prefix.bytes().all(|b| b.is_ascii_digit())
            || (prefix.len() > 1 && prefix.starts_with('0'))
        {
            return None;
        }
        let addr: IpAddr = ip.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        let network = Self { addr, prefix };
        match addr {
            IpAddr::V4(v) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                if u32::from(v) & !mask != 0 {
                    return None;
                }
            }
            IpAddr::V6(v) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                if u128::from(v) & !mask != 0 {
                    return None;
                }
            }
            _ => return None,
        }
        Some(network)
    }
    fn contains(self, other: IpAddr) -> bool {
        match (self.addr, other) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.prefix)
                };
                u32::from(a) & mask == u32::from(b) & mask
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.prefix)
                };
                u128::from(a) & mask == u128::from(b) & mask
            }
            _ => false,
        }
    }
}

impl IpAccessRule {
    pub(crate) fn valid(&self) -> bool {
        let (Some(src), Some(dst)) = (
            Network::parse(&self.source),
            Network::parse(&self.destination),
        ) else {
            return false;
        };
        std::mem::discriminant(&src.addr) == std::mem::discriminant(&dst.addr)
            && self.port.is_none_or(|port| {
                port != 0 && matches!(self.protocol, Protocol::Tcp | Protocol::Udp)
            })
    }
}

struct Packet {
    source: IpAddr,
    destination: IpAddr,
    protocol: Protocol,
    port: Option<u16>,
}

fn valid_ipv4_checksum(header: &[u8]) -> bool {
    let mut sum = header.chunks_exact(2).fold(0u32, |sum, pair| {
        sum + u32::from(u16::from_be_bytes([pair[0], pair[1]]))
    });
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

// Reject all fragments and IPv6 extension chains until they can be parsed
// safely; do not let a broad `any` rule authorize an unknown IP protocol.
fn packet(ether_type: u16, bytes: &[u8]) -> Option<Packet> {
    let (source, destination, protocol, payload) = match ether_type {
        0x0800 => {
            if bytes.len() < 20 || bytes[0] >> 4 != 4 {
                return None;
            }
            let header = usize::from(bytes[0] & 15) * 4;
            let total = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
            // IP options may alter routing; reject them until their semantics
            // can be evaluated, rather than authorize an ambiguous destination.
            if header != 20
                || total < header
                || total > bytes.len()
                || fragment & 0xbfff != 0
                || !valid_ipv4_checksum(&bytes[..header])
            {
                return None;
            }
            (
                IpAddr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?),
                bytes[9],
                &bytes[header..total],
            )
        }
        0x86dd => {
            if bytes.len() < 40 || bytes[0] >> 4 != 6 {
                return None;
            }
            let total = 40 + usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
            if total > bytes.len() {
                return None;
            }
            (
                IpAddr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?),
                IpAddr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?),
                bytes[6],
                &bytes[40..total],
            )
        }
        _ => return None,
    };
    let (protocol, port) = match protocol {
        6 => {
            if payload.len() < 20
                || usize::from(payload[12] >> 4) * 4 < 20
                || usize::from(payload[12] >> 4) * 4 > payload.len()
            {
                return None;
            }
            (
                Protocol::Tcp,
                Some(u16::from_be_bytes([payload[2], payload[3]])),
            )
        }
        17 => {
            if payload.len() < 8 {
                return None;
            }
            let len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
            if len < 8 || len != payload.len() {
                return None;
            }
            (
                Protocol::Udp,
                Some(u16::from_be_bytes([payload[2], payload[3]])),
            )
        }
        1 if ether_type == 0x0800 && payload.len() >= 8 => (Protocol::Icmp, None),
        58 if ether_type == 0x86dd && payload.len() >= 8 => (Protocol::Icmp, None),
        _ => return None,
    };
    Some(Packet {
        source,
        destination,
        protocol,
        port,
    })
}

/// `ether_type` and `payload` must come from the already parsed Ethernet frame.
pub fn permits(rules: Option<&[IpAccessRule]>, hub: &str, ether_type: u16, payload: &[u8]) -> bool {
    let Some(rules) = rules else { return true };
    if !rules.iter().any(|r| r.hub_id == hub) || !matches!(ether_type, 0x0800 | 0x86dd) {
        return true;
    }
    let Some(packet) = packet(ether_type, payload) else {
        return false;
    };
    let mut allow = false;
    for rule in rules.iter().filter(|r| r.hub_id == hub) {
        let (Some(src), Some(dst)) = (
            Network::parse(&rule.source),
            Network::parse(&rule.destination),
        ) else {
            return false;
        };
        if src.contains(packet.source)
            && dst.contains(packet.destination)
            && (rule.protocol == Protocol::Any || rule.protocol == packet.protocol)
            && rule.port.is_none_or(|port| Some(port) == packet.port)
        {
            if rule.action == Action::Deny {
                return false;
            }
            allow = true;
        }
    }
    allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        source: &str,
        destination: &str,
        action: Action,
        protocol: Protocol,
        port: Option<u16>,
    ) -> IpAccessRule {
        IpAccessRule {
            hub_id: "hub".into(),
            action,
            protocol,
            source: source.into(),
            destination: destination.into(),
            port,
        }
    }
    fn fix_checksum(p: &mut [u8]) {
        p[10..12].fill(0);
        let mut sum = p[..20]
            .chunks_exact(2)
            .fold(0u32, |s, b| s + u32::from(u16::from_be_bytes([b[0], b[1]])));
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }
    fn udp4() -> Vec<u8> {
        let mut p = vec![0; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 1, 0, 2]);
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        fix_checksum(&mut p);
        p
    }
    #[test]
    fn denies_override_allow_and_malformed_packets_never_match_any() {
        let allow = rule(
            "10.0.0.0/8",
            "10.1.0.0/16",
            Action::Allow,
            Protocol::Any,
            None,
        );
        let deny = rule(
            "10.0.0.0/8",
            "10.1.0.2/32",
            Action::Deny,
            Protocol::Udp,
            Some(53),
        );
        let p = udp4();
        assert!(permits(Some(&[allow.clone()]), "hub", 0x0800, &p));
        assert!(!permits(
            Some(&[allow.clone(), deny.clone()]),
            "hub",
            0x0800,
            &p
        ));
        assert!(!permits(Some(&[deny, allow.clone()]), "hub", 0x0800, &p));
        assert!(permits(Some(&[allow.clone()]), "another-hub", 0x0800, &[]));
        assert!(permits(Some(&[allow.clone()]), "hub", 0x0806, &[]));
        for change in [0, 1, 2, 3, 4] {
            let mut bad = p.clone();
            match change {
                0 => bad[6] = 0x20,
                1 => bad[7] = 1,
                2 => bad[9] = 99,
                3 => bad[24..26].copy_from_slice(&100u16.to_be_bytes()),
                _ => bad[2..4].copy_from_slice(&100u16.to_be_bytes()),
            }
            fix_checksum(&mut bad);
            assert!(!permits(Some(&[allow.clone()]), "hub", 0x0800, &bad));
        }
    }
    #[test]
    fn validates_networks_ports_and_ipv6() {
        assert!(rule(
            "0.0.0.0/0",
            "10.0.0.0/8",
            Action::Allow,
            Protocol::Tcp,
            Some(443)
        )
        .valid());
        for (s, d, protocol, port) in [
            ("10.1.0.1/8", "10.0.0.0/8", Protocol::Any, None),
            ("10.0.0.0/33", "10.0.0.0/8", Protocol::Any, None),
            ("10.0.0.0/8", "2001:db8::/32", Protocol::Any, None),
            ("10.0.0.0/8", "10.0.0.0/8", Protocol::Icmp, Some(53)),
            ("10.0.0.0/8", "10.0.0.0/8", Protocol::Udp, Some(0)),
        ] {
            assert!(!rule(s, d, Action::Allow, protocol, port).valid());
        }
        let allow = rule(
            "2001:db8::/32",
            "2001:db8:1::/48",
            Action::Allow,
            Protocol::Icmp,
            None,
        );
        assert!(allow.valid());
        let mut p = vec![0; 48];
        p[0] = 0x60;
        p[5] = 8;
        p[6] = 58;
        p[8..24].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        p[24..40].copy_from_slice(
            &"2001:db8:1::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        assert!(permits(Some(&[allow.clone()]), "hub", 0x86dd, &p));
        p[6] = 44;
        assert!(!permits(Some(&[allow]), "hub", 0x86dd, &p));
    }
}
