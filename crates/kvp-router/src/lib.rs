//! LAB_ONLY: IPv4 forwarding in memory; this module never opens a network device.
//!
//! A `Router` is scoped to one already authenticated organization. Callers must
//! obtain that scope and the ingress hub from a trusted server-side binding.
//! Ethernet neighbor discovery and emission are intentionally external.
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv4Addr;

const MAX_INTERFACES: usize = 128;
const MAX_ROUTES: usize = 1024;
const MAX_RULES: usize = 1024;
const EVENT_CAPACITY: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Prefix {
    network: u32,
    length: u8,
}

impl Ipv4Prefix {
    pub fn new(network: Ipv4Addr, length: u8) -> Result<Self, Error> {
        if length > 32 {
            return Err(Error::InvalidPrefix);
        }
        let value = u32::from(network);
        let mask = prefix_mask(length);
        if value & mask != value {
            return Err(Error::InvalidPrefix);
        }
        Ok(Self {
            network: value,
            length,
        })
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & prefix_mask(self.length) == self.network
    }
}

fn prefix_mask(length: u8) -> u32 {
    if length == 0 {
        0
    } else {
        u32::MAX << (32 - length)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidIdentifier,
    InvalidPrefix,
    InvalidInterface,
    DuplicateInterface,
    UnknownInterface,
    InterfaceLimit,
    RouteLimit,
    RuleLimit,
    DuplicateRoute,
    InvalidGateway,
    OrganizationDenied,
    HubMismatch,
    InvalidEthernet,
    UnsupportedEtherType,
    WrongDestinationMac,
    InvalidIpv4,
    InvalidChecksum,
    UnsupportedIpv4Options,
    UnsupportedFragment,
    InvalidAddress,
    TtlExpired,
    NoRoute,
    SameInterface,
    LocalDeliveryUnsupported,
    AccessDenied,
    MtuExceeded { mtu: u16, packet_len: usize },
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_unicast(address: Ipv4Addr) -> bool {
    let [a, _, _, _] = address.octets();
    a != 0 && a != 127 && a < 224 && address != Ipv4Addr::BROADCAST
}

fn valid_mac(mac: [u8; 6]) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}

fn usable_on_link(address: Ipv4Addr, subnet: Ipv4Prefix) -> bool {
    if !valid_unicast(address) || !subnet.contains(address) {
        return false;
    }
    if subnet.length >= 31 {
        return true;
    }
    let host = u32::from(address) & !prefix_mask(subnet.length);
    host != 0 && host != !prefix_mask(subnet.length)
}

/// A logical router port connected to a hub. It is not an OS network adapter.
#[derive(Clone, Debug)]
pub struct Interface {
    pub id: String,
    pub hub_id: String,
    pub address: Ipv4Addr,
    pub subnet: Ipv4Prefix,
    pub mac: [u8; 6],
    pub mtu: u16,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub destination: Ipv4Prefix,
    pub interface_id: String,
    /// None means directly connected; otherwise the gateway must be on-link.
    pub gateway: Option<Ipv4Addr>,
}

/// A directional permit. There is no implicit allow when the list is empty.
#[derive(Clone, Debug)]
pub struct PermitRule {
    pub ingress_interface: String,
    pub egress_interface: String,
    pub source: Ipv4Prefix,
    pub destination: Ipv4Prefix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutedPacket {
    pub organization_id: String,
    pub hub_id: String,
    pub interface_id: String,
    pub source_mac: [u8; 6],
    pub next_hop: Ipv4Addr,
    /// Validated IPv4 packet with decremented TTL and recomputed checksum.
    pub packet: Vec<u8>,
}

impl RoutedPacket {
    /// Build an untagged frame after the caller resolves and authorizes the
    /// next-hop MAC. ARP resolution is not implemented by this crate.
    pub fn ethernet_frame(&self, next_hop_mac: [u8; 6]) -> Result<Vec<u8>, Error> {
        if !valid_mac(next_hop_mac) {
            return Err(Error::InvalidAddress);
        }
        let mut frame = Vec::with_capacity((14 + self.packet.len()).max(60));
        frame.extend_from_slice(&next_hop_mac);
        frame.extend_from_slice(&self.source_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&self.packet);
        frame.resize(frame.len().max(60), 0);
        Ok(frame)
    }
}

/// Structured bounded event; packet contents, addresses and secrets are omitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub organization_id: String,
    pub ingress_interface: String,
    pub egress_interface: Option<String>,
    pub packet_len: usize,
    pub result: Result<(), Error>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    pub received: u64,
    pub forwarded: u64,
    pub dropped: u64,
}

pub struct Router {
    organization_id: String,
    interfaces: BTreeMap<String, Interface>,
    routes: Vec<Route>,
    rules: Vec<PermitRule>,
    counters: Counters,
    events: VecDeque<Event>,
}

impl Router {
    pub fn new(organization_id: &str) -> Result<Self, Error> {
        if !valid_id(organization_id) {
            return Err(Error::InvalidIdentifier);
        }
        Ok(Self {
            organization_id: organization_id.to_owned(),
            interfaces: BTreeMap::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            counters: Counters::default(),
            events: VecDeque::new(),
        })
    }

    /// Configuration methods require an independently authorized caller.
    pub fn add_interface(&mut self, interface: Interface) -> Result<(), Error> {
        if !valid_id(&interface.id) || !valid_id(&interface.hub_id) {
            return Err(Error::InvalidIdentifier);
        }
        if !usable_on_link(interface.address, interface.subnet)
            || !valid_mac(interface.mac)
            || !(68..=1500).contains(&interface.mtu)
        {
            return Err(Error::InvalidInterface);
        }
        if self.interfaces.contains_key(&interface.id)
            || self.interfaces.values().any(|existing| {
                existing.mac == interface.mac || existing.address == interface.address
            })
        {
            return Err(Error::DuplicateInterface);
        }
        if self.interfaces.len() >= MAX_INTERFACES {
            return Err(Error::InterfaceLimit);
        }
        self.interfaces.insert(interface.id.clone(), interface);
        Ok(())
    }

    pub fn add_route(&mut self, route: Route) -> Result<(), Error> {
        let interface = self
            .interfaces
            .get(&route.interface_id)
            .ok_or(Error::UnknownInterface)?;
        if let Some(gateway) = route.gateway {
            if !usable_on_link(gateway, interface.subnet) || gateway == interface.address {
                return Err(Error::InvalidGateway);
            }
        } else if route.destination.length < interface.subnet.length
            || !interface
                .subnet
                .contains(Ipv4Addr::from(route.destination.network))
        {
            return Err(Error::InvalidGateway);
        }
        if self
            .routes
            .iter()
            .any(|existing| existing.destination == route.destination)
        {
            return Err(Error::DuplicateRoute);
        }
        if self.routes.len() >= MAX_ROUTES {
            return Err(Error::RouteLimit);
        }
        self.routes.push(route);
        Ok(())
    }

    pub fn allow(&mut self, rule: PermitRule) -> Result<(), Error> {
        if !self.interfaces.contains_key(&rule.ingress_interface)
            || !self.interfaces.contains_key(&rule.egress_interface)
        {
            return Err(Error::UnknownInterface);
        }
        if rule.ingress_interface == rule.egress_interface {
            return Err(Error::SameInterface);
        }
        if self.rules.len() >= MAX_RULES {
            return Err(Error::RuleLimit);
        }
        self.rules.push(rule);
        Ok(())
    }

    pub fn counters(&self) -> &Counters {
        &self.counters
    }
    pub fn events(&self) -> impl Iterator<Item = &Event> {
        self.events.iter()
    }

    /// `authenticated_organization` and `ingress_hub` must come from the
    /// server's verified port/session binding, not directly from a peer.
    pub fn forward_ethernet(
        &mut self,
        authenticated_organization: &str,
        ingress_hub: &str,
        ingress_interface: &str,
        frame: &[u8],
    ) -> Result<RoutedPacket, Error> {
        self.counters.received = self.counters.received.saturating_add(1);
        let result = self.forward_inner(
            authenticated_organization,
            ingress_hub,
            ingress_interface,
            frame,
        );
        if result.is_ok() {
            self.counters.forwarded = self.counters.forwarded.saturating_add(1);
        } else {
            self.counters.dropped = self.counters.dropped.saturating_add(1);
        }
        let event = Event {
            organization_id: self.organization_id.clone(),
            ingress_interface: if valid_id(ingress_interface) {
                ingress_interface.to_owned()
            } else {
                "invalid".to_owned()
            },
            egress_interface: result
                .as_ref()
                .ok()
                .map(|packet| packet.interface_id.clone()),
            packet_len: frame.len(),
            result: result.as_ref().map(|_| ()).map_err(Clone::clone),
        };
        if self.events.len() == EVENT_CAPACITY {
            self.events.pop_front();
        }
        self.events.push_back(event);
        result
    }

    fn forward_inner(
        &self,
        authenticated_organization: &str,
        ingress_hub: &str,
        ingress_id: &str,
        frame: &[u8],
    ) -> Result<RoutedPacket, Error> {
        if authenticated_organization != self.organization_id {
            return Err(Error::OrganizationDenied);
        }
        let ingress = self
            .interfaces
            .get(ingress_id)
            .ok_or(Error::UnknownInterface)?;
        if ingress.hub_id != ingress_hub {
            return Err(Error::HubMismatch);
        }
        if !(60..=1514).contains(&frame.len()) {
            return Err(Error::InvalidEthernet);
        }
        if frame[..6] != ingress.mac {
            return Err(Error::WrongDestinationMac);
        }
        let mut source_mac = [0; 6];
        source_mac.copy_from_slice(&frame[6..12]);
        if !valid_mac(source_mac) {
            return Err(Error::InvalidAddress);
        }
        if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
            return Err(Error::UnsupportedEtherType);
        }
        let ip = &frame[14..];
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return Err(Error::InvalidIpv4);
        }
        if ip[0] & 0x0f != 5 {
            return Err(Error::UnsupportedIpv4Options);
        }
        let length = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        if length < 20 || length > ip.len() || length > usize::from(ingress.mtu) {
            return Err(Error::InvalidIpv4);
        }
        if checksum(&ip[..20]) != 0 {
            return Err(Error::InvalidChecksum);
        }
        let fragment = u16::from_be_bytes([ip[6], ip[7]]);
        if fragment & 0xbfff != 0 {
            return Err(Error::UnsupportedFragment);
        }
        let source = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let destination = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        if !valid_unicast(source) || !valid_unicast(destination) {
            return Err(Error::InvalidAddress);
        }
        if ingress.subnet.contains(source) && !usable_on_link(source, ingress.subnet) {
            return Err(Error::InvalidAddress);
        }
        if self
            .interfaces
            .values()
            .any(|interface| interface.address == destination)
        {
            return Err(Error::LocalDeliveryUnsupported);
        }
        if ip[8] <= 1 {
            return Err(Error::TtlExpired);
        }
        let route = self
            .routes
            .iter()
            .filter(|route| route.destination.contains(destination))
            .max_by_key(|route| route.destination.length)
            .ok_or(Error::NoRoute)?;
        let output = self
            .interfaces
            .get(&route.interface_id)
            .ok_or(Error::UnknownInterface)?;
        if output.subnet.contains(destination) && !usable_on_link(destination, output.subnet) {
            return Err(Error::InvalidAddress);
        }
        if output.id == ingress.id {
            return Err(Error::SameInterface);
        }
        if !self.rules.iter().any(|rule| {
            rule.ingress_interface == ingress.id
                && rule.egress_interface == output.id
                && rule.source.contains(source)
                && rule.destination.contains(destination)
        }) {
            return Err(Error::AccessDenied);
        }
        if length > usize::from(output.mtu) {
            return Err(Error::MtuExceeded {
                mtu: output.mtu,
                packet_len: length,
            });
        }
        let next_hop = route.gateway.unwrap_or(destination);
        if !usable_on_link(next_hop, output.subnet) {
            return Err(Error::InvalidGateway);
        }
        let mut packet = ip[..length].to_vec();
        packet[8] -= 1;
        packet[10] = 0;
        packet[11] = 0;
        let sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        Ok(RoutedPacket {
            organization_id: self.organization_id.clone(),
            hub_id: output.hub_id.clone(),
            interface_id: output.id.clone(),
            source_mac: output.mac,
            next_hop,
            packet,
        })
    }
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        let word = (u16::from(pair[0]) << 8) | u16::from(*pair.get(1).unwrap_or(&0));
        sum += u32::from(word);
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_canonical_and_handle_boundary_lengths() {
        let any = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap();
        let one = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 7), 32).unwrap();
        assert!(any.contains(Ipv4Addr::new(203, 0, 113, 9)));
        assert!(one.contains(Ipv4Addr::new(192, 0, 2, 7)));
        assert!(!one.contains(Ipv4Addr::new(192, 0, 2, 8)));
        assert_eq!(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 33),
            Err(Error::InvalidPrefix)
        );
        assert_eq!(
            Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 24),
            Err(Error::InvalidPrefix)
        );
    }

    #[test]
    fn checksum_detects_corruption_without_mutating_input() {
        let mut header = [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
        ];
        let sum = checksum(&header);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(checksum(&header), 0);
        header[8] -= 1;
        assert_ne!(checksum(&header), 0);
    }
}

/// Bounded LAB_ONLY neighbor cache; ARP parsing and request validation remain external.
pub mod neighbors;
