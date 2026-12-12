//! LAB_ONLY : raccordement du routeur IPv4 aux seuls ports virtuels du fabric.
use kvp_policy::{Policy, RouterInterface};
use kvp_router::{
    neighbors::NeighborCache, Error as RouteError, Interface, Ipv4Prefix, PermitRule, Route,
    RoutedPacket, Router,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};
use crate::{FrameOrigin, Key};

pub(crate) struct Injection {
    pub hub: String,
    pub port: u32,
    pub frame: Vec<u8>,
    pub origin: FrameOrigin,
}
struct Pending {
    expires: u64,
    packets: Vec<(RoutedPacket, FrameOrigin)>,
}
struct SubjectNetwork {
    local_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    routes: Option<Vec<Ipv4Prefix>>,
}

#[derive(Clone)]
struct RoutedPeerEndpoint {
    key: Key,
    subject_sid: String,
    layer: u8,
    mac: [u8; 6],
    router_port: u32,
    router_mac: [u8; 6],
    mtu: u16,
}

impl RoutedPeerEndpoint {
    fn new(binding: &kvp_policy::SubjectBinding, interface: &RouterInterface, layer: u8) -> Self {
        Self {
            key: (binding.organization_id.clone(), binding.hub_id.clone(), binding.port_id),
            subject_sid: binding.subject_sid.clone(),
            layer,
            mac: binding.source_mac,
            router_port: interface.port_id,
            router_mac: interface.mac,
            mtu: interface.mtu,
        }
    }
}

pub(crate) struct RoutedPeerWindow {
    frames_per_second: u32,
    current: Option<(u64, u32)>,
}

impl RoutedPeerWindow {
    pub(crate) fn charge(&mut self, now: u64) -> Result<(), kvp_switch::Error> {
        let current = self.current.get_or_insert((now, 0));
        if now.saturating_sub(current.0) >= 1000 {
            *current = (now, 0);
        }
        if current.1 >= self.frames_per_second {
            return Err(kvp_switch::Error::RateLimited);
        }
        current.1 += 1;
        Ok(())
    }
}

struct RoutedPeerFlow {
    source: RoutedPeerEndpoint,
    destination: RoutedPeerEndpoint,
    client_ingress: RoutedPeerWindow,
    router_ingress: RoutedPeerWindow,
}

impl RoutedPeerFlow {
    fn new(source: &RoutedPeerEndpoint, destination: &RoutedPeerEndpoint, frames_per_second: u32) -> Self {
        Self {
            source: source.clone(),
            destination: destination.clone(),
            client_ingress: RoutedPeerWindow { frames_per_second, current: None },
            router_ingress: RoutedPeerWindow { frames_per_second, current: None },
        }
    }
}

impl SubjectNetwork {
    fn allows_frame(&self, frame: &[u8], outbound: bool) -> bool {
        match frame.get(12..14) {
            // The router and access fabric validate the signed ARP neighbor.
            Some([0x08, 0x06]) => true,
            Some([0x08, 0x00]) if frame.len() >= 34 && frame[14] == 0x45 => {
                let source = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
                let destination = Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33]);
                let (local, remote) = if outbound { (source, destination) } else { (destination, source) };
                local == self.local_ip && match &self.routes {
                    Some(routes) => routes.iter().any(|prefix| prefix.contains(remote)),
                    None => remote == self.gateway_ip,
                }
            }
            _ => false,
        }
    }
}

pub(crate) struct RouterEngine {
    organization: String,
    router: Router,
    interfaces: BTreeMap<String, RouterInterface>,
    cache: NeighborCache,
    pending: BTreeMap<(String, Ipv4Addr), Pending>,
    subject_networks: BTreeMap<String, BTreeMap<u32, SubjectNetwork>>,
    routed_peer_flows: BTreeMap<(Ipv4Addr, Ipv4Addr), RoutedPeerFlow>,
}

impl RouterEngine {
    pub fn new(policy: &Policy) -> Result<Option<Self>, ()> {
        Self::new_with_subjects(policy, &[])
    }
    pub fn new_with_subjects(policy: &Policy, subjects: &[kvp_policy::SubjectBinding]) -> Result<Option<Self>, ()> {
        let Some(config) = &policy.router else {
            return Ok(None);
        };
        let mut router = Router::new(&policy.organization_id).map_err(|_| ())?;
        let mut interfaces = BTreeMap::new();
        let mut hubs = BTreeSet::new();
        let mut networks = Vec::new();
        for i in &config.interfaces {
            // A signed interface creates an on-link route. Never let it create
            // an implicit default route, even when no second interface exists.
            if i.prefix == 0 {
                return Err(());
            }
            // One router interface per hub prevents ambiguous port delivery and loops.
            if !hubs.insert(&i.hub_id) {
                return Err(());
            }
            let subnet = Ipv4Prefix::new(i.network, i.prefix).map_err(|_| ())?;
            if networks
                .iter()
                .any(|(other_network, other_prefix): &(Ipv4Addr, Ipv4Prefix)| {
                    subnet.contains(*other_network) || other_prefix.contains(i.network)
                })
            {
                return Err(());
            }
            networks.push((i.network, subnet));
            let mut ips = BTreeSet::new();
            let mut macs = BTreeSet::new();
            for n in &i.neighbors {
                if !usable_host(n.address, i.network, i.prefix)
                    || n.address == i.address
                    || n.mac == i.mac
                    || n.mac == [0; 6]
                    || n.mac[0] & 1 != 0
                    || !ips.insert(n.address)
                    || !macs.insert(n.mac)
                    || !(policy.bindings.iter().any(|b| {
                        b.hub_id == i.hub_id && b.vlan_id == i.vlan_id && b.source_mac == n.mac
                    }) || subjects.iter().any(|b| b.hub_id == i.hub_id && b.vlan_id == i.vlan_id && b.source_mac == n.mac))
                {
                    return Err(());
                }
            }
            router
                .add_interface(Interface {
                    id: i.id.clone(),
                    hub_id: i.hub_id.clone(),
                    address: i.address,
                    subnet,
                    mac: i.mac,
                    mtu: i.mtu,
                })
                .map_err(|_| ())?;
            router
                .add_route(Route {
                    destination: subnet,
                    interface_id: i.id.clone(),
                    gateway: None,
                })
                .map_err(|_| ())?;
            interfaces.insert(i.id.clone(), i.clone());
        }
        for p in &config.permits {
            let from = interfaces.get(&p.from).ok_or(())?;
            let to = interfaces.get(&p.to).ok_or(())?;
            router
                .allow(PermitRule {
                    ingress_interface: p.from.clone(),
                    egress_interface: p.to.clone(),
                    source: Ipv4Prefix::new(from.network, from.prefix).map_err(|_| ())?,
                    destination: Ipv4Prefix::new(to.network, to.prefix).map_err(|_| ())?,
                })
                .map_err(|_| ())?;
        }
        let mut subject_networks: BTreeMap<String, BTreeMap<u32, SubjectNetwork>> = BTreeMap::new();
        let mut routed_peer_flows = BTreeMap::new();
        for subject in subjects.iter().filter(|binding| binding.signed_certificate.is_none() &&
            binding.allowed_modes.contains(&kvp_policy::SubjectMode::L3)) {
            let gateway = interfaces.values().find(|row| row.hub_id == subject.hub_id && row.vlan_id == subject.vlan_id).ok_or(())?;
            let local_ip = gateway.neighbors.iter().find(|neighbor| neighbor.mac == subject.source_mac).ok_or(())?.address;
            let grant = config.subject_networks.iter().find(|network| network.hub_id == subject.hub_id &&
                network.port_id == subject.port_id && network.subject_sid == subject.subject_sid);
            let routes = grant.map(|network| network.routes.iter().map(|route| {
                    let (ip, bits) = route.prefix.split_once('/').ok_or(())?;
                    Ipv4Prefix::new(ip.parse().map_err(|_| ())?, bits.parse().map_err(|_| ())?).map_err(|_| ())
                }).collect::<Result<Vec<_>, _>>()).transpose()?;
            if subject_networks.entry(subject.hub_id.clone()).or_default()
                .insert(subject.port_id, SubjectNetwork { local_ip, gateway_ip: gateway.address, routes }).is_some() { return Err(()); }
            if let Some(grant) = grant {
                for limit in &grant.routed_peer_limits {
                    // A stored annotation is dormant after its peer is withdrawn.
                    // A current binding and the existing signed neighbor are both required.
                    let Some(peer) = subjects.iter().find(|peer| {
                        peer.organization_id == policy.organization_id && peer.hub_id == limit.peer_hub_id
                            && peer.port_id == limit.peer_port_id && peer.subject_sid == limit.peer_subject_sid
                            && peer.signed_certificate.is_none() && peer.allowed_modes.contains(&kvp_policy::SubjectMode::L2)
                    }) else { continue; };
                    let Some(peer_gateway) = interfaces.values().find(|interface| {
                        interface.hub_id == peer.hub_id && interface.vlan_id == peer.vlan_id
                            && interface.neighbors.iter().any(|neighbor|
                                neighbor.address == limit.peer_address && neighbor.mac == peer.source_mac)
                    }) else { continue; };
                    let l3 = RoutedPeerEndpoint::new(subject, gateway, 3);
                    let l2 = RoutedPeerEndpoint::new(peer, peer_gateway, 2);
                    for (key, source, destination, limit) in [
                        ((local_ip, limit.peer_address), &l3, &l2, limit.from_subject_frames_per_second),
                        ((limit.peer_address, local_ip), &l2, &l3, limit.to_subject_frames_per_second),
                    ] {
                        if let Some(fps) = limit {
                            if routed_peer_flows.insert(key, RoutedPeerFlow::new(source, destination, fps)).is_some() {
                                return Err(());
                            }
                        }
                    }
                }
            }
        }
        Ok(Some(Self {
            organization: policy.organization_id.clone(),
            router,
            interfaces,
            cache: NeighborCache::new(256, 60_000).map_err(|_| ())?,
            pending: BTreeMap::new(),
            subject_networks,
            routed_peer_flows,
        }))
    }
    pub fn is_port(&self, hub: &str, port: u32) -> bool {
        self.interfaces
            .values()
            .any(|i| i.hub_id == hub && i.port_id == port)
    }
    pub fn has_subject_network(&self, hub: &str, port: u32) -> bool {
        self.subject_networks.get(hub).and_then(|networks| networks.get(&port)).is_some_and(|network| network.routes.is_some())
    }
    pub fn subject_network_allows(&self, hub: &str, port: u32, frame: &[u8], outbound: bool) -> bool {
        self.subject_networks.get(hub).and_then(|networks| networks.get(&port))
            .is_some_and(|network| network.allows_frame(frame, outbound))
    }

    pub(crate) fn routed_peer_budget(
        &mut self,
        hub: &str,
        port: u32,
        frame: &[u8],
        origin: &FrameOrigin,
        admitted: impl Fn(&Key, &str, u8) -> bool,
    ) -> Option<(u32, &mut RoutedPeerWindow)> {
        if self.routed_peer_flows.is_empty() || frame.len() < 34 || frame[12..15] != [8, 0, 0x45] {
            return None;
        }
        let FrameOrigin::Session { key, .. } = origin else { return None };
        let address = |offset| Ipv4Addr::new(frame[offset], frame[offset + 1], frame[offset + 2], frame[offset + 3]);
        let flow = self.routed_peer_flows.get_mut(&(address(26), address(30)))?;
        if key != &flow.source.key { return None; }
        let (source, destination) = (&flow.source, &flow.destination);
        let length = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        if length < 20 || length > frame.len() - 14 || length > usize::from(source.mtu.min(destination.mtu))
            || u16::from_be_bytes([frame[20], frame[21]]) & 0xbfff != 0
            || checksum(&frame[14..34]) != 0
            || !admitted(&source.key, &source.subject_sid, source.layer)
            || !admitted(&destination.key, &destination.subject_sid, destination.layer)
        {
            return None;
        }
        if hub == source.key.1 && port == source.key.2 && frame[22] > 1
            && frame[..6] == source.router_mac && frame[6..12] == source.mac
        {
            Some((source.router_port, &mut flow.client_ingress))
        } else if hub == destination.key.1 && port == destination.router_port && frame[22] > 0
            && frame[..6] == destination.mac && frame[6..12] == destination.router_mac
        {
            Some((destination.key.2, &mut flow.router_ingress))
        } else {
            None
        }
    }
    #[cfg(test)]
    fn process(&mut self, hub: &str, port: u32, frame: &[u8], now: u64) -> Vec<Injection> {
        self.process_with_origin(hub, port, frame, now, FrameOrigin::Session {
            key: ("fixture".into(), hub.into(), port), generation: [1; 16], epoch: 0,
        })
    }
    pub fn process_with_origin(&mut self, hub: &str, port: u32, frame: &[u8], now: u64, origin: FrameOrigin) -> Vec<Injection> {
        self.pending.retain(|_, p| p.expires > now);
        let Some(i) = self
            .interfaces
            .values()
            .find(|i| i.hub_id == hub && i.port_id == port)
        else {
            return vec![];
        };
        if frame.len() < 42 {
            return vec![];
        }
        let mut source = [0; 6];
        source.copy_from_slice(&frame[6..12]);
        let kind = u16::from_be_bytes([frame[12], frame[13]]);
        if kind == 0x0806 {
            if frame[14..22] != [0, 1, 8, 0, 6, 4, 0, 1]
                && frame[14..22] != [0, 1, 8, 0, 6, 4, 0, 2]
            {
                return vec![];
            }
            if frame[22..28] != source {
                return vec![];
            }
            let sender = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
            let target = Ipv4Addr::new(frame[38], frame[39], frame[40], frame[41]);
            if !i
                .neighbors
                .iter()
                .any(|n| n.address == sender && n.mac == source)
                || target != i.address
            {
                return vec![];
            }
            if frame[21] == 1 {
                if frame[..6] != [255; 6] && frame[..6] != i.mac {
                    return vec![];
                }
                return vec![inject(i, arp(i, source, sender, true), origin)];
            }
            if frame[..6] != i.mac || frame[32..38] != i.mac {
                return vec![];
            }
            let Some(pending) = self.pending.remove(&(i.id.clone(), sender)) else {
                return vec![];
            };
            if self.cache.learn(&i.id, sender, source, now).is_err() {
                return vec![];
            }
            return pending
                .packets
                .into_iter()
                .filter_map(|(p, origin)| p.ethernet_frame(source).ok().map(|frame| inject(i, frame, origin)))
                .collect();
        }
        if kind != 0x0800 || frame.len() < 34 || frame[..6] != i.mac {
            return vec![];
        }
        let ip = Ipv4Addr::new(frame[26], frame[27], frame[28], frame[29]);
        if !i
            .neighbors
            .iter()
            .any(|n| n.address == ip && n.mac == source)
        {
            return vec![];
        }
        let routed = self
            .router
            .forward_ethernet(&self.organization, hub, &i.id, frame);
        match routed {
            Ok(packet) => self.emit_packet(packet, now, origin),
            Err(RouteError::TtlExpired) => {
                // Verify route and ACL with a repaired header before sending ICMP.
                let mut check = frame.to_vec();
                check[22] = 64;
                check[24] = 0;
                check[25] = 0;
                let sum = checksum(&check[14..34]);
                check[24..26].copy_from_slice(&sum.to_be_bytes());
                if self
                    .router
                    .forward_ethernet(&self.organization, hub, &i.id, &check)
                    .is_ok()
                {
                    icmp_error(i, frame, 11, 0, 0)
                        .map(|f| vec![inject(i, f, origin)])
                        .unwrap_or_default()
                } else {
                    vec![]
                }
            }
            Err(RouteError::MtuExceeded { mtu, .. }) if frame[20] & 0x40 != 0 => {
                icmp_error(i, frame, 3, 4, mtu)
                    .map(|f| vec![inject(i, f, origin)])
                    .unwrap_or_default()
            }
            Err(_) => vec![],
        }
    }
    fn emit_packet(&mut self, packet: RoutedPacket, now: u64, origin: FrameOrigin) -> Vec<Injection> {
        let Some(i) = self.interfaces.get(&packet.interface_id) else {
            return vec![];
        };
        if !i.neighbors.iter().any(|n| n.address == packet.next_hop) {
            return vec![];
        }
        if let Ok(Some(mac)) = self.cache.lookup(&i.id, packet.next_hop, now) {
            return packet
                .ethernet_frame(mac)
                .ok()
                .map(|f| vec![inject(i, f, origin)])
                .unwrap_or_default();
        }
        let key = (i.id.clone(), packet.next_hop);
        if let Some(p) = self.pending.get_mut(&key) {
            if p.packets.len() < 4 {
                p.packets.push((packet, origin));
            }
            return vec![];
        }
        if self.pending.len() >= 64 {
            return vec![];
        }
        let target = packet.next_hop;
        self.pending.insert(
            key,
            Pending {
                expires: now.saturating_add(3000),
                packets: vec![(packet, origin.clone())],
            },
        );
        vec![inject(i, arp(i, [0; 6], target, false), origin)]
    }
}

fn usable_host(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let a = u32::from(address);
    let n = u32::from(network);
    let first = address.octets()[0];
    if prefix > 32 || first == 0 || first == 127 || first >= 224 {
        return false;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    if a & mask != n {
        return false;
    }
    if prefix >= 31 {
        return true;
    }
    let host = a & !mask;
    host != 0 && host != !mask
}

fn inject(i: &RouterInterface, frame: Vec<u8>, origin: FrameOrigin) -> Injection {
    Injection {
        hub: i.hub_id.clone(),
        port: i.port_id,
        frame,
        origin,
    }
}
fn arp(i: &RouterInterface, target_mac: [u8; 6], target_ip: Ipv4Addr, reply: bool) -> Vec<u8> {
    let mut f = vec![0u8; 60];
    f[..6].copy_from_slice(if reply { &target_mac } else { &[255; 6] });
    f[6..12].copy_from_slice(&i.mac);
    f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    f[14..22].copy_from_slice(if reply {
        &[0, 1, 8, 0, 6, 4, 0, 2]
    } else {
        &[0, 1, 8, 0, 6, 4, 0, 1]
    });
    f[22..28].copy_from_slice(&i.mac);
    f[28..32].copy_from_slice(&i.address.octets());
    f[32..38].copy_from_slice(&target_mac);
    f[38..42].copy_from_slice(&target_ip.octets());
    f
}
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in bytes.chunks(2) {
        sum += (u32::from(pair[0]) << 8) | u32::from(*pair.get(1).unwrap_or(&0));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
fn icmp_error(i: &RouterInterface, frame: &[u8], kind: u8, code: u8, mtu: u16) -> Option<Vec<u8>> {
    let ip = frame.get(14..)?;
    if ip.len() < 20 || ip[0] != 0x45 || checksum(&ip[..20]) != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total < 20
        || total > ip.len()
        || (ip[9] == 1 && (total < 28 || [3, 4, 5, 11, 12].contains(&ip[20])))
    {
        return None;
    }
    let quoted = total.min(28);
    let ip_len = 20 + 8 + quoted;
    let mut f = vec![0u8; (14 + ip_len).max(60)];
    f[..6].copy_from_slice(&frame[6..12]);
    f[6..12].copy_from_slice(&i.mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    f[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
    f[22] = 64;
    f[23] = 1;
    f[26..30].copy_from_slice(&i.address.octets());
    f[30..34].copy_from_slice(&ip[12..16]);
    let c = checksum(&f[14..34]);
    f[24..26].copy_from_slice(&c.to_be_bytes());
    f[34] = kind;
    f[35] = code;
    f[40..42].copy_from_slice(&mtu.to_be_bytes());
    f[42..42 + quoted].copy_from_slice(&ip[..quoted]);
    let c = checksum(&f[34..14 + ip_len]);
    f[36..38].copy_from_slice(&c.to_be_bytes());
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvp_policy::{Binding, RouterConfig, RouterNeighbor, RouterPermit};
    fn sample(permit: bool, output_mtu: u16) -> (Policy, [u8; 6], [u8; 6]) {
        let mac_a = [2, 0, 0, 0, 0, 1];
        let mac_b = [2, 0, 0, 0, 0, 2];
        let ra = [2, 0, 0, 0, 1, 1];
        let rb = [2, 0, 0, 0, 1, 2];
        let iface = |id: &str,
                     hub: &str,
                     port,
                     network: [u8; 4],
                     addr: [u8; 4],
                     router_mac,
                     peer_mac,
                     mtu| RouterInterface {
            id: id.into(),
            hub_id: hub.into(),
            port_id: port,
            vlan_id: 10,
            network: network.into(),
            address: addr.into(),
            prefix: 24,
            mac: router_mac,
            mtu,
            neighbors: vec![RouterNeighbor {
                address: Ipv4Addr::new(network[0], network[1], network[2], 2),
                mac: peer_mac,
            }],
        };
        let binding = |hub: &str, port, mac| Binding {
            certificate_der: vec![port as u8],
            organization_id: "org".into(),
            hub_id: hub.into(),
            port_id: port,
            vlan_id: 10,
            source_mac: mac,
            max_unicast_frames_per_second: None,
        };
        let config = RouterConfig {
            client_networks: vec![],
            subject_networks: vec![],
            interfaces: vec![
                iface(
                    "a",
                    "a",
                    100,
                    [192, 0, 2, 0],
                    [192, 0, 2, 1],
                    ra,
                    mac_a,
                    1500,
                ),
                iface(
                    "b",
                    "b",
                    200,
                    [192, 0, 3, 0],
                    [192, 0, 3, 1],
                    rb,
                    mac_b,
                    output_mtu,
                ),
            ],
            permits: if permit {
                vec![RouterPermit {
                    from: "a".into(),
                    to: "b".into(),
                }]
            } else {
                vec![]
            },
        };
        (
            Policy {
                version: 2,
                lab_only: true,
                organization_id: "org".into(),
                revision: 1,
                issued_at: 1,
                expires_at: 100,
                max_sessions: 2,
                queue_capacity: 4,
                bindings: vec![binding("a", 1, mac_a), binding("b", 2, mac_b)],
                rules: vec![],
                revoked_subjects: vec![],
                router: Some(config),
                ethernet_segments: Vec::new(),
                local_account_freshness: Vec::new(),
                ip_access_rules: None,
                peer_unicast_quotas: Vec::new(),
            },
            mac_a,
            mac_b,
        )
    }
    fn packet(src: [u8; 6], size: usize, ttl: u8) -> Vec<u8> {
        let mut f = vec![0u8; (14 + size).max(60)];
        f[..6].copy_from_slice(&[2, 0, 0, 0, 1, 1]);
        f[6..12].copy_from_slice(&src);
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&(size as u16).to_be_bytes());
        f[20] = 0x40; // DF : l'erreur ICMP fragmentation nécessaire est permise.
        f[22] = ttl;
        f[23] = 17;
        f[26..30].copy_from_slice(&[192, 0, 2, 2]);
        f[30..34].copy_from_slice(&[192, 0, 3, 2]);
        let c = checksum(&f[14..34]);
        f[24..26].copy_from_slice(&c.to_be_bytes());
        f
    }

    // Local, opt-in measurement: the ARP exchange is outside timed windows,
    // and the synthetic clock keeps traffic within both ordinary quotas.
    #[test]
    #[ignore = "local performance measurement"]
    fn measure_l3_copy_and_reinjection() {
        use super::super::{dispatch_frame, ActiveSession, AuditMode, Server, SessionIdentity};
        use kvp_policy::{Rule, VerifiedPolicy};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::{hint::black_box, time::Instant};
        use tokio::sync::mpsc;

        const N: usize = 10_000;
        const ROUNDS: usize = 7;
        let (mut policy, a, b) = sample(true, 1500);
        policy.lab_only = false;
        for (hub, from, to) in [("a", 1, 100), ("a", 100, 1), ("b", 2, 200), ("b", 200, 2)] {
            policy.rules.push(Rule { organization_id: "org".into(), hub_id: hub.into(), from_port: from, to_port: to });
        }
        let signing = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let document = serde_json::to_vec(&policy).unwrap();
        let verified = VerifiedPolicy::verify_active_candidate_readonly(&document, signing.sign(&document).as_ref(),
            signing.public_key().as_ref(), "org", 20, |_| Ok(())).unwrap();
        let server = Server::new_commercial(verified).unwrap();
        let mut state = server.state.lock().unwrap();
        let (sender_a, _receiver_a) = mpsc::channel(8);
        let (sender_b, mut receiver_b) = mpsc::channel(8);
        for (hub, port, sender) in [("a", 1, sender_a), ("b", 2, sender_b)] {
            state.sessions.insert(("org".into(), hub.into(), port), ActiveSession {
                sender, generation: [port as u8; 16], certificate_sha256: None,
                identity: SessionIdentity::CommercialCertificate { layer: 3, local_account_id: None },
                admitted: true, admission_expires_at: None, closer: None, transport: "tls_tcp", listener_id: "fixture".into(),
            });
        }
        // 1,200 payload bytes + UDP and IPv4 headers, 1,242 bytes Ethernet.
        let frame = packet(a, 1228, 64);
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "a", 1, [1; 16], frame.clone(), 1, "tls_tcp");
        assert_eq!(&receiver_b.try_recv().unwrap().bytes[12..14], &[8, 6]);
        let iface = state.router.as_ref().unwrap().interfaces["b"].clone();
        let mut reply = arp(&iface, b, Ipv4Addr::new(192, 0, 3, 2), true);
        reply[..6].copy_from_slice(&iface.mac); reply[6..12].copy_from_slice(&b);
        reply[22..28].copy_from_slice(&b); reply[28..32].copy_from_slice(&[192, 0, 3, 2]);
        reply[32..38].copy_from_slice(&iface.mac); reply[38..42].copy_from_slice(&iface.address.octets());
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "b", 2, [2; 16], reply, 2, "tls_tcp");
        assert_eq!(receiver_b.try_recv().unwrap().bytes[22], 63);

        let mut direct = RouterEngine::new(&policy).unwrap().unwrap();
        let neighbor = Ipv4Addr::new(192, 0, 3, 2);
        direct.cache.learn("b", neighbor, b, 0).unwrap();
        let origin = FrameOrigin::Session { key: ("org".into(), "a".into(), 1), generation: [1; 16], epoch: state.epoch };
        let input = state.router.as_ref().unwrap().interfaces["a"].clone();
        let output = state.router.as_ref().unwrap().interfaces["b"].clone();
        let routed = direct.router.forward_ethernet("org", "a", "a", &frame).unwrap();
        let mut samples: [Vec<f64>; 5] = std::array::from_fn(|_| Vec::new());
        for round in 0..ROUNDS {
            // Rotate the stage order to reduce systematic warm-up/order effects.
            for offset in 0..5 {
                let stage = (round + offset) % 5;
                let start_time = 1001 + (round as u64) * 20_000;
                if stage == 4 {
                    state.router.as_mut().unwrap().cache.learn("b", neighbor, b, start_time).unwrap();
                }
                let start = Instant::now();
                for n in 0..N {
                    match stage {
                        0 => { black_box((black_box(&input).clone(), black_box(&output).clone())); }
                        1 => { black_box(black_box(&frame[14..]).to_vec()); }
                        2 => { black_box(black_box(&routed).ethernet_frame(b).unwrap()); }
                        3 => {
                            let delivered = direct.process_with_origin("a", 100, black_box(&frame), 1, origin.clone());
                            assert_eq!(delivered.len(), 1);
                            black_box(delivered);
                        }
                        _ => {
                            dispatch_frame(&mut state, AuditMode::Commercial, "org", "a", 1, [1; 16],
                                black_box(frame.clone()), start_time + n as u64, "tls_tcp");
                            let delivered = receiver_b.try_recv().expect("each frame must pass quotas and reach the drained queue");
                            assert_eq!(delivered.bytes.len(), frame.len());
                            assert_eq!(delivered.bytes[22], 63);
                            assert_eq!(delivered.origin, origin);
                            black_box(delivered);
                        }
                    }
                }
                samples[stage].push(start.elapsed().as_nanos() as f64 / N as f64);
            }
        }
        for (name, values) in ["clone_interfaces", "copy_ipv4", "ethernet_frame", "router_known_neighbor", "dispatch_reinjection_drained"].into_iter().zip(samples.iter_mut()) {
            values.sort_by(f64::total_cmp);
            println!("{name}: ns/frame median={:.1} min={:.1} max={:.1} n={N} rounds={ROUNDS}", values[ROUNDS / 2], values[0], values[ROUNDS - 1]);
        }
    }
    #[test]
    fn signed_password_network_limits_both_directions() {
        let local = Ipv4Addr::new(10, 0, 0, 2);
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        let allowed = Ipv4Addr::new(10, 1, 0, 2);
        let scope = SubjectNetwork { local_ip: local, gateway_ip: gateway, routes: Some(vec![Ipv4Prefix::new(allowed, 32).unwrap()]) };
        let legacy = SubjectNetwork { local_ip: local, gateway_ip: gateway, routes: None };
        let checks = [
            (local, allowed, true, true),
            (allowed, local, false, true),
            (local, Ipv4Addr::new(10, 1, 0, 3), true, false),
            (Ipv4Addr::new(10, 1, 0, 3), local, false, false),
            (allowed, local, true, false),
            (local, allowed, false, false),
        ];
        for (src, dst, outbound, expected) in checks {
            let mut frame = packet([2, 0, 0, 0, 0, 1], 60, 64);
            frame[26..30].copy_from_slice(&src.octets());
            frame[30..34].copy_from_slice(&dst.octets());
            assert_eq!(scope.allows_frame(&frame, outbound), expected);
            assert!(!legacy.allows_frame(&frame, outbound));
        }
        assert!(!scope.allows_frame(&[0; 14], true));
        let mut frame = packet([2, 0, 0, 0, 0, 1], 60, 64);
        frame[26..30].copy_from_slice(&local.octets());
        frame[30..34].copy_from_slice(&gateway.octets());
        assert!(legacy.allows_frame(&frame, true));
    }

    #[test]
    fn arp_requires_solicitation_identity_and_valid_pending_time() {
        let (p, a, b) = sample(true, 1500);
        let mut e = RouterEngine::new(&p).unwrap().unwrap();
        let iface = e.interfaces["b"].clone();
        let mut reply = arp(&iface, b, Ipv4Addr::new(192, 0, 3, 2), true);
        // Build a response from the peer to the router.
        reply[..6].copy_from_slice(&iface.mac);
        reply[6..12].copy_from_slice(&b);
        reply[22..28].copy_from_slice(&b);
        reply[28..32].copy_from_slice(&[192, 0, 3, 2]);
        reply[32..38].copy_from_slice(&iface.mac);
        reply[38..42].copy_from_slice(&iface.address.octets());
        assert!(e.process("b", 200, &reply, 0).is_empty());
        assert_eq!(e.process("a", 100, &packet(a, 28, 64), 1).len(), 1);
        let mut forged = reply.clone();
        forged[6..12].copy_from_slice(&[2, 3, 3, 3, 3, 3]);
        assert!(e.process("b", 200, &forged, 2).is_empty());
        let delivered = e.process("b", 200, &reply, 3);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].frame[22], 63);
        let mut e = RouterEngine::new(&p).unwrap().unwrap();
        assert_eq!(e.process("a", 100, &packet(a, 28, 64), 1).len(), 1);
        assert!(e.process("b", 200, &reply, 3001).is_empty());
    }
    #[test]
    fn l3_pending_packet_is_not_delivered_after_source_session_revoked() {
        use super::super::{dispatch_frame, remove_session_generation, ActiveSession, AuditMode, Server, SessionIdentity};
        use kvp_policy::{Rule, VerifiedPolicy};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tokio::sync::mpsc;

        for reconnect in [false, true] {
        let (mut policy, a, b) = sample(true, 1500);
        policy.lab_only = false;
        for (hub, from, to) in [("a", 1, 100), ("a", 100, 1), ("b", 2, 200), ("b", 200, 2)] {
            policy.rules.push(Rule { organization_id: "org".into(), hub_id: hub.into(), from_port: from, to_port: to });
        }
        let key = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let document = serde_json::to_vec(&policy).unwrap();
        let verified = VerifiedPolicy::verify_active_candidate_readonly(&document, key.sign(&document).as_ref(),
            key.public_key().as_ref(), "org", 20, |_| Ok(())).unwrap();
        let server = Server::new_commercial(verified).unwrap();
        let mut state = server.state.lock().unwrap();
        let (sender_a, _receiver_a) = mpsc::channel(8);
        let (sender_b, mut receiver_b) = mpsc::channel(8);
        for (hub, port, sender) in [("a", 1, sender_a), ("b", 2, sender_b)] {
            state.sessions.insert(("org".into(), hub.into(), port), ActiveSession {
                sender, generation: [port as u8; 16], certificate_sha256: None,
                identity: SessionIdentity::CommercialCertificate { layer: 3, local_account_id: None },
                admitted: true, admission_expires_at: None, closer: None,
                transport: "tls_tcp", listener_id: "fixture".into(),
            });
        }
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "a", 1, [1; 16], packet(a, 28, 64), 1, "tls_tcp");
        let solicitation = receiver_b.try_recv().expect("ARP solicitation must reach admitted neighbor");
        assert_eq!(&solicitation[12..14], &[8, 6]);
        let source_key = ("org".into(), "a".into(), 1);
        assert!(remove_session_generation(&mut state.sessions, &source_key, [1; 16]));
        if reconnect {
            let (sender, _receiver) = mpsc::channel(8);
            state.sessions.insert(source_key.clone(), ActiveSession {
                sender, generation: [3; 16], certificate_sha256: None,
                identity: SessionIdentity::CommercialCertificate { layer: 3, local_account_id: None },
                admitted: true, admission_expires_at: None, closer: None,
                transport: "tls_tcp", listener_id: "fixture".into(),
            });
            dispatch_frame(&mut state, AuditMode::Commercial, "org", "a", 1, [3; 16], packet(a, 28, 64), 1, "tls_tcp");
            assert!(receiver_b.try_recv().is_err(), "existing ARP wait must be shared without duplicate solicitation");
        }
        let iface = state.router.as_ref().unwrap().interfaces["b"].clone();
        let mut reply = arp(&iface, b, Ipv4Addr::new(192, 0, 3, 2), true);
        reply[..6].copy_from_slice(&iface.mac); reply[6..12].copy_from_slice(&b);
        reply[22..28].copy_from_slice(&b); reply[28..32].copy_from_slice(&[192, 0, 3, 2]);
        reply[32..38].copy_from_slice(&iface.mac); reply[38..42].copy_from_slice(&iface.address.octets());
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "b", 2, [2; 16], reply, 2, "tls_tcp");
        if reconnect {
            let live = receiver_b.try_recv().expect("new generation's packet must still be delivered");
            assert_eq!(&live.bytes[12..14], &[8, 0]);
            assert!(live.origin.is_current(&state));
        }
        assert!(receiver_b.try_recv().is_err(), "queued IP packet leaked after its source session was revoked");
        }
    }
    #[test]
    fn pending_arp_preserves_each_packet_origin() {
        let (p, a, b) = sample(true, 1500);
        let mut engine = RouterEngine::new(&p).unwrap().unwrap();
        let origin = |generation| FrameOrigin::Session {
            key: ("org".into(), "a".into(), 1), generation: [generation; 16], epoch: 7,
        };
        let first = origin(1); let second = origin(2);
        let request = engine.process_with_origin("a", 100, &packet(a, 28, 64), 1, first.clone());
        assert_eq!(request.len(), 1);
        assert_eq!(request[0].origin, first);
        assert!(engine.process_with_origin("a", 100, &packet(a, 28, 64), 2, second.clone()).is_empty());
        let iface = engine.interfaces["b"].clone();
        let mut reply = arp(&iface, b, Ipv4Addr::new(192, 0, 3, 2), true);
        reply[..6].copy_from_slice(&iface.mac); reply[6..12].copy_from_slice(&b);
        reply[22..28].copy_from_slice(&b); reply[28..32].copy_from_slice(&[192, 0, 3, 2]);
        reply[32..38].copy_from_slice(&iface.mac); reply[38..42].copy_from_slice(&iface.address.octets());
        let released = engine.process_with_origin("b", 200, &reply, 3, origin(3));
        assert_eq!(released.len(), 2);
        assert_eq!(released[0].origin, first);
        assert_eq!(released[1].origin, second);
    }
    #[test]
    fn live_l3_packet_crosses_router_and_queued_origin_is_rechecked() {
        use super::super::{dispatch_frame, remove_session_generation, ActiveSession, AuditMode, Server, SessionIdentity};
        use kvp_policy::{Rule, VerifiedPolicy};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tokio::sync::mpsc;
        let (mut policy, a, b) = sample(true, 1500);
        policy.lab_only = false;
        for (hub, from, to) in [("a", 1, 100), ("b", 2, 200), ("b", 200, 2)] {
            policy.rules.push(Rule { organization_id: "org".into(), hub_id: hub.into(), from_port: from, to_port: to });
        }
        let signing = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let document = serde_json::to_vec(&policy).unwrap();
        let verified = VerifiedPolicy::verify_active_candidate_readonly(&document, signing.sign(&document).as_ref(),
            signing.public_key().as_ref(), "org", 20, |_| Ok(())).unwrap();
        let server = Server::new_commercial(verified).unwrap();
        let mut state = server.state.lock().unwrap();
        let (sender_a, _receiver_a) = mpsc::channel(8); let (sender_b, mut receiver_b) = mpsc::channel(8);
        for (hub, port, sender) in [("a", 1, sender_a), ("b", 2, sender_b)] {
            state.sessions.insert(("org".into(), hub.into(), port), ActiveSession {
                sender, generation: [port as u8; 16], certificate_sha256: None,
                identity: SessionIdentity::CommercialCertificate { layer: 3, local_account_id: None },
                admitted: true, admission_expires_at: None, closer: None, transport: "tls_tcp", listener_id: "fixture".into(),
            });
        }
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "a", 1, [1; 16], packet(a, 28, 64), 1, "tls_tcp");
        assert_eq!(&receiver_b.try_recv().unwrap().bytes[12..14], &[8, 6]);
        let iface = state.router.as_ref().unwrap().interfaces["b"].clone();
        let mut reply = arp(&iface, b, Ipv4Addr::new(192, 0, 3, 2), true);
        reply[..6].copy_from_slice(&iface.mac); reply[6..12].copy_from_slice(&b);
        reply[22..28].copy_from_slice(&b); reply[28..32].copy_from_slice(&[192, 0, 3, 2]);
        reply[32..38].copy_from_slice(&iface.mac); reply[38..42].copy_from_slice(&iface.address.octets());
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "b", 2, [2; 16], reply, 2, "tls_tcp");
        let delivered = receiver_b.try_recv().expect("live source must deliver the queued packet");
        assert_eq!(&delivered.bytes[12..14], &[8, 0]);
        assert_eq!(delivered.bytes[22], 63);
        assert!(delivered.origin.is_current(&state));
        assert!(matches!(delivered.source_send_decision(&state, "org", false), Ok(true)));
        assert!(matches!(delivered.source_send_decision(&state, "other", false), Ok(false)));
        assert!(remove_session_generation(&mut state.sessions, &("org".into(), "a".into(), 1), [1; 16]));
        assert!(!delivered.origin.is_current(&state), "send barrier must reject retired source");
        assert!(matches!(delivered.source_send_decision(&state, "org", false), Ok(false)));
        assert!(matches!(delivered.source_send_decision(&state, "org", true), Err(kvp_transport_quic::Error::Unauthorized)));
    }
    #[test]
    fn interhub_bridge_preserves_live_source_and_blocks_retired_source() {
        use super::super::{dispatch_frame, remove_session_generation, ActiveSession, AuditMode, Server, SessionIdentity};
        use kvp_policy::{Rule, VerifiedPolicy};
        use kvp_switch::{Port, PortKind};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use tokio::sync::mpsc;
        let (mut policy, a, b) = sample(true, 1500);
        policy.lab_only = false;
        policy.rules.push(Rule { organization_id: "org".into(), hub_id: "a".into(), from_port: 1, to_port: 100 });
        let key = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let document = serde_json::to_vec(&policy).unwrap();
        let verified = VerifiedPolicy::verify_active_candidate_readonly(&document, key.sign(&document).as_ref(),
            key.public_key().as_ref(), "org", 20, |_| Ok(())).unwrap();
        let server = Server::new_commercial(verified).unwrap();
        let mut state = server.state.lock().unwrap();
        let hub = state.fabric.hub_mut("org", "org", "b").unwrap();
        hub.attach_port(9, Port::access(PortKind::Bridge, 10)).unwrap();
        hub.allow(200, 9).unwrap(); hub.allow(9, 200).unwrap();
        let (sender, _receiver) = mpsc::channel(8);
        state.sessions.insert(("org".into(), "a".into(), 1), ActiveSession {
            sender, generation: [1; 16], certificate_sha256: None,
            identity: SessionIdentity::CommercialCertificate { layer: 3, local_account_id: None },
            admitted: true, admission_expires_at: None, closer: None,
            transport: "tls_tcp", listener_id: "fixture".into(),
        });
        let (bridge, mut received) = mpsc::channel(8);
        let bridge_key = ("org".into(), "b".into(), 9);
        state.bridge_senders.insert(bridge_key.clone(), bridge);
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "a", 1, [1; 16], packet(a, 28, 64), 1, "tls_tcp");
        let arp_request = received.try_recv().expect("bridge must receive router ARP");
        assert!(arp_request.source_is_admitted(&state, &bridge_key));
        let iface = state.router.as_ref().unwrap().interfaces["b"].clone();
        let mut reply = arp(&iface, b, Ipv4Addr::new(192, 0, 3, 2), true);
        reply[..6].copy_from_slice(&iface.mac); reply[6..12].copy_from_slice(&b);
        reply[22..28].copy_from_slice(&b); reply[28..32].copy_from_slice(&[192, 0, 3, 2]);
        reply[32..38].copy_from_slice(&iface.mac); reply[38..42].copy_from_slice(&iface.address.octets());
        dispatch_frame(&mut state, AuditMode::Commercial, "org", "b", 9, [0; 16], reply, 2, "physical_ethernet");
        let routed = received.try_recv().expect("live source must deliver routed packet to bridge");
        assert_eq!(&routed.bytes[12..14], &[8, 0]);
        assert!(routed.source_is_admitted(&state, &bridge_key));
        assert!(!routed.source_is_admitted(&state, &("other".into(), "b".into(), 9)), "foreign organization must be refused");
        assert!(remove_session_generation(&mut state.sessions, &("org".into(), "a".into(), 1), [1; 16]));
        assert!(!routed.source_is_admitted(&state, &bridge_key), "queued bridge write must stop after retirement");
        let channel = state.bridge_senders.get(&bridge_key).unwrap().clone();
        let captured = FrameOrigin::Bridge { key: bridge_key.clone(), epoch: state.epoch, channel };
        assert!(captured.is_current(&state));
        let (replacement, _receiver) = mpsc::channel(8);
        state.bridge_senders.insert(bridge_key, replacement);
        assert!(!captured.is_current(&state), "bridge restart must fence older queued capture");
    }
    #[test]
    fn signed_router_bridge_rule_is_not_currently_expressible() {
        use kvp_policy::{EthernetBridge, EthernetSegment, Rule, VerifiedPolicy};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let (mut policy, _, _) = sample(true, 1500);
        policy.lab_only = false;
        policy.ethernet_segments.push(EthernetSegment { hub_id: "b".into(), vlan_id: 10,
            bridge: Some(EthernetBridge { port_id: 9, interface_id: "b9612b15-de1c-47b3-9334-fdf681f7e2d0".into(), trunk: None, max_unicast_frames_per_second: None }) });
        let signing = Ed25519KeyPair::from_seed_unchecked(&[38; 32]).unwrap();
        let check = |value: &Policy| {
            let document = serde_json::to_vec(value).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(&document, signing.sign(&document).as_ref(),
                signing.public_key().as_ref(), "org", 20, |_| Ok(()))
        };
        assert!(check(&policy).is_ok(), "fixture policy without router-bridge rule must be valid");
        policy.rules.push(Rule { organization_id: "org".into(), hub_id: "b".into(), from_port: 200, to_port: 9 });
        assert!(check(&policy).is_err(), "current signed policy must reject a rule naming a bridge port");
    }
    #[test]
    fn truncated_icmp_must_not_generate_router_error() {
        let (p, a, _) = sample(true, 1500);
        let mut engine = RouterEngine::new(&p).unwrap().unwrap();
        for size in 20..28 {
            let mut truncated = packet(a, size, 1);
            truncated[23] = 1; // ICMP header is incomplete within the IPv4 total length.
            truncated[24..26].fill(0);
            let sum = checksum(&truncated[14..34]);
            truncated[24..26].copy_from_slice(&sum.to_be_bytes());
            assert!(engine.process("a", 100, &truncated, 1).is_empty(),
                "Ethernet padding must not be interpreted as an ICMP header");
        }
        let mut echo = packet(a, 28, 1);
        echo[23] = 1; echo[34] = 8; // Complete echo request.
        let sum = checksum(&echo[34..42]);
        echo[36..38].copy_from_slice(&sum.to_be_bytes());
        echo[24..26].fill(0);
        let sum = checksum(&echo[14..34]);
        echo[24..26].copy_from_slice(&sum.to_be_bytes());
        let result = engine.process("a", 100, &echo, 2);
        assert_eq!(result.len(), 1);
        assert_eq!((result[0].frame[34], result[0].frame[35]), (11, 0));
    }
    #[test]
    fn acl_source_and_icmp_errors_fail_closed() {
        let (p, a, _) = sample(false, 1500);
        let mut e = RouterEngine::new(&p).unwrap().unwrap();
        assert!(e.process("a", 100, &packet(a, 28, 64), 0).is_empty());
        let (p, a, _) = sample(true, 68);
        let mut e = RouterEngine::new(&p).unwrap().unwrap();
        assert!(e
            .process("a", 100, &packet([2, 4, 4, 4, 4, 4], 28, 64), 0)
            .is_empty());
        let expired = e.process("a", 100, &packet(a, 28, 1), 1);
        assert_eq!(expired.len(), 1);
        assert_eq!((expired[0].frame[34], expired[0].frame[35]), (11, 0));
        let mtu = e.process("a", 100, &packet(a, 100, 64), 2);
        assert_eq!(mtu.len(), 1);
        assert_eq!((mtu[0].frame[34], mtu[0].frame[35]), (3, 4));
        assert_eq!(u16::from_be_bytes([mtu[0].frame[40], mtu[0].frame[41]]), 68);
        let mut without_df = packet(a, 100, 64);
        without_df[20] = 0;
        without_df[24..26].fill(0);
        let sum = checksum(&without_df[14..34]);
        without_df[24..26].copy_from_slice(&sum.to_be_bytes());
        assert!(e.process("a", 100, &without_df, 3).is_empty());
    }

    #[test]
    fn signed_policy_controls_routes_acl_and_tenant_before_commit() {
        use kvp_policy::{Error, RevisionStore, VerifiedPolicy};
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair},
        };

        let (mut policy, a, _) = sample(true, 1500);
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revision");
        std::fs::write(&path, []).unwrap();
        let mut store =
            RevisionStore::open(&path, "org", key.public_key().as_ref(), &[7; 32]).unwrap();
        let verify = |policy: &Policy, store: &mut RevisionStore| {
            let doc = serde_json::to_vec(policy).unwrap();
            VerifiedPolicy::verify_and_commit_checked(
                &doc,
                key.sign(&doc).as_ref(),
                key.public_key().as_ref(),
                "org",
                2,
                store,
                super::super::prepare_policy,
            )
        };

        // A rejected tenant and default route must not consume the revision.
        policy.bindings[0].organization_id = "other".into();
        assert!(matches!(verify(&policy, &mut store), Err(Error::Invalid)));
        policy.bindings[0].organization_id = "org".into();
        let router = policy.router.as_mut().unwrap();
        router.interfaces[0].network = Ipv4Addr::UNSPECIFIED;
        router.interfaces[0].prefix = 0;
        // Remove the other interface so rejection is specifically due to /0,
        // rather than the existing overlap check.
        let other = router.interfaces.pop().unwrap();
        let permit = router.permits.pop().unwrap();
        assert!(matches!(verify(&policy, &mut store), Err(Error::Invalid)));
        let router = policy.router.as_mut().unwrap();
        router.interfaces[0].network = Ipv4Addr::new(192, 0, 2, 0);
        router.interfaces[0].prefix = 24;
        router.interfaces.push(other);
        router.permits.push(permit);
        // An overlapping signed route or a permit referencing an unknown
        // interface must also fail without consuming this revision.
        router.interfaces[1].network = Ipv4Addr::new(192, 0, 2, 0);
        assert!(matches!(verify(&policy, &mut store), Err(Error::Invalid)));
        let router = policy.router.as_mut().unwrap();
        router.interfaces[1].network = Ipv4Addr::new(192, 0, 3, 0);
        router.permits[0].to = "missing".into();
        assert!(matches!(verify(&policy, &mut store), Err(Error::Invalid)));
        policy.router.as_mut().unwrap().permits[0].to = "b".into();
        let verified = verify(&policy, &mut store).unwrap();
        let mut engine = RouterEngine::new(verified.policy()).unwrap().unwrap();
        assert_eq!(engine.process("a", 100, &packet(a, 28, 64), 1).len(), 1);
        assert!(engine
            .process("other", 100, &packet(a, 28, 64), 2)
            .is_empty());
        let mut no_route = packet(a, 28, 64);
        no_route[30..34].copy_from_slice(&[192, 0, 4, 2]);
        no_route[24..26].fill(0);
        let sum = checksum(&no_route[14..34]);
        no_route[24..26].copy_from_slice(&sum.to_be_bytes());
        assert!(engine.process("a", 100, &no_route, 3).is_empty());

        policy.revision += 1;
        policy.router.as_mut().unwrap().permits.clear();
        let verified = verify(&policy, &mut store).unwrap();
        let mut engine = RouterEngine::new(verified.policy()).unwrap().unwrap();
        assert!(engine.process("a", 100, &packet(a, 28, 64), 4).is_empty());
    }
}
