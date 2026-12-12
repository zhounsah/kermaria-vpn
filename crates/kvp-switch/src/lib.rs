//! LAB_ONLY: isolated in-memory Ethernet switching. No operating-system NIC access.
use std::collections::{BTreeMap, BTreeSet};

mod fabric;
pub use fabric::{Fabric, FabricError};

pub type PortId = u32;
pub type VlanId = u16;
pub type Mac = [u8; 6];
const DOT1Q: u16 = 0x8100;
const DOT1AD: u16 = 0x88a8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidFrame,
    UnsupportedEtherType,
    StackedVlan,
    InvalidVlan,
    VlanDenied,
    InvalidSource,
    UnknownPort,
    DuplicatePort,
    PortDisabled,
    PortLimit,
    FdbFull,
    MacSpoof,
    MacFlap,
    RateLimited,
    TimeWentBackwards,
    GuardDenied,
}

/// Ethernet bytes exclude the FCS, as with typical OS packet APIs. A frame must
/// contain Ethernet padding; 802.1Q is supported, stacked tags are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameInfo {
    pub destination: Mac,
    pub source: Mac,
    pub vlan: Option<VlanId>,
    pub ether_type: u16,
}

pub fn parse_frame(frame: &[u8]) -> Result<FrameInfo, Error> {
    if frame.len() < 60 || frame.len() > 1518 {
        return Err(Error::InvalidFrame);
    }
    let mut destination = [0; 6];
    destination.copy_from_slice(&frame[..6]);
    let mut source = [0; 6];
    source.copy_from_slice(&frame[6..12]);
    if source == [0; 6] || source[0] & 1 != 0 {
        return Err(Error::InvalidSource);
    }
    let outer = u16::from_be_bytes([frame[12], frame[13]]);
    let (vlan, ether_type) = if outer == DOT1Q {
        let tci = u16::from_be_bytes([frame[14], frame[15]]);
        let vlan = tci & 0x0fff;
        if vlan == 0 || vlan == 4095 {
            return Err(Error::InvalidVlan);
        }
        let inner = u16::from_be_bytes([frame[16], frame[17]]);
        if inner == DOT1Q || inner == DOT1AD {
            return Err(Error::StackedVlan);
        }
        (Some(vlan), inner)
    } else {
        if outer == DOT1AD {
            return Err(Error::StackedVlan);
        }
        if frame.len() > 1514 {
            return Err(Error::InvalidFrame);
        }
        (None, outer)
    };
    if ether_type < 0x0600 {
        return Err(Error::UnsupportedEtherType);
    }
    Ok(FrameInfo {
        destination,
        source,
        vlan,
        ether_type,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlanPolicy {
    /// Untagged ingress and egress only. Tagged ingress is always rejected.
    Access(VlanId),
    /// Tagged ingress/egress on allowlisted VLANs. Optional untagged PVID.
    Trunk {
        allowed: BTreeSet<VlanId>,
        pvid: Option<VlanId>,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    Client,
    Bridge,
    Router,
    Cascade,
}
#[derive(Debug, Clone)]
pub struct Port {
    pub kind: PortKind,
    pub vlan: VlanPolicy,
    pub enabled: bool,
    /// Optional server-configured source MAC allowlist; None is unrestricted.
    pub allowed_sources: Option<BTreeSet<Mac>>,
    /// Maximum ingress frames per one-second window (including unicasts).
    pub frames_per_second: u32,
    /// Separate quota for known, permitted unicast; absent preserves the legacy bucket.
    pub max_unicast_frames_per_second: Option<u32>,
    /// Restrict the optional quota to a physical bridge egress.
    pub unicast_quota_bridge_only: bool,
    /// Opt-in ingress controls; malformed or fragmented IP is rejected when enabled.
    pub block_dhcp_server: bool,
    pub block_router_advertisement: bool,
}
impl Port {
    pub fn access(kind: PortKind, vlan: VlanId) -> Self {
        Self {
            kind,
            vlan: VlanPolicy::Access(vlan),
            enabled: true,
            allowed_sources: None,
            frames_per_second: 1000,
            max_unicast_frames_per_second: None,
            unicast_quota_bridge_only: false,
            block_dhcp_server: false,
            block_router_advertisement: false,
        }
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub received: u64,
    pub received_bytes: u64,
    pub forwarded: u64,
    pub forwarded_bytes: u64,
    pub dropped: u64,
    pub rate_limited: u64,
    pub mac_flaps: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub port: PortId,
    pub frame: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbEntry {
    pub vlan: VlanId,
    pub mac: Mac,
    pub port: PortId,
    pub last_seen_ms: u64,
}
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_ports: usize,
    pub max_fdb: usize,
    pub aging_ms: u64,
    pub flap_guard_ms: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_ports: 128,
            max_fdb: 4096,
            aging_ms: 300_000,
            flap_guard_ms: 5_000,
        }
    }
}

/// One instance is one isolated hub. ACL is a directional allowlist and empty
/// by default. No physical bridge is created or touched by this library.
pub struct Hub {
    ports: BTreeMap<PortId, Port>,
    acl: BTreeSet<(PortId, PortId)>,
    fdb: BTreeMap<(VlanId, Mac), FdbEntry>,
    // Lower bound on last_seen_ms, conservative after refresh or removal.
    oldest_seen_ms: u64,
    reserved: BTreeMap<(VlanId, Mac), PortId>,
    rate: BTreeMap<PortId, (u64, u32)>,
    unicast_rate: BTreeMap<PortId, (u64, u32)>,
    // Directional, independently accounted pairs; never creates an ACL.
    peer_unicast_rate: BTreeMap<(PortId, PortId), (u32, u64, u32)>,
    limits: Limits,
    last_time_ms: u64,
    stats: Stats,
}
impl Hub {
    pub fn new(limits: Limits) -> Self {
        Self {
            ports: BTreeMap::new(),
            acl: BTreeSet::new(),
            fdb: BTreeMap::new(),
            oldest_seen_ms: u64::MAX,
            reserved: BTreeMap::new(),
            rate: BTreeMap::new(),
            unicast_rate: BTreeMap::new(),
            peer_unicast_rate: BTreeMap::new(),
            limits,
            last_time_ms: 0,
            stats: Stats::default(),
        }
    }
    pub fn attach_port(&mut self, id: PortId, port: Port) -> Result<(), Error> {
        if self.ports.contains_key(&id) {
            return Err(Error::DuplicatePort);
        }
        if self.ports.len() >= self.limits.max_ports {
            return Err(Error::PortLimit);
        }
        validate_policy(&port.vlan)?;
        self.ports.insert(id, port);
        Ok(())
    }
    pub fn detach_port(&mut self, id: PortId) -> Result<(), Error> {
        self.ports.remove(&id).ok_or(Error::UnknownPort)?;
        self.fdb.retain(|_, entry| entry.port != id);
        self.reserved.retain(|_, port| *port != id);
        self.acl.retain(|&(from, to)| from != id && to != id);
        self.rate.remove(&id);
        self.unicast_rate.remove(&id);
        self.peer_unicast_rate.retain(|&(from, to), _| from != id && to != id);
        Ok(())
    }
    pub fn allow(&mut self, from: PortId, to: PortId) -> Result<(), Error> {
        if !self.ports.contains_key(&from) || !self.ports.contains_key(&to) {
            return Err(Error::UnknownPort);
        }
        self.acl.insert((from, to));
        Ok(())
    }
    pub fn deny(&mut self, from: PortId, to: PortId) {
        self.acl.remove(&(from, to));
    }
    /// Configure an existing permitted client pair without granting access.
    /// The caller must install this only from validated, signed policy.
    pub fn set_peer_unicast_quota(&mut self, from: PortId, to: PortId, limit: u32) -> Result<(), Error> {
        if from == to || !(1..=65536).contains(&limit)
            || !self.acl.contains(&(from, to))
            || !self.ports.get(&from).is_some_and(|p| p.kind == PortKind::Client)
            || !self.ports.get(&to).is_some_and(|p| p.kind == PortKind::Client)
            || !self.ports.get(&from).zip(self.ports.get(&to)).is_some_and(|(a, b)|
                matches!((&a.vlan, &b.vlan), (VlanPolicy::Access(x), VlanPolicy::Access(y)) if x == y))
            || self.peer_unicast_rate.contains_key(&(from, to))
            || self.peer_unicast_rate.len() >= 4096
        {
            return Err(Error::GuardDenied);
        }
        self.peer_unicast_rate.insert((from, to), (limit, 0, 0));
        Ok(())
    }
    /// True only when no virtual port is attached.
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    pub fn fdb(&self) -> Vec<FdbEntry> {
        self.fdb.values().cloned().collect()
    }
    pub fn clear_fdb(&mut self) {
        self.fdb.clear();
        self.oldest_seen_ms = u64::MAX;
    }
    /// Supprime uniquement les adresses apprises sur ce port, sans toucher aux ACL.
    pub fn forget_port(&mut self, id: PortId) -> Result<usize, Error> {
        if !self.ports.contains_key(&id) {
            return Err(Error::UnknownPort);
        }
        let before = self.fdb.len();
        self.fdb.retain(|_, entry| entry.port != id);
        Ok(before - self.fdb.len())
    }
    pub fn port(&self, id: PortId) -> Option<&Port> {
        self.ports.get(&id)
    }
    /// Reserve a signed source for its attached access port before forwarding.
    pub fn reserve_mac(&mut self, vlan: VlanId, mac: Mac, id: PortId) -> Result<(), Error> {
        let port = self.ports.get(&id).ok_or(Error::UnknownPort)?;
        if port.vlan != VlanPolicy::Access(vlan) {
            return Err(Error::VlanDenied);
        }
        let key = (vlan, mac);
        if self.reserved.contains_key(&key) || mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(Error::InvalidSource);
        }
        self.fdb.remove(&key);
        self.reserved.insert(key, id);
        Ok(())
    }
    pub fn forward(
        &mut self,
        ingress: PortId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<Vec<Delivery>, Error> {
        self.forward_accounted(ingress, frame, now_ms, false, None, None)
    }
    /// Only a live, admitted VPN destination can use the bridge's separate
    /// unicast quota. The caller checks admission in the same dispatch.
    pub fn forward_bridge(
        &mut self,
        ingress: PortId,
        frame: &[u8],
        now_ms: u64,
        admitted_destination: impl Fn(PortId) -> bool,
    ) -> Result<Vec<Delivery>, Error> {
        self.forward_accounted(ingress, frame, now_ms, false, Some(&admitted_destination), None)
    }

    /// Eligible peer quotas require reserved destination and two live L2 sessions.
    /// The caller checks both admissions under the same lock as dispatch.
    pub fn forward_peer(
        &mut self,
        ingress: PortId,
        frame: &[u8],
        now_ms: u64,
        admitted: impl Fn(PortId) -> bool,
    ) -> Result<Vec<Delivery>, Error> {
        self.forward_accounted(ingress, frame, now_ms, false, None, Some(&admitted))
    }

    /// A routed session with a reserved MAC has a static destination and
    /// does not need to publish a dynamic learned entry on the shared LAN.
    pub fn forward_routed(
        &mut self,
        ingress: PortId,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<Vec<Delivery>, Error> {
        self.forward_accounted(ingress, frame, now_ms, true, None, None)
    }
    fn forward_accounted(
        &mut self,
        ingress: PortId,
        frame: &[u8],
        now_ms: u64,
        routed: bool,
        bridge_admitted: Option<&dyn Fn(PortId) -> bool>,
        peer_admitted: Option<&dyn Fn(PortId) -> bool>,
    ) -> Result<Vec<Delivery>, Error> {
        self.stats.received = self.stats.received.saturating_add(1);
        self.stats.received_bytes = self.stats.received_bytes.saturating_add(frame.len() as u64);
        let result = self.forward_inner(ingress, frame, now_ms, routed, bridge_admitted, peer_admitted);
        match &result {
            Ok(deliveries) => {
                self.stats.forwarded = self.stats.forwarded.saturating_add(deliveries.len() as u64);
                for delivery in deliveries {
                    self.stats.forwarded_bytes = self
                        .stats
                        .forwarded_bytes
                        .saturating_add(delivery.frame.len() as u64);
                }
            }
            Err(error) => {
                self.stats.dropped = self.stats.dropped.saturating_add(1);
                if *error == Error::RateLimited {
                    self.stats.rate_limited = self.stats.rate_limited.saturating_add(1);
                }
                if *error == Error::MacFlap {
                    self.stats.mac_flaps = self.stats.mac_flaps.saturating_add(1);
                }
            }
        }
        result
    }
    fn forward_inner(
        &mut self,
        ingress: PortId,
        frame: &[u8],
        now_ms: u64,
        routed: bool,
        bridge_admitted: Option<&dyn Fn(PortId) -> bool>,
        peer_admitted: Option<&dyn Fn(PortId) -> bool>,
    ) -> Result<Vec<Delivery>, Error> {
        if now_ms < self.last_time_ms {
            return Err(Error::TimeWentBackwards);
        }
        self.last_time_ms = now_ms;
        let info = parse_frame(frame)?;
        let port = self.ports.get(&ingress).ok_or(Error::UnknownPort)?;
        if !port.enabled {
            return Err(Error::PortDisabled);
        }
        if port
            .allowed_sources
            .as_ref()
            .is_some_and(|allowed| !allowed.contains(&info.source))
        {
            return Err(Error::MacSpoof);
        }
        let vlan = ingress_vlan(&port.vlan, info.vlan)?;
        let source_key = (vlan, info.source);
        let reserved = self.reserved.get(&source_key);
        if reserved.is_some_and(|owner| *owner != ingress) {
            return Err(Error::MacSpoof);
        }
        check_guards(
            frame,
            &info,
            port.block_dhcp_server,
            port.block_router_advertisement,
        )?;
        let unicast_limit = port.max_unicast_frames_per_second;
        let ordinary_limit = port.frames_per_second;
        let destination_key = (vlan, info.destination);
        let (reserved_destination, target) = if info.destination[0] & 1 == 0 {
            let reserved_destination = self.reserved.get(&destination_key).copied();
            let target = reserved_destination.or_else(|| {
                self.fdb
                    .get(&destination_key)
                    .filter(|entry| {
                        now_ms.saturating_sub(entry.last_seen_ms) < self.limits.aging_ms
                    })
                    .map(|entry| entry.port)
            });
            (reserved_destination, target)
        } else {
            (None, None)
        };
        let known_unicast = unicast_limit.is_some()
            && target.is_some_and(|target| {
                target != ingress
                    && self.acl.contains(&(ingress, target))
                    && self.ports.get(&target).is_some_and(|output| {
                        output.enabled && egress_tagged(&output.vlan, vlan).is_some()
                            && (!port.unicast_quota_bridge_only || output.kind == PortKind::Bridge)
                    })
                    && (port.kind != PortKind::Bridge
                        || reserved_destination == Some(target)
                            && bridge_admitted.is_some_and(|admitted| admitted(target)))
            });
        let peer_target = target.filter(|&target| {
            port.kind == PortKind::Client
                && target != ingress
                && reserved == Some(&ingress)
                && reserved_destination == Some(target)
                && self.acl.contains(&(ingress, target))
                && self.ports.get(&target).is_some_and(|output| output.kind == PortKind::Client
                    && output.enabled && egress_tagged(&output.vlan, vlan).is_some())
                && peer_admitted.is_some_and(|admitted| admitted(ingress) && admitted(target))
                && self.peer_unicast_rate.contains_key(&(ingress, target))
        });
        if let Some(target) = peer_target {
            let rate = self.peer_unicast_rate.get_mut(&(ingress, target)).expect("pair exists");
            if now_ms.saturating_sub(rate.1) >= 1000 { rate.1 = now_ms; rate.2 = 0; }
            if rate.2 >= rate.0 { return Err(Error::RateLimited); }
            rate.2 += 1;
        } else {
            let (rates, rate_limit) = if known_unicast {
                (&mut self.unicast_rate, unicast_limit.unwrap())
            } else {
                (&mut self.rate, ordinary_limit)
            };
            let rate = rates.entry(ingress).or_insert((now_ms, 0));
            if now_ms.saturating_sub(rate.0) >= 1000 {
                *rate = (now_ms, 0);
            }
            if rate.1 >= rate_limit {
                return Err(Error::RateLimited);
            }
            rate.1 += 1;
        }
        // Ingress time is monotonic. A refresh can only postpone expiration,
        // so an early scan is safe and an entry can never outlive its deadline.
        if now_ms.saturating_sub(self.oldest_seen_ms) >= self.limits.aging_ms {
            let mut oldest = u64::MAX;
            self.fdb.retain(|_, entry| {
                if now_ms.saturating_sub(entry.last_seen_ms) >= self.limits.aging_ms {
                    return false;
                }
                oldest = oldest.min(entry.last_seen_ms);
                true
            });
            self.oldest_seen_ms = oldest;
        }
        if !(routed && reserved.is_some()) {
            let learn = if let Some(old) = self.fdb.get(&source_key) {
                if old.port != ingress
                    && now_ms.saturating_sub(old.last_seen_ms) < self.limits.flap_guard_ms
                {
                    // Fail closed for the incoming port, without changing the old owner.
                    if let Some(port) = self.ports.get_mut(&ingress) {
                        port.enabled = false;
                    }
                    return Err(Error::MacFlap);
                }
                true
            } else if self.fdb.len() >= self.limits.max_fdb {
                // A verified reservation already supplies the destination
                // mapping; a saturated dynamic FDB need not reject its owner.
                // Do not evict other entries or pretend it was learned.
                if reserved.is_none() { return Err(Error::FdbFull); }
                false
            } else {
                true
            };
            if learn {
                self.oldest_seen_ms = self.oldest_seen_ms.min(now_ms);
                self.fdb.insert(
                    source_key,
                    FdbEntry {
                        vlan,
                        mac: info.source,
                        port: ingress,
                        last_seen_ms: now_ms,
                    },
                );
            }
        }
        // A frame to its own source MAC never floods when the source is new.
        let target = if info.destination == info.source {
            Some(ingress)
        } else {
            target
        };
        let mut deliveries = Vec::new();
        let mut deliver = |id: PortId, output: &Port| {
            if id == ingress || !output.enabled || !self.acl.contains(&(ingress, id)) {
                return;
            }
            if let Some(tagged) = egress_tagged(&output.vlan, vlan) {
                deliveries.push(Delivery {
                    port: id,
                    frame: rewrite_vlan(frame, info.vlan.is_some(), vlan, tagged),
                });
            }
        };
        if let Some(id) = target {
            if let Some(output) = self.ports.get(&id) {
                deliver(id, output);
            }
        } else {
            for (&id, output) in &self.ports {
                deliver(id, output);
            }
        }
        Ok(deliveries)
    }
}
// Fail closed on malformed IP and unsupported IPv6 extension headers when a
// guard is enabled; a physical bridge must not rely on this prototype guard.
fn check_guards(frame: &[u8], info: &FrameInfo, dhcp: bool, ra: bool) -> Result<(), Error> {
    if !dhcp && !ra {
        return Ok(());
    }
    let offset = if info.vlan.is_some() { 18 } else { 14 };
    let packet = &frame[offset..];
    match info.ether_type {
        0x0800 if dhcp => {
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                return Err(Error::GuardDenied);
            }
            let header = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if header < 20 || total < header || total > packet.len() || fragment & 0x3fff != 0 {
                return Err(Error::GuardDenied);
            }
            if packet[9] == 17 {
                if total < header + 8 {
                    return Err(Error::GuardDenied);
                }
                if u16::from_be_bytes([packet[header], packet[header + 1]]) == 67 {
                    return Err(Error::GuardDenied);
                }
            }
        }
        0x86dd => {
            if packet.len() < 40 || packet[0] >> 4 != 6 {
                return Err(Error::GuardDenied);
            }
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if total > packet.len() {
                return Err(Error::GuardDenied);
            }
            let next = packet[6];
            if matches!(next, 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140) {
                return Err(Error::GuardDenied);
            }
            if ra && next == 58 {
                if total < 41 {
                    return Err(Error::GuardDenied);
                }
                if packet[40] == 134 {
                    return Err(Error::GuardDenied);
                }
            }
            if dhcp && next == 17 {
                if total < 48 {
                    return Err(Error::GuardDenied);
                }
                if u16::from_be_bytes([packet[40], packet[41]]) == 547 {
                    return Err(Error::GuardDenied);
                }
            }
        }
        _ => {}
    }
    Ok(())
}
fn valid_vlan(id: VlanId) -> bool {
    (1..=4094).contains(&id)
}
fn validate_policy(policy: &VlanPolicy) -> Result<(), Error> {
    match policy {
        VlanPolicy::Access(id) if valid_vlan(*id) => Ok(()),
        VlanPolicy::Trunk { allowed, pvid }
            if !allowed.is_empty()
                && allowed.iter().all(|v| valid_vlan(*v))
                && pvid.is_none_or(|v| allowed.contains(&v)) =>
        {
            Ok(())
        }
        _ => Err(Error::InvalidVlan),
    }
}
fn ingress_vlan(policy: &VlanPolicy, tag: Option<VlanId>) -> Result<VlanId, Error> {
    match (policy, tag) {
        (VlanPolicy::Access(v), None) => Ok(*v),
        (VlanPolicy::Trunk { allowed, .. }, Some(v)) if allowed.contains(&v) => Ok(v),
        (VlanPolicy::Trunk { pvid: Some(v), .. }, None) => Ok(*v),
        _ => Err(Error::VlanDenied),
    }
}
fn egress_tagged(policy: &VlanPolicy, vlan: VlanId) -> Option<bool> {
    match policy {
        VlanPolicy::Access(v) if *v == vlan => Some(false),
        VlanPolicy::Trunk { allowed, pvid } if allowed.contains(&vlan) => Some(*pvid != Some(vlan)),
        _ => None,
    }
}
fn rewrite_vlan(frame: &[u8], input_tagged: bool, vlan: VlanId, output_tagged: bool) -> Vec<u8> {
    match (input_tagged, output_tagged) {
        (true, false) => {
            let mut out = Vec::with_capacity(frame.len() - 4);
            out.extend_from_slice(&frame[..12]);
            out.extend_from_slice(&frame[16..]);
            if out.len() < 60 {
                out.resize(60, 0);
            }
            out
        }
        (false, true) => {
            let mut out = Vec::with_capacity(frame.len() + 4);
            out.extend_from_slice(&frame[..12]);
            out.extend_from_slice(&DOT1Q.to_be_bytes());
            out.extend_from_slice(&vlan.to_be_bytes());
            out.extend_from_slice(&frame[12..]);
            out
        }
        _ => frame.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mac(n: u8) -> Mac {
        [2, 0, 0, 0, 0, n]
    }
    fn frame(src: u8, dst: Mac, ty: u16) -> Vec<u8> {
        let mut f = vec![0; 60];
        f[..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&mac(src));
        f[12..14].copy_from_slice(&ty.to_be_bytes());
        f
    }
    fn hub() -> Hub {
        let mut h = Hub::new(Limits::default());
        for id in 1..=3 {
            h.attach_port(id, Port::access(PortKind::Client, 7))
                .unwrap();
        }
        for from in 1..=3 {
            for to in 1..=3 {
                if from != to {
                    h.allow(from, to).unwrap();
                }
            }
        }
        h
    }
    #[test]
    fn parser_bounds_tags_and_fuzz_inputs() {
        for len in 0..1600 {
            let mut input = vec![0; len];
            for (i, byte) in input.iter_mut().enumerate() {
                *byte = (i.wrapping_mul(37).wrapping_add(len) & 255) as u8;
            }
            let _ = parse_frame(&input);
        }
        let f = frame(1, mac(2), 0x0800);
        assert!(parse_frame(&f).is_ok());
        assert_eq!(parse_frame(&f[..59]), Err(Error::InvalidFrame));
        let tagged = rewrite_vlan(&f, false, 7, true);
        assert_eq!(parse_frame(&tagged).unwrap().vlan, Some(7));
        let mut invalid = tagged.clone();
        invalid[14] = 0x0f;
        invalid[15] = 0xff;
        assert_eq!(parse_frame(&invalid), Err(Error::InvalidVlan));
        let mut nested = tagged;
        nested[16..18].copy_from_slice(&DOT1Q.to_be_bytes());
        assert_eq!(parse_frame(&nested), Err(Error::StackedVlan));
    }
    #[test]
    fn acl_default_deny_learning_and_unicast() {
        let mut h = Hub::new(Limits::default());
        h.attach_port(1, Port::access(PortKind::Client, 7)).unwrap();
        h.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
        assert!(h
            .forward(1, &frame(1, [255; 6], 0x0806), 1)
            .unwrap()
            .is_empty());
        h.allow(1, 2).unwrap();
        h.allow(2, 1).unwrap();
        assert_eq!(
            h.forward(2, &frame(2, mac(1), 0x0800), 2).unwrap()[0].port,
            1
        );
        assert_eq!(
            h.forward(1, &frame(1, mac(2), 0x0800), 3).unwrap()[0].port,
            2
        );
        h.deny(1, 2);
        assert!(h
            .forward(1, &frame(1, mac(2), 0x0800), 4)
            .unwrap()
            .is_empty());
    }
    #[test]
    fn forgetting_a_port_preserves_other_entries_ports_and_acl() {
        let mut h = hub();
        h.forward(1, &frame(1, [255; 6], 0x0806), 1).unwrap();
        h.forward(2, &frame(2, mac(1), 0x0806), 2).unwrap();
        assert_eq!(h.forget_port(2), Ok(1));
        assert_eq!(h.fdb().len(), 1);
        assert_eq!(h.fdb()[0].port, 1);
        assert!(h.port(2).is_some());
        assert_eq!(
            h.forward(2, &frame(2, mac(1), 0x0806), 3).unwrap()[0].port,
            1
        );
        assert_eq!(h.forget_port(99), Err(Error::UnknownPort));
    }
    #[test]
    fn arp_icmp_broadcast_multicast_and_isolation() {
        let mut a = hub();
        let mut b = hub();
        assert_eq!(
            a.forward(1, &frame(1, [255; 6], 0x0806), 10).unwrap().len(),
            2
        );
        assert_eq!(
            a.forward(2, &frame(2, mac(1), 0x0806), 11).unwrap()[0].port,
            1
        );
        let icmp_echo = frame(1, mac(2), 0x0800);
        assert_eq!(
            a.forward(1, &icmp_echo, 12)
                .unwrap()
                .iter()
                .map(|d| d.port)
                .collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(
            a.forward(1, &frame(1, [1, 0, 94, 0, 0, 1], 0x0800), 13)
                .unwrap()
                .len(),
            2
        );
        assert!(b.fdb().is_empty());
        assert_eq!(b.forward(1, &icmp_echo, 14).unwrap().len(), 2); // unknown within a different hub
        assert_ne!(a.fdb(), b.fdb());
    }
    #[test]
    fn vlan_access_trunk_prevents_tag_injection_and_rewrites() {
        let mut h = Hub::new(Limits::default());
        h.attach_port(1, Port::access(PortKind::Client, 7)).unwrap();
        h.attach_port(
            2,
            Port {
                vlan: VlanPolicy::Trunk {
                    allowed: [7, 8].into_iter().collect(),
                    pvid: None,
                },
                ..Port::access(PortKind::Cascade, 7)
            },
        )
        .unwrap();
        h.attach_port(3, Port::access(PortKind::Client, 8)).unwrap();
        h.allow(1, 2).unwrap();
        h.allow(1, 3).unwrap();
        h.allow(2, 1).unwrap();
        let f = frame(1, [255; 6], 0x0806);
        let result = h.forward(1, &f, 1).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(parse_frame(&result[0].frame).unwrap().vlan, Some(7));
        assert_eq!(h.forward(1, &result[0].frame, 2), Err(Error::VlanDenied));
        let incoming = rewrite_vlan(&frame(2, mac(1), 0x0800), false, 7, true);
        assert_eq!(
            parse_frame(&h.forward(2, &incoming, 3).unwrap()[0].frame)
                .unwrap()
                .vlan,
            None
        );
        let forbidden = rewrite_vlan(&frame(2, mac(1), 0x0800), false, 9, true);
        assert_eq!(h.forward(2, &forbidden, 4), Err(Error::VlanDenied));
    }
    #[test]
    fn limits_aging_flap_and_clock() {
        let mut h = Hub::new(Limits {
            max_ports: 2,
            max_fdb: 1,
            aging_ms: 100,
            flap_guard_ms: 20,
        });
        h.attach_port(1, Port::access(PortKind::Client, 7)).unwrap();
        h.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
        assert_eq!(
            h.attach_port(3, Port::access(PortKind::Client, 7)),
            Err(Error::PortLimit)
        );
        h.forward(1, &frame(1, [255; 6], 0x0806), 10).unwrap();
        assert_eq!(
            h.forward(2, &frame(2, [255; 6], 0x0806), 11),
            Err(Error::FdbFull)
        );
        assert_eq!(
            h.forward(2, &frame(1, [255; 6], 0x0806), 12),
            Err(Error::MacFlap)
        );
        assert!(!h.port(2).unwrap().enabled);
        assert_eq!(
            h.forward(1, &frame(1, [255; 6], 0x0806), 11),
            Err(Error::TimeWentBackwards)
        );
        h.forward(1, &frame(3, [255; 6], 0x0806), 111).unwrap();
        assert_eq!(h.fdb()[0].mac, mac(3));
    }
    #[test]
    fn aging_handles_refresh_expiry_and_known_unicast_without_flooding() {
        let mut h = Hub::new(Limits {
            max_fdb: 3,
            aging_ms: 100,
            ..Limits::default()
        });
        for port in 1..=4 {
            h.attach_port(port, Port::access(PortKind::Client, 7)).unwrap();
        }
        h.allow(1, 2).unwrap();
        h.allow(1, 3).unwrap();
        let to_first = frame(2, mac(1), 0x0800);
        let to_second = frame(1, mac(2), 0x0800);
        let flood = frame(3, [255; 6], 0x0806);
        h.forward(2, &to_first, 0).unwrap();
        h.forward(3, &flood, 30).unwrap();
        h.forward(2, &to_first, 75).unwrap();
        for now in [99, 100, 129] {
            let delivered = h.forward(1, &to_second, now).unwrap();
            assert_eq!(delivered.len(), 1);
            assert_eq!(delivered[0].port, 2);
            assert_eq!(h.fdb().len(), 3);
        }
        h.forward(4, &frame(4, mac(2), 0x0800), 130).unwrap();
        assert_eq!(h.fdb().iter().map(|e| e.mac).collect::<Vec<_>>(), [mac(1), mac(2), mac(4)]);
        h.deny(1, 2);
        assert!(h.forward(1, &to_second, 174).unwrap().is_empty());
        h.allow(1, 2).unwrap();
        let delivered = h.forward(1, &to_second, 175).unwrap();
        assert_eq!(delivered.iter().map(|d| d.port).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(h.fdb().len(), 2);
        h.forget_port(4).unwrap();
        h.clear_fdb();
        h.forward(2, &to_first, u64::MAX - 100).unwrap();
        assert_eq!(h.forward(1, &to_second, u64::MAX - 1).unwrap().len(), 1);
        assert_eq!(h.forward(1, &to_second, u64::MAX).unwrap().len(), 2);
        assert_eq!(h.fdb().len(), 1);
    }

    #[test]
    fn rate_guard_and_source_allowlist() {
        let mut h = Hub::new(Limits::default());
        let mut p = Port::access(PortKind::Client, 1);
        p.frames_per_second = 1;
        p.allowed_sources = Some([mac(1)].into_iter().collect());
        h.attach_port(1, p).unwrap();
        assert_eq!(
            h.forward(1, &frame(2, [255; 6], 0x0806), 0),
            Err(Error::MacSpoof)
        );
        h.forward(1, &frame(1, [255; 6], 0x0806), 0).unwrap();
        assert_eq!(
            h.forward(1, &frame(1, [255; 6], 0x0806), 1),
            Err(Error::RateLimited)
        );
        h.forward(1, &frame(1, [255; 6], 0x0806), 1000).unwrap();
        assert_eq!(h.stats().rate_limited, 1);
    }

    #[test]
    fn signed_quota_buckets_preserve_flood_and_legacy_limits() {
        for quota in [None, Some(10_000)] {
            let mut h = Hub::new(Limits::default());
            let mut p = Port::access(PortKind::Client, 7);
            p.max_unicast_frames_per_second = quota;
            h.attach_port(1, p).unwrap();
            h.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
            h.allow(1, 2).unwrap();
            h.forward(2, &frame(2, [255; 6], 0x0806), 0).unwrap();
            let known = frame(1, mac(2), 0x0800);
            let count = quota.unwrap_or(1000);
            for _ in 0..count {
                assert_eq!(h.forward(1, &known, 1).unwrap().len(), 1);
            }
            assert_eq!(h.forward(1, &known, 1), Err(Error::RateLimited));
            if quota.is_some() {
                // Both kinds of group traffic and unknown unicast share the ordinary bucket.
                for i in 0..1000 {
                    let dst = match i % 3 {
                        0 => [255; 6],
                        1 => [1, 0, 94, 0, 0, 1],
                        _ => mac(9),
                    };
                    h.forward(1, &frame(1, dst, 0x0806), 1).unwrap();
                }
                assert_eq!(
                    h.forward(1, &frame(1, mac(9), 0x0806), 1),
                    Err(Error::RateLimited)
                );
                assert_eq!(h.stats().rate_limited, 2);
            }
        }
    }

    #[test]
    fn unicast_quota_does_not_bypass_vlan_acl_or_mac_guards() {
        let mut h = Hub::new(Limits::default());
        let mut p = Port::access(PortKind::Client, 7);
        p.max_unicast_frames_per_second = Some(10_000);
        h.attach_port(1, p).unwrap();
        h.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
        h.attach_port(3, Port::access(PortKind::Client, 8)).unwrap();
        h.forward(2, &frame(2, [255; 6], 0x0806), 0).unwrap();
        h.forward(3, &frame(3, [255; 6], 0x0806), 0).unwrap();
        let denied = frame(1, mac(2), 0x0800);
        for _ in 0..1000 {
            assert!(h.forward(1, &denied, 1).unwrap().is_empty());
        }
        assert_eq!(h.forward(1, &denied, 1), Err(Error::RateLimited));
        h.allow(1, 3).unwrap();
        assert!(h
            .forward(1, &frame(1, mac(3), 0x0800), 1001)
            .unwrap()
            .is_empty());
        let tagged = rewrite_vlan(&denied, false, 8, true);
        assert_eq!(h.forward(1, &tagged, 1001), Err(Error::VlanDenied));
        assert_eq!(
            h.forward(1, &frame(2, mac(3), 0x0800), 1001),
            Err(Error::MacFlap)
        );
        assert_eq!(h.stats().mac_flaps, 1);
    }

    #[test]
    fn expired_or_disabled_destination_uses_ordinary_quota() {
        for disabled in [false, true] {
            let mut h = Hub::new(Limits {
                aging_ms: 100,
                ..Limits::default()
            });
            let mut ingress = Port::access(PortKind::Client, 7);
            ingress.max_unicast_frames_per_second = Some(10_000);
            h.attach_port(1, ingress).unwrap();
            h.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
            h.allow(1, 2).unwrap();
            h.forward(2, &frame(2, [255; 6], 0x0806), 0).unwrap();
            if disabled {
                h.ports.get_mut(&2).unwrap().enabled = false;
            }
            let now = if disabled { 1 } else { 100 };
            let known = frame(1, mac(2), 0x0800);
            for _ in 0..1000 {
                let deliveries = h.forward(1, &known, now).unwrap();
                if disabled {
                    assert!(deliveries.is_empty());
                }
            }
            assert_eq!(h.forward(1, &known, now), Err(Error::RateLimited));
            assert_eq!(h.stats().rate_limited, 1);
        }
    }

    #[test]
    fn bridge_quota_requires_reserved_destination_and_keeps_vlan_and_acl_guards() {
        let mut hub = Hub::new(Limits::default());
        let mut bridge = Port::access(PortKind::Bridge, 7);
        bridge.frames_per_second = 1;
        bridge.max_unicast_frames_per_second = Some(3);
        hub.attach_port(1, bridge).unwrap();
        hub.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
        hub.allow(1, 2).unwrap();
        hub.forward(2, &frame(2, [255; 6], 0x0806), 0).unwrap();
        let packet = frame(1, mac(2), 0x0800);
        assert_eq!(hub.forward_bridge(1, &packet, 1, |_| true).unwrap().len(), 1);
        assert_eq!(hub.forward_bridge(1, &packet, 1, |_| true), Err(Error::RateLimited));

        hub.reserve_mac(7, mac(2), 2).unwrap();
        assert_eq!(hub.forward(1, &packet, 1), Err(Error::RateLimited));
        assert_eq!(hub.forward_bridge(1, &packet, 1, |target| target == 2).unwrap().len(), 1);
        assert_eq!(hub.forward_bridge(1, &rewrite_vlan(&packet, false, 8, true), 1, |_| true),
            Err(Error::VlanDenied));
        hub.deny(1, 2);
        assert_eq!(hub.forward_bridge(1, &packet, 1, |_| true), Err(Error::RateLimited));
    }

    #[test]
    fn subject_quota_does_not_accelerate_unicast_to_another_client() {
        let mut hub = Hub::new(Limits::default());
        let mut subject = Port::access(PortKind::Client, 7);
        subject.frames_per_second = 1;
        subject.max_unicast_frames_per_second = Some(2);
        subject.unicast_quota_bridge_only = true;
        hub.attach_port(1, subject).unwrap();
        hub.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
        hub.attach_port(3, Port::access(PortKind::Bridge, 7)).unwrap();
        hub.allow(1, 2).unwrap();
        hub.allow(1, 3).unwrap();
        for port in [2, 3] {
            hub.forward(port, &frame(port as u8, [255;6], 0x0806), 0).unwrap();
        }
        let peer = frame(1, mac(2), 0x0800);
        assert_eq!(hub.forward(1, &peer, 1).unwrap()[0].port, 2);
        assert_eq!(hub.forward(1, &peer, 1), Err(Error::RateLimited));
        let lan = frame(1, mac(3), 0x0800);
        assert_eq!(hub.forward(1, &lan, 1).unwrap()[0].port, 3);
        hub.deny(1, 3);
        assert_eq!(hub.forward(1, &lan, 1), Err(Error::RateLimited));
    }
}

#[cfg(test)]
mod peer_quota_tests {
    use super::*;

    fn mac(id: u8) -> Mac { [2, 0, 0, 0, 0, id] }
    fn frame(src: u8, dst: Mac) -> Vec<u8> {
        let mut f = vec![0; 60];
        f[..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&mac(src));
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f
    }
    fn hub() -> Hub {
        let mut h = Hub::new(Limits::default());
        for id in 1..=3 {
            let mut p = Port::access(PortKind::Client, 7);
            p.allowed_sources = Some([mac(id as u8)].into_iter().collect());
            p.max_unicast_frames_per_second = Some(7_000);
            p.unicast_quota_bridge_only = true;
            h.attach_port(id, p).unwrap();
            h.reserve_mac(7, mac(id as u8), id).unwrap();
        }
        for pair in [(1, 2), (2, 1), (1, 3)] { h.allow(pair.0, pair.1).unwrap(); }
        h
    }
    fn send(h: &mut Hub, from: u8, to: Mac, now: u64) -> Result<Vec<Delivery>, Error> {
        h.forward_peer(from.into(), &frame(from, to), now, |_| true)
    }
    #[test]
    fn directional_pairs_have_independent_exact_limits_and_ordinary_bucket() {
        let mut h = hub();
        h.set_peer_unicast_quota(1, 2, 1200).unwrap();
        h.set_peer_unicast_quota(1, 3, 1100).unwrap();
        for _ in 0..1200 { assert_eq!(send(&mut h, 1, mac(2), 1).unwrap()[0].port, 2); }
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
        for _ in 0..1100 { assert_eq!(send(&mut h, 1, mac(3), 1).unwrap()[0].port, 3); }
        assert_eq!(send(&mut h, 1, mac(3), 1), Err(Error::RateLimited));
        for _ in 0..1000 { assert_eq!(send(&mut h, 2, mac(1), 1).unwrap()[0].port, 1); }
        assert_eq!(send(&mut h, 2, mac(1), 1), Err(Error::RateLimited));
        for n in 0..1000 {
            let dst = match n % 3 { 0 => [255; 6], 1 => [1, 0, 94, 0, 0, 1], _ => mac(99) };
            send(&mut h, 1, dst, 1).unwrap();
        }
        assert_eq!(send(&mut h, 1, mac(99), 1), Err(Error::RateLimited));
        assert_eq!(send(&mut h, 1, mac(2), 1001).unwrap()[0].port, 2);
        h.set_peer_unicast_quota(2, 1, 1200).unwrap();
        for _ in 0..1200 { assert_eq!(send(&mut h, 2, mac(1), 1001).unwrap()[0].port, 1); }
        assert_eq!(send(&mut h, 2, mac(1), 1001), Err(Error::RateLimited));
    }

    #[test]
    fn requires_admission_reservation_acl_and_matching_vlan() {
        for missing in [1, 2] {
            let mut h = hub();
            h.set_peer_unicast_quota(1, 2, 1200).unwrap();
            for _ in 0..1000 {
                h.forward_peer(1, &frame(1, mac(2)), 1, |id| id != missing).unwrap();
            }
            assert_eq!(h.forward_peer(1, &frame(1, mac(2)), 1, |id| id != missing), Err(Error::RateLimited));
        }
        let mut h = hub();
        h.set_peer_unicast_quota(1, 2, 1200).unwrap();
        h.deny(1, 2);
        for _ in 0..1000 { assert!(send(&mut h, 1, mac(2), 1).unwrap().is_empty()); }
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
        let mut other_vlan = Hub::new(Limits::default());
        other_vlan.attach_port(1, Port::access(PortKind::Client, 7)).unwrap();
        other_vlan.attach_port(2, Port::access(PortKind::Client, 8)).unwrap();
        other_vlan.allow(1, 2).unwrap();
        other_vlan.reserve_mac(8, mac(2), 2).unwrap();
        assert_eq!(other_vlan.set_peer_unicast_quota(1, 2, 1200), Err(Error::GuardDenied));
        for _ in 0..1000 { assert!(send(&mut other_vlan, 1, mac(2), 1).unwrap().is_empty()); }
        assert_eq!(send(&mut other_vlan, 1, mac(2), 1), Err(Error::RateLimited));
        assert_eq!(send(&mut h, 9, mac(2), 1001), Err(Error::UnknownPort));
        assert_eq!(h.forward_peer(1, &frame(2, mac(2)), 1001, |_| true), Err(Error::MacSpoof));
    }

    #[test]
    fn learned_or_expired_fdb_and_detached_ports_cannot_enable_pair_quota() {
        let mut h = Hub::new(Limits { aging_ms: 10, ..Limits::default() });
        for id in 1..=2 { h.attach_port(id, Port::access(PortKind::Client, 7)).unwrap(); }
        h.allow(1, 2).unwrap();
        h.set_peer_unicast_quota(1, 2, 1200).unwrap();
        h.forward(2, &frame(2, [255; 6]), 0).unwrap();
        for _ in 0..1000 { send(&mut h, 1, mac(2), 1).unwrap(); }
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
        for _ in 0..1000 { send(&mut h, 1, mac(2), 1001).unwrap(); }
        assert_eq!(send(&mut h, 1, mac(2), 1001), Err(Error::RateLimited));
        h.detach_port(2).unwrap();
        h.attach_port(2, Port::access(PortKind::Client, 7)).unwrap();
        h.reserve_mac(7, mac(2), 2).unwrap();
        h.allow(1, 2).unwrap();
        for _ in 0..1000 { send(&mut h, 1, mac(2), 2001).unwrap(); }
        assert_eq!(send(&mut h, 1, mac(2), 2001), Err(Error::RateLimited));
    }

    #[test]
    fn both_source_and_destination_must_be_reserved() {
        let mut h = Hub::new(Limits::default());
        for id in 1..=2 { h.attach_port(id, Port::access(PortKind::Client, 7)).unwrap(); }
        h.reserve_mac(7, mac(2), 2).unwrap();
        h.allow(1, 2).unwrap();
        h.set_peer_unicast_quota(1, 2, 1200).unwrap();
        for _ in 0..1000 { send(&mut h, 1, mac(2), 1).unwrap(); }
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
        h.reserve_mac(7, mac(1), 1).unwrap();
        for _ in 0..1200 { assert_eq!(send(&mut h, 1, mac(2), 1).unwrap()[0].port, 2); }
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
    }

    #[test]
    fn quota_configuration_never_grants_acl_or_includes_a_bridge() {
        let mut h = hub();
        h.attach_port(4, Port::access(PortKind::Bridge, 7)).unwrap();
        h.allow(1, 4).unwrap();
        assert_eq!(h.set_peer_unicast_quota(1, 4, 1200), Err(Error::GuardDenied));
        assert_eq!(h.set_peer_unicast_quota(3, 2, 1200), Err(Error::GuardDenied));
        assert_eq!(h.set_peer_unicast_quota(1, 2, 0), Err(Error::GuardDenied));
        assert_eq!(h.set_peer_unicast_quota(1, 2, 65537), Err(Error::GuardDenied));
        assert_eq!(h.set_peer_unicast_quota(1, 1, 1200), Err(Error::GuardDenied));
        h.set_peer_unicast_quota(1, 2, 1200).unwrap();
        assert_eq!(h.set_peer_unicast_quota(1, 2, 1200), Err(Error::GuardDenied));
    }

    #[test]
    fn peer_and_bridge_quotas_are_independent() {
        let mut h = hub();
        let mut bridge = Port::access(PortKind::Bridge, 7);
        bridge.max_unicast_frames_per_second = Some(3);
        h.attach_port(4, bridge).unwrap();
        h.allow(1, 4).unwrap();
        h.allow(4, 1).unwrap();
        h.set_peer_unicast_quota(1, 2, 2).unwrap();
        h.forward(4, &frame(4, [255; 6]), 0).unwrap();
        for _ in 0..2 { assert_eq!(send(&mut h, 1, mac(2), 1).unwrap()[0].port, 2); }
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
        for _ in 0..7000 { assert_eq!(send(&mut h, 1, mac(4), 1).unwrap()[0].port, 4); }
        assert_eq!(send(&mut h, 1, mac(4), 1), Err(Error::RateLimited));
        for _ in 0..3 {
            assert_eq!(h.forward_bridge(4, &frame(4, mac(1)), 1, |id| id == 1).unwrap()[0].port, 1);
        }
        assert_eq!(h.forward_bridge(4, &frame(4, mac(1)), 1, |_| true), Err(Error::RateLimited));
    }

    #[test]
    fn destination_readmission_does_not_reset_the_pair_counter() {
        let mut h = hub();
        h.set_peer_unicast_quota(1, 2, 2).unwrap();
        assert_eq!(send(&mut h, 1, mac(2), 1).unwrap()[0].port, 2);
        assert_eq!(h.forward_peer(1, &frame(1, mac(2)), 1, |id| id != 2).unwrap()[0].port, 2);
        assert_eq!(send(&mut h, 1, mac(2), 1).unwrap()[0].port, 2);
        assert_eq!(send(&mut h, 1, mac(2), 1), Err(Error::RateLimited));
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    fn frame(kind: u16) -> Vec<u8> {
        let mut f = vec![0; 90];
        f[..6].copy_from_slice(&[255; 6]);
        f[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        f[12..14].copy_from_slice(&kind.to_be_bytes());
        f
    }
    #[test]
    fn guards_reject_rogue_servers_router_ads_and_fragment_bypasses() {
        let mut h = Hub::new(Limits::default());
        let mut p = Port::access(PortKind::Client, 1);
        p.block_dhcp_server = true;
        p.block_router_advertisement = true;
        h.attach_port(1, p).unwrap();
        let mut dhcp4 = frame(0x0800);
        dhcp4[14] = 0x45;
        dhcp4[16..18].copy_from_slice(&28u16.to_be_bytes());
        dhcp4[23] = 17;
        dhcp4[34..36].copy_from_slice(&67u16.to_be_bytes());
        assert_eq!(h.forward(1, &dhcp4, 0), Err(Error::GuardDenied));
        dhcp4[34..36].copy_from_slice(&68u16.to_be_bytes());
        assert!(h.forward(1, &dhcp4, 1).is_ok());
        dhcp4[20] = 0x20;
        assert_eq!(h.forward(1, &dhcp4, 2), Err(Error::GuardDenied));
        let mut ipv6 = frame(0x86dd);
        ipv6[14] = 0x60;
        ipv6[18..20].copy_from_slice(&8u16.to_be_bytes());
        ipv6[20] = 58;
        ipv6[54] = 134;
        assert_eq!(h.forward(1, &ipv6, 3), Err(Error::GuardDenied));
        ipv6[20] = 17;
        ipv6[54..56].copy_from_slice(&547u16.to_be_bytes());
        assert_eq!(h.forward(1, &ipv6, 4), Err(Error::GuardDenied));
        ipv6[20] = 44;
        assert_eq!(h.forward(1, &ipv6, 5), Err(Error::GuardDenied));
    }
}
