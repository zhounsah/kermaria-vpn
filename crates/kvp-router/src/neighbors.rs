//! LAB_ONLY neighbor cache. No frames are emitted and no network device is opened.
//! The trusted caller must validate ARP replies against an outstanding request and
//! the authenticated ingress binding before calling `learn`.
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighborError {
    Invalid,
    Full,
    ClockReversed,
}

#[derive(Clone, Copy)]
struct Entry {
    mac: [u8; 6],
    expires_at: u64,
}

pub struct NeighborCache {
    capacity: usize,
    lifetime: u64,
    last_time: u64,
    entries: BTreeMap<(String, Ipv4Addr), Entry>,
}

impl NeighborCache {
    pub fn new(capacity: usize, lifetime: u64) -> Result<Self, NeighborError> {
        if capacity == 0 || capacity > 4096 || lifetime == 0 {
            return Err(NeighborError::Invalid);
        }
        Ok(Self {
            capacity,
            lifetime,
            last_time: 0,
            entries: BTreeMap::new(),
        })
    }
    fn expire(&mut self, now: u64) -> Result<(), NeighborError> {
        if now < self.last_time {
            return Err(NeighborError::ClockReversed);
        }
        self.last_time = now;
        self.entries.retain(|_, value| value.expires_at > now);
        Ok(())
    }
    /// `interface` is resolved by a trusted server-side binding. Call only after
    /// checking a solicited ARP reply, sender IP/MAC and on-link authorization.
    pub fn learn(
        &mut self,
        interface: &str,
        ip: Ipv4Addr,
        mac: [u8; 6],
        now: u64,
    ) -> Result<(), NeighborError> {
        if !super::valid_id(interface) || !super::valid_unicast(ip) || !super::valid_mac(mac) {
            return Err(NeighborError::Invalid);
        }
        let expiry = now
            .checked_add(self.lifetime)
            .ok_or(NeighborError::Invalid)?;
        self.expire(now)?;
        let key = (interface.to_owned(), ip);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            return Err(NeighborError::Full);
        }
        self.entries.insert(
            key,
            Entry {
                mac,
                expires_at: expiry,
            },
        );
        Ok(())
    }
    pub fn lookup(
        &mut self,
        interface: &str,
        ip: Ipv4Addr,
        now: u64,
    ) -> Result<Option<[u8; 6]>, NeighborError> {
        self.expire(now)?;
        Ok(self.entries.get(&(interface.to_owned(), ip)).map(|e| e.mac))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scope_capacity_expiry_and_clock_fail_closed() {
        let mut c = NeighborCache::new(1, 10).unwrap();
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let mac = [2, 1, 2, 3, 4, 5];
        c.learn("a", ip, mac, 10).unwrap();
        assert_eq!(c.lookup("b", ip, 11), Ok(None));
        assert_eq!(c.learn("b", ip, mac, 11), Err(NeighborError::Full));
        assert_eq!(c.lookup("a", ip, 10), Err(NeighborError::ClockReversed));
        assert_eq!(c.lookup("a", ip, 20), Ok(None));
        c.learn("b", ip, mac, 20).unwrap();
        assert_eq!(c.lookup("b", ip, 20), Ok(Some(mac)));
        assert_eq!(c.learn("b", ip, [255; 6], 20), Err(NeighborError::Invalid));
    }
}
