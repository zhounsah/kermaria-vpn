//! LAB_ONLY: structural WireGuard peer proposal; no admission or backend.
//!
//! The current signed policy does not bind WireGuard keys. A validated proposal
//! is therefore never an authorization and must not be sent to a real backend.
//! No private keys are accepted. No network or driver operations are performed.
use std::{collections::BTreeSet, net::Ipv4Addr};

const MAX_PREFIXES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Prefix {
    network: Ipv4Addr,
    length: u8,
}

impl Prefix {
    /// Accept canonical RFC1918 IPv4 subnets only; default routes are excluded.
    pub fn new(network: Ipv4Addr, length: u8) -> Option<Self> {
        let bits = u32::from(network);
        if !(1..=32).contains(&length) {
            return None;
        }
        let mask = u32::MAX << (32 - length);
        let private = [
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
        ];
        if bits & !mask != 0
            || !private
                .iter()
                .any(|(base, n)| length >= *n && bits >> (32 - n) == u32::from(*base) >> (32 - n))
        {
            return None;
        }
        Some(Self { network, length })
    }
}

/// A proposal, never evidence that the key belongs to the organization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Peer {
    organization: String,
    public_key: [u8; 32],
    allowed_ips: Vec<Prefix>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidOrganization,
    InvalidKey,
    InvalidAllowedIps,
    ScopeMismatch,
    NotGranted,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

impl Peer {
    /// Structural validation only. The separate allowed list must be obtained
    /// from authoritative policy; this module does not authenticate it.
    pub fn propose(
        organization: &str,
        public_key: [u8; 32],
        allowed_ips: Vec<Prefix>,
        policy_organization: &str,
        policy_allowed: &[Prefix],
    ) -> Result<Self, Error> {
        if !valid_id(organization) || !valid_id(policy_organization) {
            return Err(Error::InvalidOrganization);
        }
        if organization != policy_organization {
            return Err(Error::ScopeMismatch);
        }
        if public_key == [0; 32] {
            return Err(Error::InvalidKey);
        }
        let distinct: BTreeSet<_> = allowed_ips.iter().copied().collect();
        if allowed_ips.is_empty()
            || allowed_ips.len() > MAX_PREFIXES
            || distinct.len() != allowed_ips.len()
            || policy_allowed.len() > MAX_PREFIXES
        {
            return Err(Error::InvalidAllowedIps);
        }
        if allowed_ips.iter().any(|ip| !policy_allowed.contains(ip)) {
            return Err(Error::NotGranted);
        }
        Ok(Self {
            organization: organization.to_owned(),
            public_key,
            allowed_ips,
        })
    }
}

/// State of a removal attempt; local state is never proof of backend removal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationState {
    Pending,
    ConfirmedRemoved,
    Quarantine,
}

impl RevocationState {
    /// Only an independently authenticated, current, ownership-safe backend
    /// observation can justify `confirmed_absent`. Failure or uncertainty is
    /// quarantine; this function itself does not remove or block any traffic.
    pub fn after_removal(confirmed_absent: bool) -> Self {
        if confirmed_absent {
            Self::ConfirmedRemoved
        } else {
            Self::Quarantine
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn net(a: u8) -> Prefix {
        Prefix::new(Ipv4Addr::new(10, a, 0, 0), 16).unwrap()
    }
    #[test]
    fn scopes_and_exact_grants_are_required() {
        let permitted = [net(1)];
        assert!(Peer::propose("org-a", [1; 32], vec![net(1)], "org-a", &permitted).is_ok());
        assert_eq!(
            Peer::propose("org-b", [1; 32], vec![net(1)], "org-a", &permitted),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            Peer::propose("org-a", [1; 32], vec![net(2)], "org-a", &permitted),
            Err(Error::NotGranted)
        );
        assert_eq!(
            Peer::propose("org-a", [0; 32], vec![net(1)], "org-a", &permitted),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            Peer::propose("org-a", [1; 32], vec![net(1), net(1)], "org-a", &permitted),
            Err(Error::InvalidAllowedIps)
        );
        assert_eq!(
            Peer::propose("org-a", [1; 32], vec![], "org-a", &permitted),
            Err(Error::InvalidAllowedIps)
        );
        assert_eq!(
            Peer::propose(
                "org-a",
                [1; 32],
                (0..33).map(net).collect(),
                "org-a",
                &permitted
            ),
            Err(Error::InvalidAllowedIps)
        );
    }
    #[test]
    fn rejects_noncanonical_public_and_default_networks() {
        for (addr, len) in [
            ("0.0.0.0", 0),
            ("10.0.0.1", 24),
            ("8.8.8.0", 24),
            ("172.0.0.0", 8),
            ("192.168.0.0", 15),
        ] {
            assert_eq!(Prefix::new(addr.parse().unwrap(), len), None);
        }
        assert!(Prefix::new("172.16.0.0".parse().unwrap(), 12).is_some());
        assert!(Prefix::new("192.168.1.2".parse().unwrap(), 32).is_some());
    }
    #[test]
    fn uncertain_removal_is_quarantine() {
        assert_eq!(
            RevocationState::after_removal(false),
            RevocationState::Quarantine
        );
        assert_eq!(
            RevocationState::after_removal(true),
            RevocationState::ConfirmedRemoved
        );
    }
}
