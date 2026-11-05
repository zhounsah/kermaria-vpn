//! LAB_ONLY pre-admission proof checks against a verified v2 policy.
//! A current signed WireGuard binding and key-revocation authority do not yet
//! exist in that policy. Consequently this API can only return a denial.
use crate::{valid_id, Peer};
use kvp_policy::VerifiedPolicy;
use ring::digest::{digest, SHA256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidRequest,
    PolicyTime,
    OrganizationMismatch,
    PrincipalRevoked,
    PrincipalNotBound,
    RouteNotGranted,
    /// The signed v2 policy does not bind this WireGuard key to the principal
    /// and has no authoritative WireGuard-key revocation status.
    MissingWireGuardBindingAndRevocation,
}

/// Check the existing signed policy gates. The caller must provide the current
/// effective policy from its trusted anti-rollback authority and a trusted clock;
/// a retained `VerifiedPolicy` alone does not prove currentness. Certificate DER
/// here identifies a principal; it does not prove possession, chain validity, or
/// online certificate revocation. This function never admits or configures peers.
pub fn verify_binding(
    policy: &VerifiedPolicy,
    peer: &Peer,
    principal_certificate_der: &[u8],
    hub: &str,
    port: u32,
    now: u64,
) -> Denial {
    let p = policy.policy();
    if principal_certificate_der.is_empty()
        || principal_certificate_der.len() > 8192
        || !valid_id(hub)
        || port == 0
        || peer.public_key == [0; 32]
    {
        return Denial::InvalidRequest;
    }
    if now < p.issued_at || now >= p.expires_at {
        return Denial::PolicyTime;
    }
    if peer.organization != p.organization_id {
        return Denial::OrganizationMismatch;
    }
    let fingerprint = digest(&SHA256, principal_certificate_der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    if p.revoked_subjects.contains(&fingerprint) {
        return Denial::PrincipalRevoked;
    }
    let binding = match policy.authorize(&peer.organization, hub, principal_certificate_der, now) {
        Ok(binding) if binding.port_id == port => binding,
        _ => return Denial::PrincipalNotBound,
    };
    let route_grant = p.router.as_ref().and_then(|router| {
        router.client_networks.iter().find(|grant| {
            grant.hub_id == binding.hub_id
                && grant.port_id == binding.port_id
                && grant.certificate_sha256 == fingerprint
        })
    });
    if !route_grant.is_some_and(|grant| {
        peer.allowed_ips.iter().all(|prefix| {
            grant
                .routes
                .iter()
                .any(|route| route.prefix == format!("{}/{}", prefix.network, prefix.length))
        })
    }) {
        return Denial::RouteNotGranted;
    }
    Denial::MissingWireGuardBindingAndRevocation
}
