//! LAB_ONLY signed provider/key binding. This module cannot admit a peer.
use crate::{observation::Snapshot, Peer};
use kvp_policy::{
    ProviderProtocol, ProviderRequest, RevisionStore, VerifiedPolicy, WireGuardKeyRegistry,
};
use std::collections::BTreeSet;

/// Signed-policy match only; it does not establish possession or ownership.
#[derive(Debug, PartialEq, Eq)]
pub struct ProviderBindingCandidate {
    pub policy_revision: u64,
    pub policy_expires_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProviderBindingError {
    Denied,
    HandshakePossessionUnavailable,
}

/// The registry must enforce global exclusivity, remain held across the future
/// operation, and be coupled to a trusted current-policy and revocation authority.
/// A positive result is a candidate only and does not permit peer configuration.
pub fn verify_provider_binding(
    policy: &VerifiedPolicy,
    request: &ProviderRequest<'_>,
    peer: &Peer,
    now: u64,
    store: &RevisionStore,
    registry: &mut impl WireGuardKeyRegistry,
) -> Result<ProviderBindingCandidate, ProviderBindingError> {
    if request.protocol != ProviderProtocol::Wireguard
        || request.organization_id != peer.organization
    {
        return Err(ProviderBindingError::Denied);
    }
    let signed_routes: BTreeSet<_> = request.routes.iter().map(|r| r.prefix.as_str()).collect();
    let peer_routes: BTreeSet<_> = peer
        .allowed_ips
        .iter()
        .map(|r| format!("{}/{}", r.network, r.length))
        .collect();
    if signed_routes.len() != request.routes.len()
        || signed_routes.len() != peer_routes.len()
        || !peer_routes
            .iter()
            .all(|r| signed_routes.contains(r.as_str()))
    {
        return Err(ProviderBindingError::Denied);
    }
    let grant = policy
        .verify_wireguard_provider_binding(request, &peer.public_key, now, store, registry)
        .map_err(|_| ProviderBindingError::Denied)?;
    Ok(ProviderBindingCandidate {
        policy_revision: grant.policy_revision,
        policy_expires_at: grant.policy_expires_at,
    })
}

/// A public `wg show latest-handshakes` snapshot can be forged or stale and has
/// no verifier challenge, certificate binding, policy epoch, or trusted ownership
/// attestation. Even a recent timestamp cannot establish possession for admission.
/// No currently implemented official observation supplies those guarantees.
pub fn attest_handshake_possession(
    _candidate: &ProviderBindingCandidate,
    _snapshot: &Snapshot,
) -> Result<(), ProviderBindingError> {
    Err(ProviderBindingError::HandshakePossessionUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observation::{PeerHandshake, Snapshot};
    #[test]
    fn configured_peer_or_any_handshake_timestamp_never_proves_possession() {
        let candidate = ProviderBindingCandidate {
            policy_revision: 1,
            policy_expires_at: 100,
        };
        for timestamp in [None, Some(1), Some(u64::MAX)] {
            let snapshot = Snapshot {
                peers: vec![PeerHandshake {
                    public_key: [1; 32],
                    last_handshake_unix: timestamp,
                }],
            };
            assert_eq!(
                attest_handshake_possession(&candidate, &snapshot),
                Err(ProviderBindingError::HandshakePossessionUnavailable)
            );
        }
        assert_eq!(
            attest_handshake_possession(&candidate, &Snapshot { peers: vec![] }),
            Err(ProviderBindingError::HandshakePossessionUnavailable)
        );
    }
}
