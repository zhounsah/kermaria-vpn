//! LAB_ONLY pre-admission proof checks against a verified v2 policy.
//! The v2 policy alone cannot bind WireGuard keys: the legacy check denies.
//! The separate signed-grant check produces only a candidate and depends on an
//! externally supplied current-policy and durable anti-rollback authority.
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

/// Domain separator for the Ed25519 signed bytes: this prefix followed by the
/// exact UTF-8 JSON document, with no canonicalization or reserialization.
pub const SIGNING_DOMAIN: &[u8] = b"KVP-WIREGUARD-AUTH-V1\0";
const MAX_DOCUMENT: usize = 16_384;

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedGrant {
    version: u16,
    lab_only: bool,
    organization: String,
    principal: String,
    certificate_sha256: String,
    public_key: String,
    policy_sha256: String,
    policy_revision: u64,
    revision: u64,
    issued_at: u64,
    expires_at: u64,
    revoked: bool,
    hub: String,
    port: u32,
    allowed_ips: Vec<String>,
    acl: Vec<SignedAcl>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAcl {
    from_port: u32,
    to_port: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofError {
    InvalidDocument,
    InvalidSignature,
    ScopeMismatch,
    PolicyMismatch,
    InvalidTime,
    AclMismatch,
    KeyRevoked,
    ReplayOrAuthorityUnavailable,
    ExistingPolicy(Denial),
}

/// Informational pre-admission result, never a session, peer, or capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub policy_revision: u64,
    pub grant_revision: u64,
    pub expires_at: u64,
}

/// This authority must atomically establish that `policy_hash` is the current
/// effective signed policy for the organization and durably compare/commit the
/// grant revision and document hash for the (organization, principal) scope.
/// Lower revisions and same-revision different hashes must fail; exact replay
/// may succeed. It must fail on lost ownership, uncertainty, failed persistence,
/// rollback or unavailable current-policy state. This module ships no authority
/// implementation. All calls for a scope must be serialized, including policy
/// changes and revoked grants. A caller must re-check before any future action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GuardError;

pub trait CurrentPolicyAndReplayGuard {
    fn check_and_commit(
        &mut self,
        organization: &str,
        principal: &str,
        policy_hash: &[u8; 32],
        grant_revision: u64,
        grant_hash: &[u8; 32],
    ) -> Result<(), GuardError>;
}

/// All identity material and the organization-scoped signer key must come from
/// independently trusted authenticated sources, not from the signed document.
/// Certificate possession, validity/online revocation and currentness of the
/// trust key are external prerequisites. `now` must be a trusted clock.
pub struct ProofRequest<'a> {
    pub policy: &'a VerifiedPolicy,
    pub peer: &'a Peer,
    pub principal: &'a str,
    pub certificate_der: &'a [u8],
    pub hub: &'a str,
    pub port: u32,
    pub now: u64,
    pub trusted_signer: &'a [u8; 32],
}

fn hex_sha256(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn sha256_array(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

/// Verify a signed grant and advance the external anti-rollback authority.
/// There is intentionally no operation that turns this into admission.
pub fn verify_signed_binding(
    request: &ProofRequest<'_>,
    document: &[u8],
    signature: &[u8],
    guard: &mut impl CurrentPolicyAndReplayGuard,
) -> Result<Candidate, ProofError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if document.is_empty()
        || document.len() > MAX_DOCUMENT
        || signature.len() != 64
        || !valid_id(request.principal)
    {
        return Err(ProofError::InvalidDocument);
    }
    let mut signed = Vec::with_capacity(SIGNING_DOMAIN.len() + document.len());
    signed.extend_from_slice(SIGNING_DOMAIN);
    signed.extend_from_slice(document);
    UnparsedPublicKey::new(&ED25519, request.trusted_signer)
        .verify(&signed, signature)
        .map_err(|_| ProofError::InvalidSignature)?;
    let grant: SignedGrant =
        serde_json::from_slice(document).map_err(|_| ProofError::InvalidDocument)?;
    if grant.version != 1
        || !grant.lab_only
        || grant.revision == 0
        || grant.allowed_ips.is_empty()
        || grant.allowed_ips.len() > 32
        || grant.acl.is_empty()
        || grant.acl.len() > 64
    {
        return Err(ProofError::InvalidDocument);
    }
    let p = request.policy.policy();
    if grant.organization != request.peer.organization
        || grant.organization != p.organization_id
        || grant.principal != request.principal
        || grant.hub != request.hub
        || grant.port != request.port
        || grant.certificate_sha256 != hex_sha256(request.certificate_der)
        || grant.public_key != STANDARD.encode(request.peer.public_key)
    {
        return Err(ProofError::ScopeMismatch);
    }
    let policy_hash = sha256_array(request.policy.document());
    if grant.policy_revision != p.revision
        || grant.policy_sha256 != hex_sha256(request.policy.document())
    {
        return Err(ProofError::PolicyMismatch);
    }
    if grant.issued_at < p.issued_at
        || grant.issued_at >= grant.expires_at
        || grant.expires_at > p.expires_at
        || request.now < grant.issued_at
        || request.now >= grant.expires_at
    {
        return Err(ProofError::InvalidTime);
    }
    match verify_binding(
        request.policy,
        request.peer,
        request.certificate_der,
        request.hub,
        request.port,
        request.now,
    ) {
        Denial::MissingWireGuardBindingAndRevocation => {}
        other => return Err(ProofError::ExistingPolicy(other)),
    }
    let routes: BTreeSet<_> = grant.allowed_ips.iter().collect();
    let requested: BTreeSet<_> = request
        .peer
        .allowed_ips
        .iter()
        .map(|ip| format!("{}/{}", ip.network, ip.length))
        .collect();
    if routes.len() != grant.allowed_ips.len()
        || routes.iter().copied().cloned().collect::<BTreeSet<_>>() != requested
    {
        return Err(ProofError::ScopeMismatch);
    }
    let binding = p
        .bindings
        .iter()
        .find(|b| {
            b.hub_id == request.hub
                && b.port_id == request.port
                && b.certificate_der == request.certificate_der
        })
        .ok_or(ProofError::ScopeMismatch)?;
    let ingress = p
        .router
        .as_ref()
        .and_then(|r| {
            r.interfaces
                .iter()
                .find(|i| i.hub_id == binding.hub_id && i.vlan_id == binding.vlan_id)
        })
        .ok_or(ProofError::AclMismatch)?;
    let acl: BTreeSet<_> = grant.acl.iter().map(|a| (a.from_port, a.to_port)).collect();
    if acl.len() != grant.acl.len()
        || !acl.contains(&(request.port, ingress.port_id))
        || !acl.contains(&(ingress.port_id, request.port))
        || acl.iter().any(|(from, to)| {
            (*from != request.port && *to != request.port)
                || !p.rules.iter().any(|r| {
                    r.organization_id == grant.organization
                        && r.hub_id == grant.hub
                        && r.from_port == *from
                        && r.to_port == *to
                })
        })
    {
        return Err(ProofError::AclMismatch);
    }
    guard
        .check_and_commit(
            &grant.organization,
            &grant.principal,
            &policy_hash,
            grant.revision,
            &sha256_array(document),
        )
        .map_err(|_| ProofError::ReplayOrAuthorityUnavailable)?;
    if grant.revoked {
        return Err(ProofError::KeyRevoked);
    }
    Ok(Candidate {
        policy_revision: p.revision,
        grant_revision: grant.revision,
        expires_at: grant.expires_at,
    })
}
