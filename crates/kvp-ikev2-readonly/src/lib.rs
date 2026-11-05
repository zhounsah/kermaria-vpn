//! LAB_ONLY: read-only IKEv2 preadmission evaluation. No RRAS provider or routing.
//!
//! All observations and the binding must come from independently authenticated,
//! authorized sources. This API does not authenticate them or establish IKEv2.
use kvp_policy::VerifiedPolicy;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    Active,
    Inactive,
    Unknown,
}

/// Caller-supplied observation, never evidence of authentication by itself.
pub struct Observation<'a> {
    pub organization_id: &'a str,
    pub session_id: &'a str,
    pub certificate_sha256: &'a str,
    pub state: SessionState,
    pub observed_at: u64,
}

/// Independently authorized mapping; must not be derived from the observation.
pub struct ExplicitBinding<'a> {
    pub organization_id: &'a str,
    pub session_id: &'a str,
    pub certificate_sha256: &'a str,
    pub hub_id: &'a str,
    pub port_id: u32,
    /// Exact canonical prefix from the signed route grant.
    pub route_prefix: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// A read-only candidate only; not a capability, route, or connected state.
    Candidate {
        policy_revision: u64,
    },
    Denied(Reason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    PolicyTime,
    StaleObservation,
    SessionNotActive,
    InvalidBinding,
    ScopeMismatch,
    Revoked,
    NoRouteGrant,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Evaluate one exact route against a previously verified LAB_ONLY policy.
/// `now` and `max_age` are seconds supplied by a trusted clock/configuration;
/// callers must discard this result on policy/session changes and re-evaluate.
/// This is not a replacement for certificate chain/revocation validation, an
/// authoritative current-policy check, or per-packet routing enforcement.
pub fn evaluate(
    policy: &VerifiedPolicy,
    observation: &Observation<'_>,
    binding: &ExplicitBinding<'_>,
    now: u64,
    max_age: u64,
) -> Decision {
    let p = policy.policy();
    if now < p.issued_at || now >= p.expires_at {
        return Decision::Denied(Reason::PolicyTime);
    }
    if max_age == 0
        || max_age > 300
        || observation.observed_at > now
        || now - observation.observed_at > max_age
    {
        return Decision::Denied(Reason::StaleObservation);
    }
    if observation.state != SessionState::Active {
        return Decision::Denied(Reason::SessionNotActive);
    }
    if !valid_id(binding.organization_id)
        || !valid_id(binding.session_id)
        || !valid_id(binding.hub_id)
        || binding.port_id == 0
        || !valid_digest(binding.certificate_sha256)
        || binding.route_prefix.is_empty()
    {
        return Decision::Denied(Reason::InvalidBinding);
    }
    if p.organization_id != binding.organization_id
        || observation.organization_id != binding.organization_id
        || observation.session_id != binding.session_id
        || observation.certificate_sha256 != binding.certificate_sha256
    {
        return Decision::Denied(Reason::ScopeMismatch);
    }
    if p.revoked_subjects
        .iter()
        .any(|fingerprint| fingerprint == binding.certificate_sha256)
    {
        return Decision::Denied(Reason::Revoked);
    }
    let granted = p.router.as_ref().is_some_and(|router| {
        router.client_networks.iter().any(|grant| {
            grant.hub_id == binding.hub_id
                && grant.port_id == binding.port_id
                && grant.certificate_sha256 == binding.certificate_sha256
                && grant
                    .routes
                    .iter()
                    .any(|route| route.prefix == binding.route_prefix)
        })
    });
    if !granted {
        return Decision::Denied(Reason::NoRouteGrant);
    }
    Decision::Candidate {
        policy_revision: p.revision,
    }
}
