//! Bounded admission contract for a future trusted engine integration.
//!
//! No production authority implements this contract. Neither a signed grant,
//! the LAB registry, nor an OS handshake snapshot can construct a lease alone.
use crate::{provider_binding::verify_provider_selection, Peer};
use kvp_policy::{
    fingerprint, ProviderGrant, ProviderLayer, ProviderRequest, RevisionStore, VerifiedPolicy,
    WireGuardKeyRegistry,
};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub const MAX_LEASE_SECONDS: u64 = 30;

/// Immutable selection checked against the signed document and global registry.
/// Copies of this description carry no authority to configure a peer.
#[derive(Debug, PartialEq, Eq)]
pub struct AdmissionScope {
    grant: ProviderGrant,
    policy_sha256: String,
    peer: Peer,
}
impl AdmissionScope {
    pub fn grant(&self) -> &ProviderGrant {
        &self.grant
    }
    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }
    pub fn peer(&self) -> &Peer {
        &self.peer
    }
    pub fn public_key(&self) -> &[u8; 32] {
        &self.peer.public_key
    }
}

/// Result from the independently trusted authority, never accepted from a client
/// or deserialized as evidence. The authority must have verified all prerequisites
/// below for the exact scope, not just copied these public identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityEvidence {
    pub session_id: [u8; 32],
    pub epoch: u64,
    pub checked_at: u64,
    pub valid_until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    BindingDenied,
    AuthorityUnavailable,
    PossessionUnavailable,
    SessionUnavailable,
    RegistryUnavailable,
    InvalidEvidence,
    ExpiredOrClockRollback,
    Revoked,
}

/// Trusted integration boundary, deliberately without a permissive/default impl.
///
/// Implementations MUST own a globally exclusive, rollback-resistant reservation
/// for the key and exact scope for their whole borrowed lifetime. `check` and
/// `check_live` must be serialized with policy/revocation/session updates and
/// fail on uncertain ownership or persistence, even across organizations/hosts.
/// `check_live` MUST independently verify:
/// - the exact policy hash/revision is still effective (not just RevisionStore);
/// - a live mTLS session with possession of the grant's certificate, valid chain,
///   organization binding and current certificate/key revocation status;
/// - fresh authenticated possession of the exact WireGuard key, bound to that
///   session, scope and authority epoch, with verifier freshness/anti-replay.
///   A public key, client assertion or latest-handshakes timestamp is insufficient;
/// - resource ownership/fencing for this operation until the callback returns.
///
/// The returned session/epoch must remain identical throughout a lease. Clock
/// input must be trusted; checked_at is the time of this independent check.
/// Revocation must fence the datapath separately; polling this API alone cannot
/// retract already applied native configuration. Keep the owning reservation
/// until native teardown is verified, including after an admission error/Drop.
/// No such authority or native possession verifier ships in this crate.
pub trait AdmissionAuthority: WireGuardKeyRegistry {
    fn check_live(
        &mut self,
        scope: &AdmissionScope,
        now: u64,
    ) -> Result<AuthorityEvidence, AdmissionError>;
}

/// One-way local revocation; clones may be held by the engine's cancellation path.
/// This revokes authorization at the next gate, not an already active OS peer.
#[derive(Clone)]
pub struct RevocationHandle(Arc<AtomicBool>);
impl RevocationHandle {
    pub fn revoke(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Non-cloneable/non-serializable authorization gate retaining the authority's
/// exclusive mutable borrow. It never reports Connected and never configures OS.
#[must_use]
pub struct AdmissionLease<'a, A: AdmissionAuthority> {
    authority: &'a mut A,
    scope: AdmissionScope,
    certificate_der: Vec<u8>,
    evidence: AuthorityEvidence,
    expires_at: u64,
    deadline: Instant,
    last_now: u64,
    invalidated: bool,
    revoked: Arc<AtomicBool>,
}

impl<A: AdmissionAuthority> Drop for AdmissionLease<'_, A> {
    fn drop(&mut self) {
        // Only local authorization ends here. Native resource ownership remains
        // with the authority until the engine verifies teardown.
        self.revoked.store(true, Ordering::Release);
    }
}

/// Borrowed operation permit. The engine must apply its effective deadline and
/// cancellation to native work, including rollback on failure. It cannot be
/// constructed independently or retained beyond the synchronous callback.
///
/// ```compile_fail
/// use kvp_policy::{RevisionStore, VerifiedPolicy};
/// use kvp_wireguard::admission::{AdmissionAuthority, AdmissionLease, OperationAuthorization};
/// fn escape<'a, A: AdmissionAuthority>(
///     lease: &'a mut AdmissionLease<'_, A>, policy: &VerifiedPolicy,
///     store: &RevisionStore,
/// ) -> OperationAuthorization<'a> {
///     lease.with_authorization(policy, store, 20, |permit| permit).unwrap()
/// }
/// ```
pub struct OperationAuthorization<'a> {
    scope: &'a AdmissionScope,
    expires_at: u64,
    deadline: Instant,
    revoked: &'a AtomicBool,
}
impl OperationAuthorization<'_> {
    pub fn scope(&self) -> &AdmissionScope {
        self.scope
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
    pub fn is_current(&self) -> bool {
        !self.revoked.load(Ordering::Acquire) && Instant::now() < self.deadline
    }
}

fn check_evidence(e: AuthorityEvidence, now: u64) -> Result<(), AdmissionError> {
    if e.session_id == [0; 32] || e.epoch == 0 || e.checked_at != now || e.valid_until <= now {
        Err(AdmissionError::InvalidEvidence)
    } else {
        Ok(())
    }
}

// Project the trusted entry timestamp forward using actual monotonic elapsed
// time. Round UP because the timestamp has whole-second precision: a fractional
// elapsed second must not let evidence survive an integer expiry boundary.
// This may refuse early; it never treats the pre-callback timestamp as current.
fn elapsed_now(now: u64, started: Instant) -> Result<u64, AdmissionError> {
    let elapsed = Instant::now()
        .checked_duration_since(started)
        .ok_or(AdmissionError::ExpiredOrClockRollback)?;
    now.checked_add(elapsed.as_secs())
        .and_then(|value| value.checked_add(u64::from(elapsed.subsec_nanos() != 0)))
        .ok_or(AdmissionError::ExpiredOrClockRollback)
}

/// Issue only after exact signed binding, registry and independent live checks.
/// A LAB registry alone does not implement AdmissionAuthority. `now` must come
/// from the trusted engine clock. Neither checked_at nor now proves clock trust.
pub fn admit<'a, A: AdmissionAuthority>(
    policy: &VerifiedPolicy,
    request: &ProviderRequest<'_>,
    peer: &Peer,
    now: u64,
    store: &RevisionStore,
    authority: &'a mut A,
) -> Result<AdmissionLease<'a, A>, AdmissionError> {
    // Start the monotonic bound before any possibly slow authority call.
    let started = Instant::now();
    if request.layer != ProviderLayer::L3 {
        return Err(AdmissionError::BindingDenied);
    }
    let grant = verify_provider_selection(policy, request, peer, now, store, authority)
        .map_err(|_| AdmissionError::BindingDenied)?
        .clone();
    let scope = AdmissionScope {
        grant,
        policy_sha256: fingerprint(policy.document()),
        peer: peer.clone(),
    };
    let evidence = authority.check_live(&scope, now)?;
    check_evidence(evidence, now)?;
    let expires_at = now
        .saturating_add(MAX_LEASE_SECONDS)
        .min(scope.grant.policy_expires_at)
        .min(evidence.valid_until);
    if expires_at <= now {
        return Err(AdmissionError::ExpiredOrClockRollback);
    }
    let deadline = started + Duration::from_secs(expires_at - now);
    if Instant::now() >= deadline {
        return Err(AdmissionError::ExpiredOrClockRollback);
    }
    Ok(AdmissionLease {
        authority,
        scope,
        certificate_der: request.certificate_der.to_vec(),
        evidence,
        expires_at,
        deadline,
        last_now: now,
        invalidated: false,
        revoked: Arc::new(AtomicBool::new(false)),
    })
}

impl<A: AdmissionAuthority> AdmissionLease<'_, A> {
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn revocation_handle(&self) -> RevocationHandle {
        RevocationHandle(self.revoked.clone())
    }

    /// Recheck all gates before and after a synchronous engine operation. The callback
    /// receives only the exact signed selection, while the authority remains
    /// borrowed. No cached plan or callback return value conveys a new lease.
    /// The caller must enforce this gate for EVERY sensitive operation and bound
    /// its duration to expires_at; spawning detached work violates this contract.
    /// Any gate error or panic permanently closes this lease; no renewal is
    /// implicit. An error after the callback does not undo native side effects:
    /// the engine must tear them down under the retained owning reservation.
    /// Post-operation time is conservatively projected from trusted entry `now`
    /// and monotonic elapsed time, rounded up to seconds. The caller must sample
    /// `now` at entry; this does not replace its trusted clock or revocation source.
    pub fn with_authorization<T>(
        &mut self,
        policy: &VerifiedPolicy,
        store: &RevisionStore,
        now: u64,
        operation: impl FnOnce(OperationAuthorization<'_>) -> T,
    ) -> Result<T, AdmissionError> {
        if self.invalidated || self.revoked.load(Ordering::Acquire) {
            self.invalidated = true;
            return Err(AdmissionError::Revoked);
        }
        // Leave invalidated even on unwinding or any early error.
        self.invalidated = true;
        let started = Instant::now();
        if now < self.last_now || now >= self.expires_at || Instant::now() >= self.deadline {
            return Err(AdmissionError::ExpiredOrClockRollback);
        }
        if fingerprint(policy.document()) != self.scope.policy_sha256 {
            return Err(AdmissionError::BindingDenied);
        }
        let g = &self.scope.grant;
        let request = ProviderRequest {
            organization_id: &g.organization_id,
            certificate_der: &self.certificate_der,
            hub_id: &g.hub_id,
            port_id: g.port_id,
            provider_id: &g.provider_id,
            protocol: g.protocol,
            layer: g.layer,
            routes: &g.routes,
            dns: &g.dns,
        };
        verify_provider_selection(
            policy,
            &request,
            &self.scope.peer,
            now,
            store,
            self.authority,
        )
        .map_err(|_| AdmissionError::BindingDenied)?;
        let current = self.authority.check_live(&self.scope, now)?;
        check_evidence(current, now)?;
        if current.session_id != self.evidence.session_id || current.epoch != self.evidence.epoch {
            return Err(AdmissionError::InvalidEvidence);
        }
        // Revalidation may shorten but never extend the original lease.
        self.expires_at = self.expires_at.min(current.valid_until);
        self.deadline = self
            .deadline
            .min(started + Duration::from_secs(self.expires_at - now));
        if self.revoked.load(Ordering::Acquire) {
            return Err(AdmissionError::Revoked);
        }
        if Instant::now() >= self.deadline {
            return Err(AdmissionError::ExpiredOrClockRollback);
        }
        let result = operation(OperationAuthorization {
            scope: &self.scope,
            expires_at: self.expires_at,
            deadline: self.deadline,
            revoked: &self.revoked,
        });
        if self.revoked.load(Ordering::Acquire) {
            return Err(AdmissionError::Revoked);
        }
        if Instant::now() >= self.deadline {
            return Err(AdmissionError::ExpiredOrClockRollback);
        }
        // A callback can overlap a policy/session/registry update without using
        // the local cancellation handle. Never publish its result until the
        // independent authority and signed selection have BOTH been rechecked.
        // This detects loss; it does not undo native effects or fence a datapath.
        let after_now = elapsed_now(now, started)?;
        if after_now >= self.expires_at {
            return Err(AdmissionError::ExpiredOrClockRollback);
        }
        verify_provider_selection(
            policy,
            &request,
            &self.scope.peer,
            after_now,
            store,
            self.authority,
        )
        .map_err(|_| AdmissionError::BindingDenied)?;
        let after = self.authority.check_live(&self.scope, after_now)?;
        check_evidence(after, after_now)?;
        if after.session_id != self.evidence.session_id || after.epoch != self.evidence.epoch {
            return Err(AdmissionError::InvalidEvidence);
        }
        self.expires_at = self.expires_at.min(after.valid_until);
        self.deadline = self
            .deadline
            // Both policy and authority expiry refer to the ORIGINAL time
            // anchor; callback/verification time must never be added back.
            .min(started + Duration::from_secs(self.expires_at - now));
        if self.revoked.load(Ordering::Acquire) {
            return Err(AdmissionError::Revoked);
        }
        // Include time spent in the post-operation registry/authority checks.
        if elapsed_now(now, started)? >= self.expires_at || Instant::now() >= self.deadline {
            return Err(AdmissionError::ExpiredOrClockRollback);
        }
        self.last_now = now;
        self.invalidated = false;
        Ok(result)
    }
}
