//! Signed configuration checks for the fixed Linux LAB, never product admission.
use crate::{
    lab_key_registry::{LabKeyLease, RegistryAnchor},
    linux_lab_adapter::{
        LabError, LinuxLabPair, PreparedLinuxLabPair, Stage, TeardownEvidence, TrafficEvidence,
        ADDRESSES,
    },
    provider_binding::verify_provider_binding,
    Peer, Prefix,
};
use kvp_policy::{ProviderLayer, ProviderRequest, RevisionStore, VerifiedPolicy};

/// The caller supplies trusted current time, not a timestamp copied from policy.
/// Clock failure and backwards movement permanently close the bound LAB pair.
pub trait LabClock {
    fn now(&mut self) -> Result<u64, ClockUnavailable>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockUnavailable;

/// Wall clock from the OS. The bound guard detects observed backwards movement;
/// OS time integrity and discontinuities between checks remain LAB assumptions.
pub struct SystemLabClock;
impl LabClock for SystemLabClock {
    fn now(&mut self) -> Result<u64, ClockUnavailable> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_secs())
            .map_err(|_| ClockUnavailable)
    }
}

struct Authority<'a, A: RegistryAnchor, C: LabClock> {
    policy: &'a VerifiedPolicy,
    requests: [ProviderRequest<'a>; 2],
    store: &'a RevisionStore,
    lease: &'a mut LabKeyLease<A>,
    peers: [Peer; 2],
    clock: C,
    last_now: Option<u64>,
}
fn denied() -> LabError {
    LabError {
        stage: Stage::PolicyBinding,
        rollback: TeardownEvidence::default(),
    }
}

// Checks generated local key i against signed selector i and the exact /32
// which becomes AllowedIPs for that key on the OTHER device. No endpoint,
// next-hop, DNS or arbitrary route is copied into the native configuration.
fn peers_for_fixed_lab(
    keys: [[u8; 32]; 2],
    requests: &[ProviderRequest<'_>; 2],
) -> Result<[Peer; 2], LabError> {
    let [a, b] = requests;
    if keys[0] == keys[1]
        || a.organization_id != b.organization_id
        || a.hub_id != b.hub_id
        || a.provider_id != b.provider_id
        || a.port_id == b.port_id
        || a.certificate_der == b.certificate_der
    {
        return Err(denied());
    }
    let mut peers = Vec::with_capacity(2);
    for (i, request) in requests.iter().enumerate() {
        let address = ADDRESSES[i];
        if request.layer != ProviderLayer::L3
            || !request.dns.is_empty()
            || request.routes.len() != 1
            || request.routes[0].prefix != address
        {
            return Err(denied());
        }
        let prefix = Prefix::new(
            address
                .strip_suffix("/32")
                .ok_or_else(denied)?
                .parse()
                .map_err(|_| denied())?,
            32,
        )
        .ok_or_else(denied)?;
        peers.push(
            Peer::propose(
                request.organization_id,
                keys[i],
                vec![prefix],
                request.organization_id,
                &[prefix],
            )
            .map_err(|_| denied())?,
        );
    }
    peers.try_into().map_err(|_| denied())
}
impl<A: RegistryAnchor, C: LabClock> Authority<'_, A, C> {
    fn check(&mut self) -> Result<(), LabError> {
        let now = self.clock.now().map_err(|_| denied())?;
        if self.last_now.is_some_and(|last| now < last) || !self.policy.policy().lab_only {
            return Err(denied());
        }
        self.last_now = Some(now);
        for (request, peer) in self.requests.iter().zip(&self.peers) {
            verify_provider_binding(self.policy, request, peer, now, self.store, self.lease)
                .map_err(|_| denied())?;
        }
        Ok(())
    }
}

/// Holds the borrowed local key lock through configuration, traffic and cleanup.
/// This is a lab configuration guard, with no authenticated Kermaria session,
/// global registry, certificate possession or peer admission capability.
/// Field order ensures native cleanup precedes release of the lease on Drop.
pub struct PolicyBoundLinuxLabPair<'a, A: RegistryAnchor, C: LabClock> {
    pair: LinuxLabPair,
    authority: Authority<'a, A, C>,
    failed: bool,
}
impl PreparedLinuxLabPair {
    /// Activate only the existing fixed isolated LAB topology after exact signed
    /// matching of both freshly generated keys, selectors and /32 routes.
    /// Requests are in public_keys() order; an independent issuer must sign
    /// those keys after preparation. This API never issues or edits a policy.
    pub fn activate_signed_lab<'a, A: RegistryAnchor, C: LabClock>(
        self,
        policy: &'a VerifiedPolicy,
        requests: [ProviderRequest<'a>; 2],
        store: &'a RevisionStore,
        lease: &'a mut LabKeyLease<A>,
        clock: C,
    ) -> Result<PolicyBoundLinuxLabPair<'a, A, C>, LabError> {
        let peers = match peers_for_fixed_lab(self.public_keys(), &requests) {
            Ok(peers) => peers,
            Err(mut failure) => {
                let mut pair = self.pair;
                failure.rollback = pair.cleanup();
                return Err(failure);
            }
        };
        let mut authority = Authority {
            policy,
            requests,
            store,
            lease,
            peers,
            clock,
            last_now: None,
        };
        let PreparedLinuxLabPair { mut pair, keys } = self;
        let result = authority
            .check()
            .and_then(|_| pair.configure_checked(keys, None, &mut || authority.check()))
            .and_then(|_| authority.check());
        if let Err(mut failure) = result {
            failure.rollback = pair.cleanup();
            return Err(failure);
        }
        Ok(PolicyBoundLinuxLabPair {
            pair,
            authority,
            failed: false,
        })
    }
}
impl<A: RegistryAnchor, C: LabClock> PolicyBoundLinuxLabPair<'_, A, C> {
    /// Revalidate before AND after the bounded native traffic operation. A stale
    /// policy, failed anchor, clock rollback or lost ownership closes the pair.
    /// Checks are synchronous, not a continuous revocation/session monitor.
    pub fn exercise(&mut self) -> Result<TrafficEvidence, LabError> {
        if self.failed {
            return Err(denied());
        }
        let result = self
            .authority
            .check()
            .and_then(|_| self.pair.exercise_checked(&mut || self.authority.check()))
            .and_then(|evidence| self.authority.check().map(|_| evidence));
        if let Err(mut failure) = result {
            self.failed = true;
            failure.rollback = self.pair.cleanup();
            return Err(failure);
        }
        result
    }
    /// Cleanup needs owned native resources, not a still-authorized principal.
    /// Expiration/revocation therefore cannot prevent safe owned-resource cleanup.
    pub fn close(mut self) -> Result<TeardownEvidence, LabError> {
        let rollback = self.pair.cleanup();
        if rollback.verified() {
            Ok(rollback)
        } else {
            Err(LabError {
                stage: Stage::Teardown,
                rollback,
            })
        }
    }
}

#[cfg(test)]
#[path = "linux_policy_lab_tests.rs"]
mod tests;
