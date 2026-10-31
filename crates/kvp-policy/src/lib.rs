//! LAB_ONLY: signed policy envelope and monotonic replay guard.
//! A production caller must use an atomic, durable implementation of `RevisionStore`.
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_DOCUMENT: usize = 1_048_576;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u16,
    pub lab_only: bool,
    pub organization_id: String,
    pub revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_sessions: u16,
    pub queue_capacity: u16,
    pub bindings: Vec<Binding>,
    pub revoked_subjects: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// Opaque identity established by the authenticated server, never a peer-provided claim.
    pub subject: String,
    pub hub_id: String,
    pub port_id: u32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("signature invalide")]
    Signature,
    #[error("politique invalide")]
    Invalid,
    #[error("politique hors de sa période de validité")]
    Time,
    #[error("politique périmée ou rejouée")]
    Replay,
    #[error("stockage anti-rejeu indisponible")]
    Store,
    #[error("identité ou périmètre refusé")]
    Denied,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Atomically compare and persist a strictly increasing revision for this organization.
/// Return false for equal or older revisions. Failure MUST leave admission closed.
/// The store must survive restarts and must not be shared across untrusted signers.
pub trait RevisionStore {
    fn advance(&mut self, organization: &str, revision: u64) -> Result<bool, Error>;
}

/// Volatile store for isolated tests only. Never use it for production anti-replay.
#[derive(Default)]
pub struct LabRevisionStore(BTreeMap<String, u64>);
impl RevisionStore for LabRevisionStore {
    fn advance(&mut self, organization: &str, revision: u64) -> Result<bool, Error> {
        if self
            .0
            .get(organization)
            .is_some_and(|&current| revision <= current)
        {
            return Ok(false);
        }
        self.0.insert(organization.to_owned(), revision);
        Ok(true)
    }
}

pub struct VerifiedPolicy(Policy);
impl VerifiedPolicy {
    /// Verifies original bytes before parsing. `now` is trusted Unix time; `expected_org`
    /// and `public_key` come from trusted local configuration, not the document.
    pub fn verify_and_commit(
        document: &[u8],
        signature: &[u8],
        public_key: &[u8],
        expected_org: &str,
        now: u64,
        store: &mut impl RevisionStore,
    ) -> Result<Self, Error> {
        if document.len() > MAX_DOCUMENT {
            return Err(Error::Invalid);
        }
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(document, signature)
            .map_err(|_| Error::Signature)?;
        let p: Policy = serde_json::from_slice(document).map_err(|_| Error::Invalid)?;
        if p.version != 2
            || !p.lab_only
            || !valid_id(&p.organization_id)
            || p.organization_id != expected_org
            || p.revision == 0
            || p.issued_at >= p.expires_at
            || p.max_sessions == 0
            || p.max_sessions > 256
            || p.queue_capacity == 0
            || p.queue_capacity > 128
            || p.bindings.len() > 256
            || p.revoked_subjects.len() > 256
        {
            return Err(Error::Invalid);
        }
        if now < p.issued_at || now >= p.expires_at {
            return Err(Error::Time);
        }
        let mut ports = BTreeSet::new();
        let mut identities = BTreeSet::new();
        for b in &p.bindings {
            if !valid_id(&b.subject)
                || !valid_id(&b.hub_id)
                || b.port_id == 0
                || !ports.insert((&b.hub_id, b.port_id))
                || !identities.insert((&b.subject, &b.hub_id))
            {
                return Err(Error::Invalid);
            }
        }
        let mut revoked = BTreeSet::new();
        for subject in &p.revoked_subjects {
            if !valid_id(subject) || !revoked.insert(subject) {
                return Err(Error::Invalid);
            }
        }
        if !store.advance(&p.organization_id, p.revision)? {
            return Err(Error::Replay);
        }
        Ok(Self(p))
    }
    /// Check time and revocation on every admission; existing sessions need explicit revalidation/closure.
    pub fn authorize(
        &self,
        organization: &str,
        hub: &str,
        subject: &str,
        now: u64,
    ) -> Result<&Binding, Error> {
        if now < self.0.issued_at || now >= self.0.expires_at {
            return Err(Error::Time);
        }
        if organization != self.0.organization_id
            || self.0.revoked_subjects.iter().any(|s| s == subject)
        {
            return Err(Error::Denied);
        }
        self.0
            .bindings
            .iter()
            .find(|b| b.hub_id == hub && b.subject == subject)
            .ok_or(Error::Denied)
    }
    pub fn policy(&self) -> &Policy {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn policy() -> Policy {
        Policy {
            version: 2,
            lab_only: true,
            organization_id: "org_a".into(),
            revision: 1,
            issued_at: 10,
            expires_at: 20,
            max_sessions: 2,
            queue_capacity: 4,
            bindings: vec![Binding {
                subject: "client_a".into(),
                hub_id: "hub_a".into(),
                port_id: 1,
            }],
            revoked_subjects: vec![],
        }
    }
    fn sign(p: &Policy, key: &Ed25519KeyPair) -> (Vec<u8>, Vec<u8>) {
        let bytes = serde_json::to_vec(p).unwrap();
        let sig = key.sign(&bytes).as_ref().to_vec();
        (bytes, sig)
    }
    fn key() -> Ed25519KeyPair {
        let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(bytes.as_ref()).unwrap()
    }
    #[test]
    fn verifies_signature_replay_time_and_scope() {
        let key = key();
        let mut store = LabRevisionStore::default();
        let p = policy();
        let (bytes, sig) = sign(&p, &key);
        let verified = VerifiedPolicy::verify_and_commit(
            &bytes,
            &sig,
            key.public_key().as_ref(),
            "org_a",
            10,
            &mut store,
        )
        .unwrap();
        assert!(verified.authorize("org_a", "hub_a", "client_a", 19).is_ok());
        assert!(matches!(
            verified.authorize("org_a", "hub_a", "client_a", 20),
            Err(Error::Time)
        ));
        assert!(matches!(
            verified.authorize("org_b", "hub_a", "client_a", 11),
            Err(Error::Denied)
        ));
        assert!(matches!(
            verified.authorize("org_a", "hub_b", "client_a", 11),
            Err(Error::Denied)
        ));
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &bytes,
                &sig,
                key.public_key().as_ref(),
                "org_a",
                11,
                &mut store
            ),
            Err(Error::Replay)
        ));
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &corrupt,
                &sig,
                key.public_key().as_ref(),
                "org_a",
                11,
                &mut store
            ),
            Err(Error::Signature)
        ));
    }
    #[test]
    fn revocation_quotas_and_fail_closed_storage() {
        let key = key();
        let mut store = LabRevisionStore::default();
        let mut p = policy();
        p.revoked_subjects.push("client_a".into());
        let (bytes, sig) = sign(&p, &key);
        let verified = VerifiedPolicy::verify_and_commit(
            &bytes,
            &sig,
            key.public_key().as_ref(),
            "org_a",
            11,
            &mut store,
        )
        .unwrap();
        assert!(matches!(
            verified.authorize("org_a", "hub_a", "client_a", 11),
            Err(Error::Denied)
        ));
        p.revision = 2;
        p.queue_capacity = 129;
        let (bytes, sig) = sign(&p, &key);
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &bytes,
                &sig,
                key.public_key().as_ref(),
                "org_a",
                11,
                &mut store
            ),
            Err(Error::Invalid)
        ));
        p.queue_capacity = 4;
        let (bytes, sig) = sign(&p, &key);
        struct Broken;
        impl RevisionStore for Broken {
            fn advance(&mut self, _: &str, _: u64) -> Result<bool, Error> {
                Err(Error::Store)
            }
        }
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &bytes,
                &sig,
                key.public_key().as_ref(),
                "org_a",
                11,
                &mut Broken
            ),
            Err(Error::Store)
        ));
        assert!(VerifiedPolicy::verify_and_commit(
            &bytes,
            &sig,
            key.public_key().as_ref(),
            "org_a",
            11,
            &mut store
        )
        .is_ok());
    }
}
