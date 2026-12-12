//! A NEW installation authority, never a recovery/rotation of historical LAB trust.
//! Public approvals are exact-byte owner decisions pinned out of band, not inferred
//! from a config file. Independent checkpoint custody remains an operator duty.
use crate::{fingerprint, validate_document, VerifiedPolicy};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::fs::File;
use std::{collections::BTreeSet, fs::OpenOptions, io::Write, path::Path};
use thiserror::Error;

pub mod custody;
pub mod checkpoint_custodian;
pub const DOMAIN: &[u8] = b"KERMARIA-PRODUCTION-NEW-INSTALLATION-1\n";
const MODE: &str = "PRODUCTION_NEW_INSTALLATION";
const MAX_HISTORY: usize = 256;
const OWNER_APPROVAL_VERSION: u16 = 3;
const ORDINARY_STATEMENT_VERSION: u16 = 1;
const RECOVERY_STATEMENT_VERSION: u16 = 2;
const LEGACY_OWNER_APPROVAL_VERSION: u16 = 2;
const TRUST_ANCHOR_VERSION: u16 = 2;
/// Approval authorizes an action for at most four hours. Version 3 separately
/// pins the policy horizon; it does not extend access to the signing key.
pub const MAX_OWNER_APPROVAL_SECONDS: u64 = 4 * 60 * 60;
pub const MAX_POLICY_LIFETIME_SECONDS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid production authority document")]
    Invalid,
    #[error("exact owner approval missing or mismatched")]
    Approval,
    #[error("production trust isolation failed; historical continuity is unsupported")]
    Trust,
    #[error("legacy trust anchor is verification-only; explicit owner v2 provisioning required")]
    MigrationRequired,
    #[error("checkpoint, revision or chain replay/equivocation")]
    Replay,
    #[error("expired or future document; ordinary renewal requires a current base")]
    Time,
    #[error("revocation preservation failed")]
    Revocation,
    #[error("expired-policy recovery must preserve the deployment profile and all rights")]
    RecoveryScope,
    #[error("protected storage unavailable")]
    Storage,
    #[error("production signature invalid")]
    Signature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Operation {
    CreateIssuer,
    Genesis,
    Advance,
    RecoverExpired,
}

/// Filled and approved externally. No approval template in this repository is an
/// authorization. Its SHA256 must be supplied through a trusted owner channel.
/// Version 2 requires both owner-defined sets, including explicit empty arrays.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerApproval {
    pub version: u16,
    pub mode: String,
    pub operation: Operation,
    pub authority_id: String,
    pub organization_id: String,
    pub owner: String,
    pub custodian: String,
    pub approved_at: u64,
    pub expires_at: u64,
    pub policy_sha256: String,
    pub profile_sha256: String,
    pub public_key_sha256: Option<String>,
    pub base_checkpoint: Option<Checkpoint>,
    /// Explicit review of all applicable revocations. This is provenance, not a
    /// claim that the old authority's complete history has been recovered.
    pub revocation_review_sha256: String,
    pub excluded_authority_sha256: Vec<String>,
    pub required_revoked_subjects: Vec<String>,
    /// Version 3 explicitly separates policy expiry from the action deadline.
    /// Omit for v2 to preserve historical approval bytes and their four-hour cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_expires_at: Option<u64>,
}

/// Unforgeable by an ordinary caller without validating an exact owner record.
/// The trustworthiness of the supplied approval digest is an external boundary.
pub struct ApprovedAction {
    approval: OwnerApproval,
    sha256: String,
}
impl ApprovedAction {
    pub fn parse(
        bytes: &[u8],
        owner_pinned_sha256: &str,
        operation: Operation,
        now: u64,
    ) -> Result<Self, Error> {
        if bytes.len() > 65536
            || !hex(owner_pinned_sha256)
            || fingerprint(bytes) != owner_pinned_sha256
        {
            return Err(Error::Approval);
        }
        let a: OwnerApproval = serde_json::from_slice(bytes).map_err(|_| Error::Approval)?;
        let policy_window_valid = match a.version {
            LEGACY_OWNER_APPROVAL_VERSION => a.policy_expires_at.is_none(),
            OWNER_APPROVAL_VERSION => a.policy_expires_at.is_some_and(|expires| {
                expires >= a.expires_at && expires > a.approved_at
                    && expires - a.approved_at <= MAX_POLICY_LIFETIME_SECONDS
            }),
            _ => false,
        };
        if !policy_window_valid
            || a.mode != MODE
            || a.operation != operation
            || !crate::valid_id(&a.authority_id)
            || !crate::valid_id(&a.organization_id)
            || !crate::valid_id(&a.owner)
            || !crate::valid_id(&a.custodian)
            || !hex(&a.policy_sha256)
            || !hex(&a.profile_sha256)
            || !hex(&a.revocation_review_sha256)
            || a.approved_at > now
            || a.expires_at <= now
            || a.expires_at <= a.approved_at
            || a.expires_at - a.approved_at > MAX_OWNER_APPROVAL_SECONDS
            || !revocations(&a.excluded_authority_sha256)
            || !revocations(&a.required_revoked_subjects)
        {
            return Err(Error::Approval);
        }
        match operation {
            Operation::CreateIssuer
                if a.public_key_sha256.is_none() && a.base_checkpoint.is_none() =>
            {
                ()
            }
            Operation::Genesis
                if a.public_key_sha256.as_deref().is_some_and(hex)
                    && a.base_checkpoint.is_none() =>
            {
                ()
            }
            Operation::Advance | Operation::RecoverExpired
                if (operation == Operation::Advance || a.version == OWNER_APPROVAL_VERSION)
                    && a.public_key_sha256.as_deref().is_some_and(hex)
                    && a.base_checkpoint.as_ref().is_some_and(Checkpoint::valid) =>
            {
                ()
            }
            _ => return Err(Error::Approval),
        }
        if a.public_key_sha256.as_ref().is_some_and(|key| a.excluded_authority_sha256.contains(key)) {
            return Err(Error::Trust);
        }
        Ok(Self {
            approval: a,
            sha256: owner_pinned_sha256.to_owned(),
        })
    }
    pub fn ensure_issuer_allowed(&self, public_key: &[u8]) -> Result<(), Error> {
        if public_key.len() != 32 || self.approval.excluded_authority_sha256.contains(&fingerprint(public_key)) {
            return Err(Error::Trust);
        }
        Ok(())
    }
    pub fn operation(&self) -> Operation {
        self.approval.operation
    }
    pub fn public_key_sha256(&self) -> Option<&str> {
        self.approval.public_key_sha256.as_deref()
    }
    pub fn ensure_current(&self) -> Result<(), Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Time)?
            .as_secs();
        if now < self.approval.approved_at || now >= self.approval.expires_at {
            return Err(Error::Approval);
        }
        Ok(())
    }
    /// Actual Windows token SID for real custody, not a display name.
    pub fn custodian(&self) -> &str {
        &self.approval.custodian
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Public preflight, also mandatory before generating an issuer for a proposal.
pub fn check_proposal(approval: &ApprovedAction, document: &[u8], now: u64) -> Result<(), Error> {
    let a = &approval.approval;
    if a.approved_at > now || a.expires_at <= now || fingerprint(document) != a.policy_sha256 {
        return Err(Error::Approval);
    }
    let (p, _, _, _) =
        validate_document(document, &a.organization_id, now, false).map_err(policy_error)?;
    if p.issued_at < a.approved_at || p.expires_at > a.policy_expires_at.unwrap_or(a.expires_at) {
        return Err(Error::Approval);
    }
    if !includes(&p.revoked_subjects, &a.required_revoked_subjects) {
        return Err(Error::Revocation);
    }
    if !matches!(a.operation, Operation::Advance | Operation::RecoverExpired) && p.revision != 1 {
        return Err(Error::Replay);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub revision: u64,
    pub publication_sha256: String,
}
impl Checkpoint {
    fn valid(&self) -> bool {
        self.revision > 0 && hex(&self.publication_sha256)
    }
}

/// Provision separately from publications; never discover a key in an envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchor {
    pub version: u16,
    pub mode: String,
    pub authority_id: String,
    pub organization_id: String,
    pub issuer_public_key: Vec<u8>,
    pub genesis_sha256: String,
    /// Missing in provisioned v1 bytes: preserve as legacy verification-only.
    /// Never substitute an empty set or rewrite the independently pinned bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_authority_sha256: Option<Vec<String>>,
    pub required_revoked_subjects: Vec<String>,
}
impl TrustAnchor {
    pub fn validate(&self) -> Result<(), Error> {
        match (self.version, self.excluded_authority_sha256.as_deref()) {
            (1, None) => (), // Existing independently pinned v1 trust, read only.
            (TRUST_ANCHOR_VERSION, Some(excluded))
                if revocations(excluded)
                    && !excluded.contains(&fingerprint(&self.issuer_public_key)) => (),
            _ => return Err(Error::Trust),
        }
        if self.mode != MODE
            || !crate::valid_id(&self.authority_id)
            || !crate::valid_id(&self.organization_id)
            || self.issuer_public_key.len() != 32
            || !hex(&self.genesis_sha256)
            || !revocations(&self.required_revoked_subjects)
        {
            return Err(Error::Trust);
        }
        Ok(())
    }
    /// Writers must pass this before opening custody or publication storage.
    /// Reading a v1 anchor never supplies the missing owner constraints.
    pub fn validate_for_issuance(&self) -> Result<(), Error> {
        self.validate()?;
        if self.version != TRUST_ANCHOR_VERSION {
            return Err(Error::MigrationRequired);
        }
        Ok(())
    }
    fn issuance_exclusions(&self) -> Result<&[String], Error> {
        self.validate_for_issuance()?;
        self.excluded_authority_sha256.as_deref().ok_or(Error::MigrationRequired)
    }
}

/// Version 1 records ordinary continuity. Version 2 records approved recovery
/// after an expiry gap. Older verifiers reject a version 2 statement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub version: u16,
    pub mode: String,
    pub authority_id: String,
    pub organization_id: String,
    pub revision: u64,
    pub previous_sha256: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub profile_sha256: String,
    pub approval_sha256: String,
    pub owner: String,
    pub custodian: String,
    pub revocation_review_sha256: String,
    /// Raw v2 bytes/signature remain usable by the existing engine contract.
    pub policy_document: Vec<u8>,
    pub policy_signature: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub document: Vec<u8>,
    pub signature: Vec<u8>,
}
impl Publication {
    pub fn sha256(&self) -> String {
        fingerprint(&serde_json::to_vec(self).expect("serializable publication"))
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, Error> {
        let s: Statement = serde_json::from_slice(&self.document).map_err(|_| Error::Invalid)?;
        Ok(Checkpoint {
            revision: s.revision,
            publication_sha256: self.sha256(),
        })
    }
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn revocations(v: &[String]) -> bool {
    v.len() <= 256 && v.iter().all(|s| hex(s)) && v.iter().collect::<BTreeSet<_>>().len() == v.len()
}
fn same_set(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && includes(a, b)
}
fn includes(have: &[String], required: &[String]) -> bool {
    required.iter().all(|r| have.contains(r))
}
fn policy_error(e: crate::Error) -> Error {
    match e {
        crate::Error::Time => Error::Time,
        crate::Error::Signature => Error::Signature,
        _ => Error::Invalid,
    }
}

fn verify_one(p: &Publication, t: &TrustAnchor) -> Result<(Statement, VerifiedPolicy), Error> {
    if p.document.len() > 5_242_880 {
        return Err(Error::Invalid);
    }
    UnparsedPublicKey::new(&ED25519, &t.issuer_public_key)
        .verify(&[DOMAIN, &p.document].concat(), &p.signature)
        .map_err(|_| Error::Signature)?;
    let s: Statement = serde_json::from_slice(&p.document).map_err(|_| Error::Invalid)?;
    if !matches!(s.version, ORDINARY_STATEMENT_VERSION | RECOVERY_STATEMENT_VERSION)
        || s.mode != MODE
        || s.authority_id != t.authority_id
        || s.organization_id != t.organization_id
        || !hex(&s.previous_sha256)
        || !hex(&s.profile_sha256)
        || !hex(&s.approval_sha256)
        || !hex(&s.revocation_review_sha256)
        || !crate::valid_id(&s.owner)
        || !crate::valid_id(&s.custodian)
    {
        return Err(Error::Trust);
    }
    // Historical chain entries may be expired now; validate each at its signed
    // issue time. Only the last entry can authorize a current policy.
    let v = VerifiedPolicy::verify_active_candidate_readonly(
        &s.policy_document,
        &s.policy_signature,
        &t.issuer_public_key,
        &t.organization_id,
        s.issued_at,
        |_| Ok(()),
    )
    .map_err(policy_error)?;
    if v.policy().revision != s.revision
        || v.policy().issued_at != s.issued_at
        || v.policy().expires_at != s.expires_at
    {
        return Err(Error::Invalid);
    }
    if !includes(&v.policy().revoked_subjects, &t.required_revoked_subjects) {
        return Err(Error::Revocation);
    }
    Ok((s, v))
}

/// Requires the COMPLETE genesis chain and the EXACT current independent floor.
/// Advancing the external floor is a separate owner-controlled transaction; a
/// locally restored pair (anchor + floor) cannot prove freshness on its own.
pub fn verify_chain(
    history: &[Publication],
    trust: &TrustAnchor,
    checkpoint: &Checkpoint,
    expected_profile_sha256: &str,
    now: u64,
) -> Result<VerifiedPolicy, Error> {
    let (statement, policy) = verify_chain_tip(history, trust, checkpoint, expected_profile_sha256)?;
    if now < statement.issued_at || now >= statement.expires_at {
        return Err(Error::Time);
    }
    Ok(policy)
}

fn verify_chain_tip(
    history: &[Publication],
    trust: &TrustAnchor,
    checkpoint: &Checkpoint,
    expected_profile_sha256: &str,
) -> Result<(Statement, VerifiedPolicy), Error> {
    trust.validate()?;
    if history.is_empty()
        || history.len() > MAX_HISTORY
        || !checkpoint.valid()
        || !hex(expected_profile_sha256)
    {
        return Err(Error::Replay);
    }
    let mut previous: Option<(Statement, VerifiedPolicy)> = None;
    let mut previous_hash = "0".repeat(64);
    for (index, entry) in history.iter().enumerate() {
        let (s, v) = verify_one(entry, trust)?;
        if s.revision != (index as u64) + 1 || s.previous_sha256 != previous_hash {
            return Err(Error::Replay);
        }
        if index == 0
            && (s.version != ORDINARY_STATEMENT_VERSION || entry.sha256() != trust.genesis_sha256)
        {
            return Err(Error::Trust);
        }
        if let Some((old, policy)) = &previous {
            if s.version == RECOVERY_STATEMENT_VERSION {
                verify_recovery_scope(old, &s.profile_sha256, s.issued_at, &s.policy_document)?;
            } else if s.issued_at < old.issued_at || s.issued_at >= old.expires_at {
                return Err(Error::Time);
            }
            if !includes(
                &v.policy().revoked_subjects,
                &policy.policy().revoked_subjects,
            ) {
                return Err(Error::Revocation);
            }
        }
        previous_hash = entry.sha256();
        previous = Some((s, v));
    }
    let (s, v) = previous.ok_or(Error::Replay)?;
    if checkpoint.revision != s.revision || checkpoint.publication_sha256 != previous_hash {
        return Err(Error::Replay);
    }
    if s.profile_sha256 != expected_profile_sha256 {
        return Err(Error::Trust);
    }
    Ok((s, v))
}

fn verify_recovery_scope(
    old: &Statement,
    profile: &str,
    issued_at: u64,
    document: &[u8],
) -> Result<(), Error> {
    if issued_at < old.expires_at {
        return Err(Error::Time);
    }
    let normalize = |bytes| crate::SignedPolicyDocument::normalized_authorizations(bytes).map_err(policy_error);
    if profile != old.profile_sha256 || normalize(document)? != normalize(&old.policy_document)? {
        return Err(Error::RecoveryScope);
    }
    Ok(())
}

/// Preflight precedes key access. Only an explicitly approved recovery can
/// proceed from an expired base, with the same profile and policy permissions.
pub fn issue(
    approval: &ApprovedAction,
    policy_document: &[u8],
    history: &[Publication],
    trust: Option<&TrustAnchor>,
    now: u64,
    custody: impl FnOnce(
        &ApprovedAction,
        &mut dyn FnMut(&Ed25519KeyPair) -> Result<Publication, Error>,
    ) -> Result<Publication, Error>,
) -> Result<Publication, Error> {
    let a = &approval.approval;
    check_proposal(approval, policy_document, now)?;
    if a.approved_at > now || a.expires_at <= now || fingerprint(policy_document) != a.policy_sha256
    {
        return Err(Error::Approval);
    }
    let (policy, _, _, _) =
        validate_document(policy_document, &a.organization_id, now, false).map_err(policy_error)?;
    if policy.issued_at < a.approved_at || policy.expires_at > a.policy_expires_at.unwrap_or(a.expires_at) {
        return Err(Error::Approval);
    }
    if !includes(&policy.revoked_subjects, &a.required_revoked_subjects) {
        return Err(Error::Revocation);
    }
    let previous_sha256 = match a.operation {
        Operation::Genesis if history.is_empty() && trust.is_none() && policy.revision == 1 => {
            "0".repeat(64)
        }
        Operation::Advance | Operation::RecoverExpired => {
            let t = trust.ok_or(Error::Trust)?;
            let excluded = t.issuance_exclusions()?;
            if t.authority_id != a.authority_id
                || t.organization_id != a.organization_id
                || !same_set(excluded, &a.excluded_authority_sha256)
                || !same_set(&t.required_revoked_subjects, &a.required_revoked_subjects)
                || a.public_key_sha256.as_deref()
                    != Some(fingerprint(&t.issuer_public_key).as_str())
            {
                return Err(Error::Trust);
            }
            let floor = a.base_checkpoint.as_ref().ok_or(Error::Replay)?;
            let proposed_tip: Statement =
                serde_json::from_slice(&history.last().ok_or(Error::Replay)?.document)
                    .map_err(|_| Error::Invalid)?;
            let (last, old) = verify_chain_tip(history, t, floor, &proposed_tip.profile_sha256)?;
            if a.operation == Operation::RecoverExpired {
                if a.approved_at < last.expires_at {
                    return Err(Error::Time);
                }
                verify_recovery_scope(&last, &a.profile_sha256, policy.issued_at, policy_document)?;
            } else if now < last.issued_at || now >= last.expires_at {
                return Err(Error::Time);
            }
            if old.policy().revision.checked_add(1) != Some(policy.revision) {
                return Err(Error::Replay);
            }
            if policy.issued_at < old.policy().issued_at {
                return Err(Error::Time);
            }
            if !includes(&policy.revoked_subjects, &old.policy().revoked_subjects) {
                return Err(Error::Revocation);
            }
            floor.publication_sha256.clone()
        }
        _ => return Err(Error::Approval),
    };
    if history.len() >= MAX_HISTORY {
        return Err(Error::Storage);
    }
    custody(approval, &mut |key| {
        if a.public_key_sha256.as_deref() != Some(fingerprint(key.public_key().as_ref()).as_str())
            || approval.ensure_issuer_allowed(key.public_key().as_ref()).is_err()
        {
            return Err(Error::Trust);
        }
        let sig = key.sign(policy_document);
        // Reuse the actual engine verifier, preserving all v2 grants and checks.
        VerifiedPolicy::verify_active_candidate_readonly(
            policy_document,
            sig.as_ref(),
            key.public_key().as_ref(),
            &a.organization_id,
            now,
            |_| Ok(()),
        )
        .map_err(policy_error)?;
        let statement = Statement {
            version: if a.operation == Operation::RecoverExpired {
                RECOVERY_STATEMENT_VERSION
            } else {
                ORDINARY_STATEMENT_VERSION
            },
            mode: MODE.to_owned(),
            authority_id: a.authority_id.clone(),
            organization_id: a.organization_id.clone(),
            revision: policy.revision,
            previous_sha256: previous_sha256.clone(),
            issued_at: policy.issued_at,
            expires_at: policy.expires_at,
            profile_sha256: a.profile_sha256.clone(),
            approval_sha256: approval.sha256.clone(),
            owner: a.owner.clone(),
            custodian: a.custodian.clone(),
            revocation_review_sha256: a.revocation_review_sha256.clone(),
            policy_document: policy_document.to_vec(),
            policy_signature: sig.as_ref().to_vec(),
        };
        let document = serde_json::to_vec(&statement).map_err(|_| Error::Invalid)?;
        let signature = key.sign(&[DOMAIN, &document].concat()).as_ref().to_vec();
        Ok(Publication {
            document,
            signature,
        })
    })
}

/// The new pin is an OUTPUT FOR OWNER REVIEW, never historical continuity or an
/// automatically installed trust root. Call only for a just-approved genesis.
pub fn genesis_trust(
    approval: &ApprovedAction,
    genesis: &Publication,
    public_key: &[u8],
    now: u64,
) -> Result<TrustAnchor, Error> {
    let a = &approval.approval;
    if a.operation != Operation::Genesis
        || a.public_key_sha256.as_deref() != Some(fingerprint(public_key).as_str())
    {
        return Err(Error::Approval);
    }
    let body: Statement = serde_json::from_slice(&genesis.document).map_err(|_| Error::Invalid)?;
    check_proposal(approval, &body.policy_document, now)?;
    if body.approval_sha256 != approval.sha256
        || body.owner != a.owner
        || body.custodian != a.custodian
        || body.revocation_review_sha256 != a.revocation_review_sha256
    {
        return Err(Error::Approval);
    }
    let t = TrustAnchor {
        version: TRUST_ANCHOR_VERSION,
        mode: MODE.into(),
        authority_id: a.authority_id.clone(),
        organization_id: a.organization_id.clone(),
        issuer_public_key: public_key.to_vec(),
        genesis_sha256: genesis.sha256(),
        excluded_authority_sha256: Some(a.excluded_authority_sha256.clone()),
        required_revoked_subjects: a.required_revoked_subjects.clone(),
    };
    verify_chain(
        std::slice::from_ref(genesis),
        &t,
        &genesis.checkpoint()?,
        &a.profile_sha256,
        now,
    )?;
    Ok(t)
}

/// Public files only. Config, trust and checkpoint need independent protected
/// provisioning; this reader creates no state and discovers no implicit trust.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductionPolicyFiles {
    pub history: std::path::PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_directory: Option<std::path::PathBuf>,
    pub trust_anchor: std::path::PathBuf,
    pub trust_anchor_sha256: String,
    pub checkpoint: std::path::PathBuf,
    pub profile_sha256: String,
}

/// Resolve an immutable history using the exact, independently provisioned checkpoint.
/// The caller must protect the directory and its ancestors against replacement.
pub fn publication_history_path(
    directory: &Path,
    checkpoint: &Checkpoint,
) -> Result<std::path::PathBuf, Error> {
    if !directory.is_absolute() || !checkpoint.valid() {
        return Err(Error::Invalid);
    }
    Ok(directory.join(format!(
        "revision-{:020}-{}.json",
        checkpoint.revision, checkpoint.publication_sha256
    )))
}

/// Status only. An expired publication cannot supply admission policy.
#[derive(Debug, PartialEq, Eq)]
pub struct ExpiredPolicyInfo {
    pub revision: u64,
    pub expires_at: u64,
    pub policy_sha256: String,
}

impl ProductionPolicyFiles {
    pub fn validate_paths(&self) -> Result<(), Error> {
        if !self.history.is_absolute()
            || self.publication_directory.as_ref().is_some_and(|directory| !directory.is_absolute())
            || !self.trust_anchor.is_absolute()
            || !self.checkpoint.is_absolute()
            || !hex(&self.profile_sha256)
            || !hex(&self.trust_anchor_sha256)
            || self.history == self.trust_anchor
            || self.history == self.checkpoint
            || self.trust_anchor == self.checkpoint
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn verify_history_checked(
        &self,
        check: impl FnOnce(&Path) -> Result<(), Error>,
    ) -> Result<(TrustAnchor, Statement, VerifiedPolicy, Vec<Publication>), Error> {
        self.validate_paths()?;
        let trust_bytes = read_bytes(&self.trust_anchor, 65536)?;
        if fingerprint(&trust_bytes) != self.trust_anchor_sha256 {
            return Err(Error::Trust);
        }
        let trust: TrustAnchor =
            serde_json::from_slice(&trust_bytes).map_err(|_| Error::Invalid)?;
        let floor: Checkpoint = read_json(&self.checkpoint, 4096)?;
        let history_path = match &self.publication_directory {
            Some(directory) => publication_history_path(directory, &floor)?,
            None => self.history.clone(),
        };
        check(&history_path)?;
        let history: Vec<Publication> = read_json(&history_path, 16 * 1024 * 1024)?;
        let (statement, policy) = verify_chain_tip(&history, &trust, &floor, &self.profile_sha256)?;
        Ok((trust, statement, policy, history))
    }
    pub fn verify(&self, now: u64) -> Result<(TrustAnchor, VerifiedPolicy), Error> {
        self.verify_checked(now, |_| Ok(()))
    }
    /// Check the exact path selected by the checkpoint before opening the history.
    pub fn verify_checked(
        &self,
        now: u64,
        check: impl FnOnce(&Path) -> Result<(), Error>,
    ) -> Result<(TrustAnchor, VerifiedPolicy), Error> {
        let (trust, statement, policy, _) = self.verify_history_checked(check)?;
        if now < statement.issued_at || now >= statement.expires_at {
            return Err(Error::Time);
        }
        Ok((trust, policy))
    }
    pub fn verify_expired(&self, now: u64) -> Result<(TrustAnchor, ExpiredPolicyInfo), Error> {
        self.verify_expired_checked(now, |_| Ok(()))
    }
    /// Check the exact selected path before verifying an expired publication for status.
    pub fn verify_expired_checked(
        &self,
        now: u64,
        check: impl FnOnce(&Path) -> Result<(), Error>,
    ) -> Result<(TrustAnchor, ExpiredPolicyInfo), Error> {
        let (trust, statement, policy, _) = self.verify_history_checked(check)?;
        Ok((trust, expired_info(&statement, &policy, now)?))
    }
    /// Verify the active exact publication and bind its trust identity, without
    /// requiring the initial policy document to remain current.
    pub fn verify_identity(
        &self,
        key: &[u8],
        organization: &str,
        now: u64,
        check: impl FnOnce(&Path) -> Result<(), Error>,
    ) -> Result<VerifiedPolicy, Error> {
        if self.publication_directory.is_none() {
            return Err(Error::Invalid);
        }
        let (trust, policy) = self.verify_checked(now, check)?;
        verify_identity(&trust, key, organization)?;
        Ok(policy)
    }
    /// Verify the expired exact publication and bind its trust identity for status only.
    pub fn verify_expired_identity(
        &self,
        key: &[u8],
        organization: &str,
        now: u64,
        check: impl FnOnce(&Path) -> Result<(), Error>,
    ) -> Result<ExpiredPolicyInfo, Error> {
        if self.publication_directory.is_none() {
            return Err(Error::Invalid);
        }
        let (trust, expired) = self.verify_expired_checked(now, check)?;
        verify_identity(&trust, key, organization)?;
        Ok(expired)
    }
    pub fn verify_bound(
        &self,
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        organization: &str,
        now: u64,
    ) -> Result<VerifiedPolicy, Error> {
        let (trust, p) = self.verify(now)?;
        verify_binding(&trust, &p, document, signature, key, organization)?;
        Ok(p)
    }
    /// Verify a change of immutable publication pointers under the existing
    /// local authority. An equally signed fork is not a successor.
    pub fn verify_local_successor(
        &self,
        previous: &Self,
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        organization: &str,
        now: u64,
    ) -> Result<VerifiedPolicy, Error> {
        if self.publication_directory.is_some() || previous.publication_directory.is_some()
            || self.trust_anchor != previous.trust_anchor
            || self.trust_anchor_sha256 != previous.trust_anchor_sha256
            || self.profile_sha256 != previous.profile_sha256
        {
            return Err(Error::Trust);
        }
        let floor: Checkpoint = read_json(&previous.checkpoint, 4096)?;
        let (trust, statement, policy, history) = self.verify_history_checked(|_| Ok(()))?;
        let predecessor = history.len().checked_sub(2).and_then(|index| history.get(index)).ok_or(Error::Replay)?;
        if predecessor.checkpoint()? != floor || floor.revision.checked_add(1) != Some(statement.revision) {
            return Err(Error::Replay);
        }
        if now < statement.issued_at || now >= statement.expires_at {
            return Err(Error::Time);
        }
        verify_binding(&trust, &policy, document, signature, key, organization)?;
        Ok(policy)
    }

    pub fn verify_expired_bound(
        &self,
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        organization: &str,
        now: u64,
    ) -> Result<ExpiredPolicyInfo, Error> {
        let (trust, statement, policy, _) = self.verify_history_checked(|_| Ok(()))?;
        verify_binding(&trust, &policy, document, signature, key, organization)?;
        expired_info(&statement, &policy, now)
    }

    /// Validate both journal positions possible after an ordinary local cutover
    /// has replaced the configuration but has not durably observed the engine.
    pub fn rebind_target_matches_journal(
        &self,
        target: &VerifiedPolicy,
        journal: &crate::ReadOnlyRevisionStore,
    ) -> Result<bool, Error> {
        if self.publication_directory.is_some() {
            return Err(Error::Invalid);
        }
        let (_, statement, policy, history) = self.verify_history_checked(|_| Ok(()))?;
        if policy.document() != target.document() || policy.signature() != target.signature() {
            return Err(Error::Trust);
        }
        let previous = history.len().checked_sub(2).and_then(|index| history.get(index)).ok_or(Error::Replay)?;
        let previous: Statement = serde_json::from_slice(&previous.document).map_err(|_| Error::Invalid)?;
        if previous.revision.checked_add(1) != Some(statement.revision) {
            return Err(Error::Replay);
        }
        Ok(journal.matches_current_policy(statement.revision, policy.document()) ||
            journal.matches_current_policy(previous.revision, &previous.policy_document))
    }
}
fn verify_identity(trust: &TrustAnchor, key: &[u8], organization: &str) -> Result<(), Error> {
    if trust.organization_id != organization || trust.issuer_public_key != key {
        return Err(Error::Trust);
    }
    Ok(())
}
fn verify_binding(
    trust: &TrustAnchor,
    policy: &VerifiedPolicy,
    document: &[u8],
    signature: &[u8],
    key: &[u8],
    organization: &str,
) -> Result<(), Error> {
    verify_identity(trust, key, organization)?;
    if policy.document() != document || policy.signature() != signature {
        return Err(Error::Trust);
    }
    Ok(())
}
fn expired_info(statement: &Statement, policy: &VerifiedPolicy, now: u64) -> Result<ExpiredPolicyInfo, Error> {
    if now < statement.expires_at {
        return Err(Error::Time);
    }
    Ok(ExpiredPolicyInfo {
        revision: statement.revision,
        expires_at: statement.expires_at,
        policy_sha256: fingerprint(policy.document()),
    })
}
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> Result<T, Error> {
    serde_json::from_slice(&read_bytes(path, max)?).map_err(|_| Error::Invalid)
}
fn read_bytes(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    if !path.is_absolute() {
        return Err(Error::Storage);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1).custom_flags(0x0020_0000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = options.open(path).map_err(|_| Error::Storage)?;
    let meta = f.metadata().map_err(|_| Error::Storage)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > max {
        return Err(Error::Storage);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(Error::Storage);
        }
    }
    let mut bytes = Vec::new();
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > max {
        return Err(Error::Storage);
    }
    Ok(bytes)
}

/// Publish ONE immutable complete history file. Readers never observe a mixed
/// policy/signature pair. create_new + atomic hard-link refuses replacement.
/// Directory ACL and the separately delivered checkpoint must be protected by
/// the operator. A crash may leave a staging file, never an admitted new floor.
pub fn publish_new(
    path: &Path,
    history: &[Publication],
    trust: &TrustAnchor,
    floor: &Checkpoint,
    profile: &str,
    now: u64,
) -> Result<(), Error> {
    trust.validate_for_issuance()?;
    verify_chain(history, trust, floor, profile, now)?;
    let bytes = serde_json::to_vec(history).map_err(|_| Error::Invalid)?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(Error::Storage);
    }
    let parent = path.parent().ok_or(Error::Storage)?;
    if !path.is_absolute() || !parent.is_dir() {
        return Err(Error::Storage);
    }
    let staging = parent.join(format!(
        ".publication-{}-{}.staging",
        std::process::id(),
        floor.publication_sha256
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|_| Error::Storage)?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)?;
    // Same-volume hard link publishes the complete immutable inode atomically.
    // Unsupported filesystems fail closed. Never replace an existing target.
    std::fs::hard_link(&staging, path).map_err(|_| Error::Storage)?;
    // FlushFileBuffers requires the existing WRITABLE handle on Windows.
    file.sync_all().map_err(|_| Error::Storage)?;
    drop(file);
    #[cfg(unix)]
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Storage)?;
    std::fs::remove_file(staging).map_err(|_| Error::Storage)?;
    Ok(())
}
