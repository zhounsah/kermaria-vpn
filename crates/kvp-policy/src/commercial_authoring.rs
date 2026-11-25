//! Local, explicitly reviewed authoring inputs. This module does not establish
//! an owner identity: the caller must authenticate the reviewer and bind their
//! confirmation to the returned digest over the complete request.
use kvp_policy::{
    fingerprint,
    production::{check_proposal, ApprovedAction, Error, Operation, OwnerApproval},
    CertificateModeGrant, IpsecTunnelGrant, Policy, SubjectBinding,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDraft {
    #[serde(flatten)]
    pub policy: Policy,
    pub subject_bindings: Vec<SubjectBinding>,
    /// No commercial certificate modes are granted unless the administrator
    /// explicitly supplies entries. The production validator checks each
    /// certificate binding, mode and required L3 router configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_mode_grants: Vec<CertificateModeGrant>,
    /// Explicit opt-in grants for exact site-to-site configuration bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipsec_tunnels: Vec<IpsecTunnelGrant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIssuerRequest {
    pub policy: PolicyDraft,
    /// All fields, including revocation review and explicit empty sets, are
    /// provided by the owner. This record is not itself proof of approval.
    pub approval: OwnerApproval,
    pub issuer_path: PathBuf,
    pub public_key_path: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisRequest {
    pub policy: PolicyDraft,
    pub approval: OwnerApproval,
    pub issuer_path: PathBuf,
    pub public_key_path: PathBuf,
    /// Required for ADVANCE and RECOVER_EXPIRED. The trust pin must be independently supplied
    /// by the administrator, not discovered from the proposed history.
    pub previous_history: Option<PathBuf>,
    pub trust_anchor: Option<PathBuf>,
    pub trust_anchor_sha256: Option<String>,
}

pub struct Prepared {
    pub policy_sha256: String,
    pub approval_sha256: String,
    pub confirmation_sha256: String,
    pub approved: ApprovedAction,
}

pub fn prepare(request: &CreateIssuerRequest, now: u64) -> Result<Prepared, Error> {
    if !request.issuer_path.is_absolute()
        || !request.public_key_path.is_absolute()
        || request.issuer_path == request.public_key_path
        || request.issuer_path.exists()
        || request.public_key_path.exists()
        || !request.issuer_path.parent().is_some_and(|p| p.is_dir())
        || !request.public_key_path.parent().is_some_and(|p| p.is_dir())
    {
        return Err(Error::Storage);
    }
    let policy = serde_json::to_vec(&request.policy).map_err(|_| Error::Invalid)?;
    let approval = serde_json::to_vec(&request.approval).map_err(|_| Error::Approval)?;
    let approval_sha256 = fingerprint(&approval);
    let approved =
        ApprovedAction::parse(&approval, &approval_sha256, Operation::CreateIssuer, now)?;
    check_proposal(&approved, &policy, now)?;
    let bytes = serde_json::to_vec(request).map_err(|_| Error::Invalid)?;
    let mut reviewed = b"KERMARIA-COMMERCIAL-ISSUER-REVIEW-V1\0".to_vec();
    reviewed.extend_from_slice(&bytes);
    Ok(Prepared {
        policy_sha256: fingerprint(&policy),
        approval_sha256,
        confirmation_sha256: fingerprint(&reviewed),
        approved,
    })
}

/// The trust anchor and checkpoint produced by genesis are review artifacts;
/// independent protected provisioning remains a separate administrator action.
pub fn prepare_publication(request: &GenesisRequest, now: u64) -> Result<Prepared, Error> {
    if !request.issuer_path.is_absolute()
        || !request.public_key_path.is_absolute()
        || request.issuer_path == request.public_key_path
        || !request.issuer_path.is_file()
        || !request.public_key_path.is_file()
    {
        return Err(Error::Storage);
    }
    let directory = request
        .issuer_path
        .parent()
        .ok_or(Error::Storage)?
        .join("publications");
    if !directory.is_dir() {
        return Err(Error::Storage);
    }
    let operation = request.approval.operation;
    match operation {
        Operation::Genesis
            if request.previous_history.is_none()
                && request.trust_anchor.is_none()
                && request.trust_anchor_sha256.is_none() =>
        {
            ()
        }
        Operation::Advance | Operation::RecoverExpired
            if request
                .previous_history
                .as_ref()
                .is_some_and(|p| p.is_absolute() && p.is_file())
                && request
                    .trust_anchor
                    .as_ref()
                    .is_some_and(|p| p.is_absolute() && p.is_file())
                && request.trust_anchor_sha256.as_ref().is_some_and(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }) =>
        {
            ()
        }
        _ => return Err(Error::Approval),
    }
    let policy = serde_json::to_vec(&request.policy).map_err(|_| Error::Invalid)?;
    let approval = serde_json::to_vec(&request.approval).map_err(|_| Error::Approval)?;
    let approval_sha256 = fingerprint(&approval);
    let approved = ApprovedAction::parse(&approval, &approval_sha256, operation, now)?;
    check_proposal(&approved, &policy, now)?;
    let mut reviewed = b"KERMARIA-COMMERCIAL-PUBLICATION-REVIEW-V1\0".to_vec();
    reviewed.extend_from_slice(&serde_json::to_vec(request).map_err(|_| Error::Invalid)?);
    Ok(Prepared {
        policy_sha256: fingerprint(&policy),
        approval_sha256,
        confirmation_sha256: fingerprint(&reviewed),
        approved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kvp_policy::LocalAccountFreshness;
    use kvp_policy::production::Operation;
    use serde_json::json;

    fn request(dir: &std::path::Path) -> CreateIssuerRequest {
        let policy: PolicyDraft = serde_json::from_value(json!({
            "version":2,"lab_only":false,"organization_id":"fixture-org","revision":1,
            "issued_at":100,"expires_at":180,"max_sessions":4,"queue_capacity":4,
            "bindings":[],"rules":[],"revoked_subjects":[],"subject_bindings":[]
        }))
        .unwrap();
        let digest = fingerprint(&serde_json::to_vec(&policy).unwrap());
        let approval = OwnerApproval {
            version: 2,
            mode: "PRODUCTION_NEW_INSTALLATION".into(),
            operation: Operation::CreateIssuer,
            authority_id: "fixture-authority".into(),
            organization_id: "fixture-org".into(),
            owner: "fixture-owner".into(),
            custodian: "fixture-custodian".into(),
            approved_at: 100,
            expires_at: 200,
            policy_sha256: digest,
            profile_sha256: "a".repeat(64),
            public_key_sha256: None,
            base_checkpoint: None,
            revocation_review_sha256: "b".repeat(64),
            excluded_authority_sha256: vec![],
            required_revoked_subjects: vec![],
            policy_expires_at: None,
        };
        CreateIssuerRequest {
            policy,
            approval,
            issuer_path: dir.join("issuer"),
            public_key_path: dir.join("issuer.pub"),
        }
    }

    #[test]
    fn freshness_draft_roundtrip_and_review_digest() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(dir.path());
        assert!(serde_json::to_value(&request.policy).unwrap().get("local_account_freshness").is_none());
        request.policy.policy.local_account_freshness.push(LocalAccountFreshness {
            hub_id: "future-hub".into(), max_stale_seconds: 3,
        });
        let bytes = serde_json::to_vec(&request.policy).unwrap();
        let expected = br#"{"version":2,"lab_only":false,"organization_id":"fixture-org","revision":1,"issued_at":100,"expires_at":180,"max_sessions":4,"queue_capacity":4,"bindings":[],"rules":[],"revoked_subjects":[],"router":null,"local_account_freshness":[{"hub_id":"future-hub","max_stale_seconds":3}],"subject_bindings":[]}"#;
        assert_eq!(bytes, expected);
        let roundtrip: PolicyDraft = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(roundtrip.policy.local_account_freshness, request.policy.policy.local_account_freshness);
        assert!(prepare(&request, 120).is_err());
        request.approval.policy_sha256 = fingerprint(&bytes);
        let reviewed = prepare(&request, 120).unwrap();
        assert_eq!(reviewed.policy_sha256, fingerprint(expected));
        request.policy.policy.local_account_freshness[0].max_stale_seconds = 4;
        assert!(prepare(&request, 120).is_err());
        request.approval.policy_sha256 = fingerprint(&serde_json::to_vec(&request.policy).unwrap());
        assert_ne!(reviewed.confirmation_sha256, prepare(&request, 120).unwrap().confirmation_sha256);
    }

    #[test]
    fn preview_binds_owner_policy_and_destination() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(dir.path());
        let encoded = serde_json::to_vec(&r).unwrap();
        let roundtrip: CreateIssuerRequest = serde_json::from_slice(&encoded).unwrap();
        let first = prepare(&roundtrip, 120).unwrap();
        assert_eq!(first.policy_sha256, r.approval.policy_sha256);
        r.public_key_path = dir.path().join("other.pub");
        assert_ne!(
            first.confirmation_sha256,
            prepare(&r, 120).unwrap().confirmation_sha256
        );
        r.policy.policy.max_sessions = 5;
        assert!(prepare(&r, 120).is_err());
        assert!(!r.issuer_path.exists());
    }

    #[test]
    fn ipsec_grants_roundtrip_and_are_covered_by_review() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = request(dir.path());
        let legacy = serde_json::to_value(&request.policy).unwrap();
        assert!(legacy.get("ipsec_tunnels").is_none());
        request.policy.ipsec_tunnels.push(IpsecTunnelGrant {
            tunnel_id: "site-a".into(),
            configuration_sha256: fingerprint(b"config"),
        });
        let bytes = serde_json::to_vec(&request.policy).unwrap();
        let draft: PolicyDraft = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(draft.ipsec_tunnels, request.policy.ipsec_tunnels);
        assert!(prepare(&request, 120).is_err());
        request.approval.policy_sha256 = fingerprint(&bytes);
        let reviewed = prepare(&request, 120).unwrap();
        request.policy.ipsec_tunnels[0].configuration_sha256 = fingerprint(b"changed");
        assert!(prepare(&request, 120).is_err());
        request.approval.policy_sha256 = fingerprint(&serde_json::to_vec(&request.policy).unwrap());
        assert_ne!(reviewed.confirmation_sha256, prepare(&request, 120).unwrap().confirmation_sha256);
    }

    #[test]
    fn preview_rejects_expired_and_existing_destinations() {
        let dir = tempfile::tempdir().unwrap();
        let r = request(dir.path());
        assert!(prepare(&r, 201).is_err());
        std::fs::write(&r.public_key_path, []).unwrap();
        assert!(prepare(&r, 120).is_err());
    }

    #[test]
    fn lab_certificate_mode_requires_explicit_signed_grant() {
        use kvp_policy::{production::issue, SubjectMode, VerifiedPolicy};
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair},
        };
        let dir = tempfile::tempdir().unwrap();
        let mut r = request(dir.path());
        let cert = vec![1, 2, 3];
        r.policy.policy.bindings.push(
            serde_json::from_value(json!({
                "certificate_der":cert,"organization_id":"fixture-org","hub_id":"fixture-hub",
                "port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]
            }))
            .unwrap(),
        );
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        r.approval.operation = Operation::Genesis;
        r.approval.public_key_sha256 = Some(fingerprint(key.public_key().as_ref()));
        let verify = |draft: &PolicyDraft, approval: &OwnerApproval| {
            let bytes = serde_json::to_vec(draft).unwrap();
            let mut owner = approval.clone();
            owner.policy_sha256 = fingerprint(&bytes);
            let record = serde_json::to_vec(&owner).unwrap();
            let approved =
                ApprovedAction::parse(&record, &fingerprint(&record), Operation::Genesis, 120)
                    .unwrap();
            let publication =
                issue(&approved, &bytes, &[], None, 120, |_, sign| sign(&key)).unwrap();
            let statement: kvp_policy::production::Statement =
                serde_json::from_slice(&publication.document).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(
                &statement.policy_document,
                &statement.policy_signature,
                key.public_key().as_ref(),
                "fixture-org",
                120,
                |_| Ok(()),
            )
            .unwrap()
        };
        let empty = verify(&r.policy, &r.approval);
        assert!(empty
            .authorize_commercial_certificate(
                "fixture-org",
                "fixture-hub",
                &cert,
                SubjectMode::L2,
                120
            )
            .is_err());
        r.policy.certificate_mode_grants.push(CertificateModeGrant {
            hub_id: "fixture-hub".into(),
            certificate_sha256: fingerprint(&cert),
            allowed_modes: vec![SubjectMode::L2],
        });
        let encoded = serde_json::to_vec(&r.policy).unwrap();
        let roundtrip: PolicyDraft = serde_json::from_slice(&encoded).unwrap();
        let verified = verify(&roundtrip, &r.approval);
        assert!(verified
            .authorize_commercial_certificate(
                "fixture-org",
                "fixture-hub",
                &cert,
                SubjectMode::L2,
                120
            )
            .is_ok());
        assert!(verified
            .authorize_commercial_certificate(
                "fixture-org",
                "fixture-hub",
                &cert,
                SubjectMode::L3,
                120
            )
            .is_err());
        let mut bad = roundtrip;
        bad.certificate_mode_grants[0].certificate_sha256 = "a".repeat(64);
        let bytes = serde_json::to_vec(&bad).unwrap();
        let mut approval = r.approval;
        approval.policy_sha256 = fingerprint(&bytes);
        let record = serde_json::to_vec(&approval).unwrap();
        let approved =
            ApprovedAction::parse(&record, &fingerprint(&record), Operation::Genesis, 120).unwrap();
        assert!(check_proposal(&approved, &bytes, 120).is_err());
    }

    #[test]
    fn lab_fixture_genesis_and_advance_verify_real_signatures() {
        use kvp_policy::production::{genesis_trust, issue, verify_chain};
        use ring::{
            rand::SystemRandom,
            signature::{Ed25519KeyPair, KeyPair},
        };
        let dir = tempfile::tempdir().unwrap();
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let mut base = request(dir.path());
        let certificate = vec![1, 2, 3];
        base.policy.policy.bindings.push(serde_json::from_value(json!({
            "certificate_der":certificate,"organization_id":"fixture-org","hub_id":"fixture-hub",
            "port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1]
        })).unwrap());
        base.policy
            .certificate_mode_grants
            .push(CertificateModeGrant {
                hub_id: "fixture-hub".into(),
                certificate_sha256: fingerprint(&certificate),
                allowed_modes: vec![kvp_policy::SubjectMode::L2],
            });
        base.policy.policy.local_account_freshness.push(LocalAccountFreshness {
            hub_id: "future-hub".into(), max_stale_seconds: 3,
        });
        base.approval.policy_sha256 = fingerprint(&serde_json::to_vec(&base.policy).unwrap());
        std::fs::write(&base.issuer_path, b"LAB_ONLY dummy: never a real key").unwrap();
        std::fs::write(&base.public_key_path, key.public_key().as_ref()).unwrap();
        std::fs::create_dir(dir.path().join("publications")).unwrap();
        base.approval.operation = Operation::Genesis;
        base.approval.public_key_sha256 = Some(fingerprint(key.public_key().as_ref()));
        let mut req = GenesisRequest {
            policy: base.policy,
            approval: base.approval,
            issuer_path: base.issuer_path,
            public_key_path: base.public_key_path,
            previous_history: None,
            trust_anchor: None,
            trust_anchor_sha256: None,
        };
        let prepared = prepare_publication(&req, 120).unwrap();
        let document = serde_json::to_vec(&req.policy).unwrap();
        let first = issue(&prepared.approved, &document, &[], None, 120, |_, sign| {
            sign(&key)
        })
        .unwrap();
        let statement: kvp_policy::production::Statement = serde_json::from_slice(&first.document).unwrap();
        assert_eq!(prepared.policy_sha256, fingerprint(&document));
        assert_eq!(req.approval.policy_sha256, fingerprint(&statement.policy_document));
        assert_eq!(statement.policy_document, document);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key.public_key().as_ref())
            .verify(&statement.policy_document, &statement.policy_signature).unwrap();
        let trust =
            genesis_trust(&prepared.approved, &first, key.public_key().as_ref(), 120).unwrap();
        let floor = first.checkpoint().unwrap();
        let history_path = dir.path().join("history.json");
        let trust_path = dir.path().join("trust.json");
        let trust_bytes = serde_json::to_vec(&trust).unwrap();
        std::fs::write(
            &history_path,
            serde_json::to_vec(&vec![first.clone()]).unwrap(),
        )
        .unwrap();
        std::fs::write(&trust_path, &trust_bytes).unwrap();
        req.approval.operation = Operation::Advance;
        req.approval.base_checkpoint = Some(floor);
        req.policy.policy.revision = 2;
        req.policy.policy.issued_at = 101;
        req.approval.policy_sha256 = fingerprint(&serde_json::to_vec(&req.policy).unwrap());
        req.previous_history = Some(history_path);
        req.trust_anchor = Some(trust_path);
        req.trust_anchor_sha256 = Some(fingerprint(&trust_bytes));
        let second_prepared = prepare_publication(&req, 120).unwrap();
        let second = issue(
            &second_prepared.approved,
            &serde_json::to_vec(&req.policy).unwrap(),
            &[first.clone()],
            Some(&trust),
            120,
            |_, sign| sign(&key),
        )
        .unwrap();
        let verified = verify_chain(
            &[first.clone(), second.clone()],
            &trust,
            &second.checkpoint().unwrap(),
            &req.approval.profile_sha256,
            120,
        )
        .unwrap();
        assert_eq!(verified.policy().revision, 2);
        assert_eq!(verified.local_account_max_stale_seconds("future-hub"), 3);
        assert!(verified
            .authorize_commercial_certificate(
                "fixture-org",
                "fixture-hub",
                &certificate,
                kvp_policy::SubjectMode::L2,
                120
            )
            .is_ok());
        assert!(verified
            .authorize_commercial_certificate(
                "fixture-org",
                "fixture-hub",
                &certificate,
                kvp_policy::SubjectMode::L3,
                120
            )
            .is_err());
        // An expired recovery may change only the revision and validity interval.
        let advance_base = req.approval.base_checkpoint.clone();
        req.approval.operation = Operation::RecoverExpired;
        req.approval.version = 3;
        req.approval.base_checkpoint = Some(second.checkpoint().unwrap());
        req.approval.approved_at = 180;
        req.approval.expires_at = 220;
        req.approval.policy_expires_at = Some(240);
        req.policy.policy.revision = 3;
        req.policy.policy.issued_at = 180;
        req.policy.policy.expires_at = 240;
        req.policy.policy.local_account_freshness[0].max_stale_seconds = 4;
        let changed = serde_json::to_vec(&req.policy).unwrap();
        req.approval.policy_sha256 = fingerprint(&changed);
        let record = serde_json::to_vec(&req.approval).unwrap();
        let approved = ApprovedAction::parse(&record, &fingerprint(&record), Operation::RecoverExpired, 180).unwrap();
        assert!(matches!(issue(&approved, &changed, &[first.clone(), second.clone()], Some(&trust), 180, |_, sign| sign(&key)), Err(Error::RecoveryScope)));
        req.policy.policy.local_account_freshness[0].max_stale_seconds = 3;
        let recovered_document = serde_json::to_vec(&req.policy).unwrap();
        req.approval.policy_sha256 = fingerprint(&recovered_document);
        let record = serde_json::to_vec(&req.approval).unwrap();
        let approved = ApprovedAction::parse(&record, &fingerprint(&record), Operation::RecoverExpired, 180).unwrap();
        let recovered = issue(&approved, &recovered_document, &[first.clone(), second.clone()], Some(&trust), 180, |_, sign| sign(&key)).unwrap();
        let active = verify_chain(&[first, second, recovered.clone()], &trust, &recovered.checkpoint().unwrap(), &req.approval.profile_sha256, 180).unwrap();
        assert_eq!(active.document(), recovered_document);
        assert_eq!(active.local_account_freshness(), req.policy.policy.local_account_freshness);
        assert_eq!(active.local_account_max_stale_seconds("future-hub"), 3);
        // Restore the advance request for the review-binding checks below.
        req.approval.operation = Operation::Advance;
        req.approval.version = 2;
        req.approval.base_checkpoint = advance_base;
        req.approval.approved_at = 100;
        req.approval.expires_at = 200;
        req.approval.policy_expires_at = None;
        req.policy.policy.revision = 2;
        req.policy.policy.issued_at = 101;
        req.policy.policy.expires_at = 180;
        req.approval.policy_sha256 = fingerprint(&serde_json::to_vec(&req.policy).unwrap());
        let digest = second_prepared.confirmation_sha256;
        req.trust_anchor_sha256 = Some("c".repeat(64));
        assert_ne!(
            digest,
            prepare_publication(&req, 120).unwrap().confirmation_sha256
        );
        req.policy.policy.max_sessions = 5;
        assert!(prepare_publication(&req, 120).is_err());
    }
}
