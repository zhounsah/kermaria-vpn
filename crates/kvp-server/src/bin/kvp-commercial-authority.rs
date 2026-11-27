//! Operator CLI. The authenticated caller must bind the administrator's review
//! to the returned digest; this process cannot authenticate a remote reviewer.
#[path = "../../../kvp-policy/src/commercial_authoring.rs"]
mod commercial_authoring;
use commercial_authoring::{
    prepare, prepare_publication, CreateIssuerRequest, GenesisRequest, PolicyDraft,
};
use kvp_policy::{
    fingerprint,
    production::{self, custody, Error, Operation, Publication, Statement, TrustAnchor},
};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Input {
    ValidateIpsec {
        configuration_json: String,
    },
    HashPolicy {
        policy: PolicyDraft,
    },
    PrepareCreateIssuer {
        request: CreateIssuerRequest,
    },
    CreateIssuer {
        request: CreateIssuerRequest,
        confirmation_sha256: String,
    },
    PreparePublication {
        request: GenesisRequest,
    },
    Publish {
        request: GenesisRequest,
        confirmation_sha256: String,
    },
    VerifyPublication {
        files: production::ProductionPolicyFiles,
    },
    VerifyExpiredPublication {
        files: production::ProductionPolicyFiles,
    },
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum CustodianInput {
    Read,
    Advance { request: production::checkpoint_custodian::AdvanceRequest },
}
fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Time)?
        .as_secs())
}
fn read(path: &Path, max: u64) -> Result<Vec<u8>, Error> {
    if !path.is_absolute() {
        return Err(Error::Storage);
    }
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(1).custom_flags(0x0020_0000);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = o.open(path).map_err(|_| Error::Storage)?;
    let m = f.metadata().map_err(|_| Error::Storage)?;
    if !m.is_file() || m.len() == 0 || m.len() > max {
        return Err(Error::Storage);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err(Error::Storage);
        }
    }
    let mut b = Vec::new();
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::Storage)?;
    if b.len() as u64 > max {
        return Err(Error::Storage);
    }
    Ok(b)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| Error::Storage)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| Error::Storage)
}
fn publication_stem(authority_id: &str, revision: u64) -> String {
    format!("{authority_id}-revision-{revision:020}")
}
fn publish(r: GenesisRequest, confirmed: &str) -> Result<serde_json::Value, Error> {
    let prepared = prepare_publication(&r, now()?)?;
    if confirmed != prepared.confirmation_sha256 {
        return Err(Error::Approval);
    }
    let policy = serde_json::to_vec(&r.policy).map_err(|_| Error::Invalid)?;
    let public = read(&r.public_key_path, 32)?;
    if public.len() != 32
        || prepared.approved.public_key_sha256() != Some(fingerprint(&public).as_str())
    {
        return Err(Error::Trust);
    }
    let (mut history, old_trust): (Vec<Publication>, Option<TrustAnchor>) =
        match r.approval.operation {
            Operation::Genesis => (vec![], None),
            Operation::Advance | Operation::RecoverExpired => {
                let h: Vec<Publication> = production::read_json(
                    r.previous_history.as_ref().ok_or(Error::Trust)?,
                    16 * 1024 * 1024,
                )?;
                let trust_bytes = read(r.trust_anchor.as_ref().ok_or(Error::Trust)?, 65536)?;
                if Some(fingerprint(&trust_bytes).as_str()) != r.trust_anchor_sha256.as_deref() {
                    return Err(Error::Trust);
                }
                let trust: TrustAnchor =
                    serde_json::from_slice(&trust_bytes).map_err(|_| Error::Trust)?;
                trust.validate_for_issuance()?;
                // This editor cannot preserve policy extensions it doesn't model.
                // Refuse rather than silently remove those grants on advancement.
                let last: Statement =
                    serde_json::from_slice(&h.last().ok_or(Error::Replay)?.document)
                        .map_err(|_| Error::Invalid)?;
                let _: PolicyDraft =
                    serde_json::from_slice(&last.policy_document).map_err(|_| Error::Invalid)?;
                (h, Some(trust))
            }
            _ => return Err(Error::Approval),
        };
    let directory = r
        .issuer_path
        .parent()
        .ok_or(Error::Storage)?
        .join("publications");
    custody::with_publication_store(&directory.join("issuer.lock"), &prepared.approved, || {
        let revision = r.policy.policy.revision;
        // Namespacing also protects legacy layouts where several issuer files
        // share a parent. The existing directory lock serializes all writers.
        let prefix = format!("{}-revision-", r.approval.authority_id);
        let stem = publication_stem(&r.approval.authority_id, revision);
        let history_path = directory.join(format!("{stem}.json"));
        let policy_path = directory.join(format!("{stem}.policy"));
        let signature_path = directory.join(format!("{stem}.signature"));
        let trust_path = directory.join(format!("{stem}.trust-review.json"));
        let checkpoint_path = directory.join(format!("{stem}.checkpoint-review.json"));
        if [
            &history_path,
            &policy_path,
            &signature_path,
            &trust_path,
            &checkpoint_path,
        ]
        .iter()
        .any(|p| p.exists())
        {
            return Err(Error::Replay);
        }
        for e in std::fs::read_dir(&directory).map_err(|_| Error::Storage)? {
            let name = e.map_err(|_| Error::Storage)?.file_name();
            let name = name.to_str().ok_or(Error::Storage)?;
            if let Some(n) = name
                .strip_prefix(&prefix)
                .and_then(|s| s.strip_suffix(".json"))
            {
                if n.ends_with(".trust-review") || n.ends_with(".checkpoint-review") {
                    continue;
                }
                if n.parse::<u64>().map_err(|_| Error::Storage)? >= revision {
                    return Err(Error::Replay);
                }
            }
        }
        let p = production::issue(
            &prepared.approved,
            &policy,
            &history,
            old_trust.as_ref(),
            now()?,
            |approval, sign| custody::with_key(&r.issuer_path, approval, sign),
        )?;
        let floor = p.checkpoint()?;
        let trust = match old_trust {
            Some(t) => t,
            None => production::genesis_trust(&prepared.approved, &p, &public, now()?)?,
        };
        let statement: Statement =
            serde_json::from_slice(&p.document).map_err(|_| Error::Invalid)?;
        history.push(p);
        let trust_bytes = serde_json::to_vec(&trust).map_err(|_| Error::Invalid)?;
        let checkpoint_bytes = serde_json::to_vec(&floor).map_err(|_| Error::Invalid)?;
        // create_new preserves incomplete artifacts on failure for investigation.
        // They are review outputs, not installed trust or a protected checkpoint.
        write_new(&policy_path, &policy)?;
        write_new(&signature_path, &statement.policy_signature)?;
        write_new(&trust_path, &trust_bytes)?;
        write_new(&checkpoint_path, &checkpoint_bytes)?;
        production::publish_new(
            &history_path,
            &history,
            &trust,
            &floor,
            &r.approval.profile_sha256,
            now()?,
        )?;
        Ok(
            serde_json::json!({"historyPath":history_path,"policyPath":policy_path,
            "signaturePath":signature_path,"publicKeyPath":r.public_key_path,
            "trustReviewPath":trust_path,"trustSha256":fingerprint(&trust_bytes),
            "checkpointReviewPath":checkpoint_path,"checkpointSha256":fingerprint(&checkpoint_bytes),
            "policySha256":prepared.policy_sha256,"approvalSha256":prepared.approval_sha256,
            "engineApplied":false,"serviceInterrupted":false,"vpnTrafficQualified":false}),
        )
    })
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if !arguments.is_empty() {
        if arguments.len() != 2 || arguments[0] != "checkpoint-custodian" {
            return Err(Error::Invalid.into());
        }
        let root = Path::new(&arguments[1]);
        let mut bytes = Vec::new();
        io::stdin().lock().take(16 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 {
            return Err(Error::Invalid.into());
        }
        let result = match serde_json::from_slice::<CustodianInput>(&bytes)? {
            CustodianInput::Read => serde_json::to_value(production::checkpoint_custodian::read(root)?)?,
            CustodianInput::Advance { request } => serde_json::to_value(production::checkpoint_custodian::advance(root, &request, now()?)?)?,
        };
        println!("{result}");
        return Ok(());
    }
    let mut bytes = Vec::new();
    io::stdin().lock().take(1_048_577).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 1_048_576 {
        return Err(Error::Invalid.into());
    }
    let result = match serde_json::from_slice::<Input>(&bytes)? {
        Input::ValidateIpsec { configuration_json } => {
            let bytes = configuration_json.as_bytes();
            match kvp_ipsec::Tunnel::parse(bytes) {
                Ok(tunnel) => serde_json::json!({"tunnel_id":tunnel.id(),"configuration_sha256":fingerprint(bytes)}),
                Err(error) => serde_json::json!({"invalid_configuration":error.to_string()}),
            }
        }
        Input::HashPolicy { policy } => {
            serde_json::json!({"policySha256":fingerprint(&serde_json::to_vec(&policy)?)})
        }
        Input::PrepareCreateIssuer { request } => {
            let p = prepare(&request, now()?)?;
            serde_json::json!({"policySha256":p.policy_sha256,"approvalSha256":p.approval_sha256,"confirmationSha256":p.confirmation_sha256})
        }
        Input::CreateIssuer {
            request,
            confirmation_sha256,
        } => {
            let p = prepare(&request, now()?)?;
            if confirmation_sha256 != p.confirmation_sha256 {
                return Err(Error::Approval.into());
            }
            custody::validate_new_issuer_storage(&request.issuer_path, &p.approved)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&request.public_key_path)?;
            p.approved.ensure_current()?;
            let public = custody::create(&request.issuer_path, &p.approved)?;
            output.write_all(&public)?;
            output.sync_all()?;
            serde_json::json!({"issuerPath":request.issuer_path,"publicKeyPath":request.public_key_path,"publicKeySha256":fingerprint(&public),"approvalSha256":p.approval_sha256})
        }
        Input::PreparePublication { request } => {
            let p = prepare_publication(&request, now()?)?;
            serde_json::json!({"policySha256":p.policy_sha256,"approvalSha256":p.approval_sha256,"confirmationSha256":p.confirmation_sha256})
        }
        Input::Publish {
            request,
            confirmation_sha256,
        } => publish(request, &confirmation_sha256)?,
        Input::VerifyPublication { files } => {
            let (trust, policy) = files.verify(now()?)?;
            serde_json::json!({"verified":true,"revision":policy.policy().revision,
                "policySha256":fingerprint(policy.document()),"organizationId":trust.organization_id,
                "authorityId":trust.authority_id})
        }
        Input::VerifyExpiredPublication { files } => {
            let (trust, info) = files.verify_expired(now()?)?;
            serde_json::json!({"verified":true,"revision":info.revision,"expiresAt":info.expires_at,
                "policySha256":info.policy_sha256,"organizationId":trust.organization_id,
                "authorityId":trust.authority_id})
        }
    };
    println!("{result}");
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("COMMERCIAL_AUTHORITY_REFUSED");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod publication_namespace_tests {
    use super::*;
    use kvp_policy::production::{genesis_trust, issue, ApprovedAction, OwnerApproval};
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    #[test]
    fn two_fixture_authorities_publish_revision_one_without_collision() {
        let directory = tempfile::tempdir().unwrap();
        let mut outcomes = Vec::new();
        for (authority, organization) in [
            ("fixture-authority-a", "fixture-org-a"),
            ("fixture-authority-b", "fixture-org-b"),
        ] {
            let key = Ed25519KeyPair::from_pkcs8(
                Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                    .unwrap()
                    .as_ref(),
            )
            .unwrap();
            let policy = serde_json::to_vec(
                &serde_json::json!({"version":2,"lab_only":false,"organization_id":organization,
                "revision":1,"issued_at":100,"expires_at":180,"max_sessions":4,"queue_capacity":4,
                "bindings":[],"rules":[],"revoked_subjects":[]}),
            )
            .unwrap();
            let approval = OwnerApproval {
                version: 2,
                mode: "PRODUCTION_NEW_INSTALLATION".into(),
                operation: Operation::Genesis,
                authority_id: authority.into(),
                organization_id: organization.into(),
                owner: "fixture-owner".into(),
                custodian: "fixture-custodian".into(),
                approved_at: 100,
                expires_at: 200,
                policy_sha256: fingerprint(&policy),
                profile_sha256: "a".repeat(64),
                public_key_sha256: Some(fingerprint(key.public_key().as_ref())),
                base_checkpoint: None,
                revocation_review_sha256: "b".repeat(64),
                excluded_authority_sha256: vec![],
                required_revoked_subjects: vec![],
                policy_expires_at: None,
            };
            let bytes = serde_json::to_vec(&approval).unwrap();
            let approved =
                ApprovedAction::parse(&bytes, &fingerprint(&bytes), Operation::Genesis, 120)
                    .unwrap();
            let publication =
                issue(&approved, &policy, &[], None, 120, |_, sign| sign(&key)).unwrap();
            // The transition receipt consumes revision from Publication.document
            // and lifetime from the nested signed policy bytes.
            let statement: Statement = serde_json::from_slice(&publication.document).unwrap();
            assert_eq!(statement.revision, 1);
            let inner: serde_json::Value =
                serde_json::from_slice(&statement.policy_document).unwrap();
            assert_eq!(inner["issued_at"].as_u64(), Some(100));
            assert_eq!(inner["expires_at"].as_u64(), Some(180));
            let anchor =
                genesis_trust(&approved, &publication, key.public_key().as_ref(), 120).unwrap();
            let floor = publication.checkpoint().unwrap();
            let path = directory
                .path()
                .join(format!("{}.json", publication_stem(authority, 1)));
            production::publish_new(
                &path,
                &[publication],
                &anchor,
                &floor,
                &approval.profile_sha256,
                120,
            )
            .unwrap();
            let trust_path = directory.path().join(format!("{authority}.trust"));
            let checkpoint_path = directory.path().join(format!("{authority}.checkpoint"));
            let trust_bytes = serde_json::to_vec(&anchor).unwrap();
            std::fs::write(&trust_path, &trust_bytes).unwrap();
            std::fs::write(&checkpoint_path, serde_json::to_vec(&floor).unwrap()).unwrap();
            let files = production::ProductionPolicyFiles {
                history: path.clone(),
                publication_directory: None,
                trust_anchor: trust_path,
                trust_anchor_sha256: fingerprint(&trust_bytes),
                checkpoint: checkpoint_path,
                profile_sha256: approval.profile_sha256.clone(),
            };
            let (verified_trust, verified_policy) = files.verify(120).unwrap();
            assert_eq!(verified_trust.organization_id, organization);
            assert_eq!(verified_policy.policy().revision, 1);
            outcomes.push((path.clone(), std::fs::read(path).unwrap()));
        }
        assert_ne!(outcomes[0].0, outcomes[1].0);
        assert_eq!(std::fs::read(&outcomes[0].0).unwrap(), outcomes[0].1);
        assert_eq!(std::fs::read(&outcomes[1].0).unwrap(), outcomes[1].1);
    }
}
