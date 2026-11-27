//! Local checkpoint custody. Provision this directory on an independently
//! controlled host and protect it from the VPN server's restoration domain.
//!
//! The absolute root passed by the local operator contains four pre-existing
//! private files: `custodian.lock`, `custodian.json`, `trust.json`, and
//! `checkpoint.json`. `custodian.json` fixes version 1, `custodian_sid`,
//! `trust_sha256` (the exact trust file bytes), and `profile_sha256`.
//! Provision the initial checkpoint only after independently verifying its
//! complete signed history. An absent file is never initialized by a request.
//! The caller must protect the custodian host and its backups independently.
use super::{
    custody, fingerprint, verify_chain, verify_chain_tip, Checkpoint, Error, Publication,
    TrustAnchor,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Stored in `custodian.json` inside the separately provisioned private root.
/// The trust anchor, current checkpoint and lock have fixed filenames there.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub version: u16,
    pub custodian_sid: String,
    pub trust_sha256: String,
    pub profile_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvanceRequest {
    pub expected: Checkpoint,
    pub history: Vec<Publication>,
}

#[derive(Debug, Serialize)]
pub struct AdvanceResult {
    pub checkpoint: Checkpoint,
    pub advanced: bool,
}

fn provisioned(
    config: &[u8],
    trust: &[u8],
    sid: &str,
) -> Result<(Configuration, TrustAnchor), Error> {
    let config: Configuration = serde_json::from_slice(config).map_err(|_| Error::Invalid)?;
    if config.version != 1
        || config.custodian_sid != sid
        || !super::hex(&config.profile_sha256)
        || !super::hex(&config.trust_sha256)
        || fingerprint(trust) != config.trust_sha256
    {
        return Err(Error::Trust);
    }
    let trust: TrustAnchor = serde_json::from_slice(trust).map_err(|_| Error::Trust)?;
    trust.validate()?;
    Ok((config, trust))
}

/// Verify a single successor and compare the complete expected checkpoint.
/// A retry is accepted only for the exact candidate already committed.
pub fn verify_advance(
    trust: &TrustAnchor,
    profile_sha256: &str,
    current: &Checkpoint,
    request: &AdvanceRequest,
    now: u64,
) -> Result<AdvanceResult, Error> {
    if !current.valid() || !request.expected.valid() {
        return Err(Error::Replay);
    }
    let candidate = request.history.last().ok_or(Error::Replay)?.checkpoint()?;
    if request.expected.revision.checked_add(1) != Some(candidate.revision) {
        return Err(Error::Replay);
    }
    let predecessor = request
        .history
        .get(request.history.len().checked_sub(2).ok_or(Error::Replay)?)
        .ok_or(Error::Replay)?
        .checkpoint()?;
    if predecessor != request.expected {
        return Err(Error::Replay);
    }
    if current == &candidate {
        verify_chain_tip(&request.history, trust, current, profile_sha256)?;
        return Ok(AdvanceResult {
            checkpoint: candidate,
            advanced: false,
        });
    }
    if current != &request.expected {
        return Err(Error::Replay);
    }
    verify_chain(&request.history, trust, &candidate, profile_sha256, now)?;
    Ok(AdvanceResult {
        checkpoint: candidate,
        advanced: true,
    })
}

pub fn read(root: &Path) -> Result<Checkpoint, Error> {
    custody::with_checkpoint_store(root, |sid, config, trust, checkpoint| {
        provisioned(config, trust, sid)?;
        let checkpoint: Checkpoint =
            serde_json::from_slice(checkpoint).map_err(|_| Error::Storage)?;
        if !checkpoint.valid() {
            return Err(Error::Storage);
        }
        Ok((None, checkpoint))
    })
}

pub fn advance(root: &Path, request: &AdvanceRequest, now: u64) -> Result<AdvanceResult, Error> {
    custody::with_checkpoint_store(root, |sid, config, trust, checkpoint| {
        let (config, trust) = provisioned(config, trust, sid)?;
        let current: Checkpoint = serde_json::from_slice(checkpoint).map_err(|_| Error::Storage)?;
        let result = verify_advance(&trust, &config.profile_sha256, &current, request, now)?;
        let replacement = if result.advanced {
            Some(serde_json::to_vec(&result.checkpoint).map_err(|_| Error::Storage)?)
        } else {
            None
        };
        Ok((replacement, result))
    })
}
