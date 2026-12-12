
use super::{read_file_shared, Config, Failure, ProductionPolicyFiles};
use crate::storage_guard::{self, RequiredFile};
use kvp_policy::{fingerprint, production::Error, VerifiedPolicy};
use serde::Deserialize;
use serde_json::Value;
use std::{path::{Path, PathBuf}, time::Duration};

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Ownership {
    operation_id: String,
    engine_config_sha256: String,
    host_config_sha256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Intent {
    schema: String,
    review_id: String,
    old_engine_sha256: String,
    new_engine_sha256: String,
    new_host_sha256: String,
    new_marker_sha256: String,
    confirmed_local_rights: bool,
    live_local_withdrawal: bool,
    #[serde(default)]
    live_subject_networks: bool,
    was_running: bool,
    policy_revision: u64,
    policy_sha256: String,
}

pub(super) struct CommittedWithdrawal {
    path: PathBuf,
    configuration_sha256: String,
    fixed: Value,
}

// These are the only fields the existing local publication repins. The
// previous authority key, trust anchor and checkpoint lineage are rechecked
// independently by the policy verifier.
fn fixed_configuration(bytes: &[u8]) -> Result<Value, Error> {
    let mut value: Value = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    let fields = value.as_object_mut().ok_or(Error::Invalid)?;
    fields.remove("policy_document");
    fields.remove("policy_signature");
    fields.remove("policy_public_key");
    let authority = fields.get_mut("production_authority").and_then(Value::as_object_mut).ok_or(Error::Invalid)?;
    authority.remove("history");
    authority.remove("checkpoint");
    Ok(value)
}

fn digest_matches(digest: &str, bytes: &[u8]) -> bool {
    fingerprint(bytes).eq_ignore_ascii_case(digest)
}

fn read(path: &Path, maximum: u64) -> Result<Vec<u8>, Error> {
    // Read one stable file handle across an atomic replacement without locking
    // the pathname against the management transaction's next rename.
    read_file_shared(path, 1, maximum, 5).map_err(|_| Error::Storage)
}

fn path_check(paths: &[&Path]) -> Result<(), Error> {
    let files: Vec<_> = paths.iter().map(|path| RequiredFile { path, confidential: false }).collect();
    storage_guard::verify(&files, Duration::from_secs(3)).map_err(|_| Error::Storage)
}

impl CommittedWithdrawal {
    pub(super) fn new(path: &Path, bytes: &[u8]) -> Result<Self, Failure> {
        Ok(Self {
            path: path.to_owned(),
            configuration_sha256: fingerprint(bytes),
            fixed: fixed_configuration(bytes)?,
        })
    }

    pub(super) fn read(&mut self, previous: &ProductionPolicyFiles, now: u64)
        -> Result<Option<(ProductionPolicyFiles, VerifiedPolicy)>, Error>
    {
        let directory = self.path.parent().ok_or(Error::Invalid)?;
        let marker_path = directory.join("ownership.json");
        let marker_bytes = read(&marker_path, 8192)?;
        let marker: Ownership = serde_json::from_slice(&marker_bytes).map_err(|_| Error::Invalid)?;
        if marker.engine_config_sha256.eq_ignore_ascii_case(&self.configuration_sha256) {
            return Ok(None);
        }
        if marker.operation_id.len() != 32 || !marker.operation_id.bytes().all(|byte|
            byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Invalid);
        }

        // Ownership is published last, after engine and host configuration.
        // Match it to the authorized transition and to our actual predecessor.
        let intent_path = directory.join(format!("transition-{}", marker.operation_id)).join("pending.json");
        let host_path = directory.join("host.json");
        let intent_bytes = read(&intent_path, 8192)?;
        let intent: Intent = serde_json::from_slice(&intent_bytes).map_err(|_| Error::Invalid)?;
        if intent.schema != "kermaria-policy-transition-intent-v1" || intent.review_id != marker.operation_id
            || !intent.was_running
            || !matches!((intent.live_local_withdrawal, intent.live_subject_networks),
                (true, false) if intent.confirmed_local_rights)
                && !matches!((intent.live_local_withdrawal, intent.live_subject_networks), (false, true))
            || !intent.old_engine_sha256.eq_ignore_ascii_case(&self.configuration_sha256)
            || !intent.new_engine_sha256.eq_ignore_ascii_case(&marker.engine_config_sha256)
            || !intent.new_host_sha256.eq_ignore_ascii_case(&marker.host_config_sha256)
            || !digest_matches(&intent.new_marker_sha256, &marker_bytes)
        {
            return Err(Error::Invalid);
        }
        let bytes = read(&self.path, 65536)?;
        let host = read(&host_path, 16384)?;
        if !digest_matches(&marker.engine_config_sha256, &bytes) || !digest_matches(&marker.host_config_sha256, &host)
            || fixed_configuration(&bytes)? != self.fixed
        {
            return Err(Error::Invalid);
        }
        let config = Config::parse(&bytes).map_err(|_| Error::Invalid)?;
        let files = &config.production_authority;
        path_check(&[&self.path, &marker_path, &host_path, &intent_path, &config.policy_document, &config.policy_signature,
            &config.policy_public_key, &files.history, &files.checkpoint, &files.trust_anchor])?;
        let document = read(&config.policy_document, 1_048_576)?;
        let signature = read(&config.policy_signature, 4096)?;
        let key = read(&config.policy_public_key, 256)?;
        let verified = files.verify_local_successor(previous, &document, &signature, &key, &config.policy_organization, now)?;
        if verified.policy().revision != intent.policy_revision || !digest_matches(&intent.policy_sha256, verified.document())
            || read(&marker_path, 8192)? != marker_bytes || read(&self.path, 65536)? != bytes
            || read(&host_path, 16384)? != host || read(&intent_path, 8192)? != intent_bytes
        {
            return Err(Error::Replay);
        }
        self.configuration_sha256 = marker.engine_config_sha256;
        Ok(Some((config.production_authority, verified)))
    }
}
