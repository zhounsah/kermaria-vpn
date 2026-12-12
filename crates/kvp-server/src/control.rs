//! LAB_ONLY : journal transactionnel d'hubs vides. Aucun port ni permission n'est créé ici.
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
};
#[cfg(any(unix, windows))]
use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom},
};

#[cfg(unix)]
use std::path::Path;

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RECORDS: usize = 10_000;
const MAX_HUBS: usize = 256;

pub struct ControlConfig {
    pub organization_id: String,
    pub token: String,
    pub journal_path: std::path::PathBuf,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    version: u8,
    sequence: u64,
    organization: String,
    actor: String,
    action: String,
    id: String,
    key: String,
    request_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    previous: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    payload: Payload,
    hash: String,
}
fn sha(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
pub(crate) fn hex_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_session_target(value: &str) -> bool {
    value.split_once('-').is_some_and(|(port, generation)| {
        port.parse::<u32>()
            .is_ok_and(|p| p > 0 && p.to_string() == port)
            && generation.len() == 32
            && generation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
pub(crate) fn valid_key(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && s != "00000000-0000-0000-0000-000000000000"
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct CreateRequest {
    pub organization: String,
    pub id: String,
    pub name: String,
    pub reason_hash: String,
    pub key: String,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AdmissionMode {
    Open,
    Draining,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmissionPolicyExpectation {
    pub revision: u64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AdmissionMaintenanceRequest {
    pub organization: String,
    pub base_revision: u64,
    pub admission: AdmissionMode,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disconnect_existing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_policy: Option<AdmissionPolicyExpectation>,
    pub reason_hash: String,
    pub key: String,
}

impl AdmissionMaintenanceRequest {
    pub(crate) fn valid_options(&self) -> bool {
        (!self.disconnect_existing || self.admission == AdmissionMode::Draining)
            && self.expected_policy.as_ref().is_none_or(|policy| {
                self.admission == AdmissionMode::Open && policy.revision != 0 && hex_hash(&policy.sha256)
            })
    }
}

pub(crate) struct ControlStore {
    file: File,
    pub organization: String,
    pub token: String,
    pub hubs: BTreeSet<String>,
    keys: BTreeMap<String, (String, String)>,
    held_providers: BTreeSet<String>,
    pub enrollments: BTreeMap<String, EnrollmentRecord>,
    pub port_changes: BTreeMap<String, crate::enrollment::PortChangeRequest>,
    last_hash: String,
    admission_revision: u64,
    admission_mode: AdmissionMode,
    admission_last_key: Option<String>,
    poisoned: bool,
    #[cfg(test)]
    fail_next_write: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentRecord {
    pub request: crate::enrollment::EnrollmentRequest,
    pub revision: u64,
}
struct ControlReplay {
    hubs: BTreeSet<String>,
    keys: BTreeMap<String, (String, String)>,
    held_providers: BTreeSet<String>,
    enrollments: BTreeMap<String, EnrollmentRecord>,
    port_changes: BTreeMap<String, crate::enrollment::PortChangeRequest>,
    last_hash: String,
    admission_revision: u64,
    admission_mode: AdmissionMode,
    admission_last_key: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlJournalReview {
    pub schema: &'static str,
    pub organization: String,
    pub journal_sha256: String,
    pub record_count: u64,
    pub admission_revision: u64,
    pub admission: &'static str,
}

/// Replays the exact journal bytes without modifying the journal or service state.
pub fn verify_control_journal(
    bytes: &[u8],
    organization: &str,
) -> std::io::Result<ControlJournalReview> {
    let replay = replay_control_journal(bytes, organization)?;
    Ok(ControlJournalReview {
        schema: "kermaria-engine-control-journal-check-v1",
        organization: organization.to_owned(),
        journal_sha256: sha(bytes),
        record_count: replay.keys.len() as u64,
        admission_revision: replay.admission_revision,
        admission: match replay.admission_mode {
            AdmissionMode::Open => "open",
            AdmissionMode::Draining => "draining",
        },
    })
}

fn invalid() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "journal de contrôle invalide",
    )
}

fn replay_control_journal(bytes: &[u8], organization: &str) -> std::io::Result<ControlReplay> {
    if bytes.len() as u64 > MAX_BYTES || !super::valid_id(organization) {
        return Err(invalid());
    }
    let data = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    if !data.is_empty() && !data.ends_with('\n') {
        return Err(invalid());
    }
    let mut hubs = BTreeSet::new();
    let mut keys = BTreeMap::new();
    let mut enrollments = BTreeMap::new();
    let mut port_changes = BTreeMap::new();
    let mut held_providers = BTreeSet::new();
    let mut last_hash = "0".repeat(64);
    let mut admission_revision = 0u64;
    let mut admission_mode = AdmissionMode::Open;
    let mut admission_last_key = None;
    for (i, line) in data.split_terminator('\n').enumerate() {
        if i >= MAX_RECORDS {
            return Err(invalid());
        }
        let r: Record = serde_json::from_str(line).map_err(|_| invalid())?;
        // Treat the stored record as canonical bytes, not merely valid JSON.
        // str::lines() strips CR and serde_json accepts trailing whitespace,
        // which otherwise lets a modified journal silently reopen.
        if serde_json::to_vec(&r).map_err(|_| invalid())?.as_slice() != line.as_bytes() {
            return Err(invalid());
        }
        let p = &r.payload;
        if p.version != 1
            || p.sequence != (i + 1) as u64
            || p.organization != organization
            || p.actor != "lab-control"
            || !matches!(
                p.action.as_str(),
                "hub.create"
                    | "hub.delete"
                    | "session.disconnect"
                    | "enrollment.request"
                    | "port.change"
                    | "provider.plan"
                    | "provider.hold"
                    | "provider.openvpn-stop"
                    | "admission.change"
            )
            || !super::valid_id(&p.id)
            || !valid_key(&p.key)
            || !hex_hash(&p.request_hash)
            || (p.action == "provider.plan"
                && (p.result.as_deref() != Some("candidate_prepared") || p.target.is_some()))
            || (p.action != "provider.plan" && p.result.is_some())
            || (p.action == "session.disconnect"
                && !p.target.as_deref().is_some_and(valid_session_target))
            || (matches!(
                p.action.as_str(),
                "hub.create" | "hub.delete" | "provider.hold" | "provider.openvpn-stop"
            ) && p.target.is_some())
            || (p.action == "enrollment.request"
                && !p.target.as_ref().is_some_and(|s| {
                    let Ok(entry) = serde_json::from_str::<EnrollmentRecord>(s) else {
                        return false;
                    };
                    entry.revision > 0
                        && entry.request.organization == organization
                        && entry.request.client_id == p.id
                        && entry.request.idempotency_key == p.key
                        && entry.request.certificate_and_mac().is_ok()
                        && serde_json::to_string(&entry).is_ok_and(|v| v == *s)
                        && serde_json::to_vec(&entry.request)
                            .is_ok_and(|v| sha(&v) == p.request_hash)
                        && enrollments.insert(p.id.clone(), entry).is_none()
                }))
            || (p.action == "port.change"
                && !p.target.as_ref().is_some_and(|s| {
                    let Ok(request) =
                        serde_json::from_str::<crate::enrollment::PortChangeRequest>(s)
                    else {
                        return false;
                    };
                    request.validate().is_ok()
                        && request.organization == organization
                        && request.hub_id == p.id
                        && request.idempotency_key == p.key
                        && serde_json::to_string(&request).is_ok_and(|v| v == *s)
                        && serde_json::to_vec(&request).is_ok_and(|v| sha(&v) == p.request_hash)
                        && port_changes.insert(p.key.clone(), request).is_none()
                }))
            || (p.action == "admission.change"
                && !p.target.as_ref().is_some_and(|s| {
                    let Ok(request) = serde_json::from_str::<AdmissionMaintenanceRequest>(s) else {
                        return false;
                    };
                    if p.id != "engine"
                        || request.organization != organization
                        || request.key != p.key
                        || !hex_hash(&request.reason_hash)
                        || !request.valid_options()
                        || request.base_revision != admission_revision
                        || request.admission == admission_mode
                        || admission_revision.checked_add(1).is_none()
                        || !serde_json::to_string(&request).is_ok_and(|v| v == *s)
                        || !serde_json::to_vec(&request).is_ok_and(|v| sha(&v) == p.request_hash)
                    {
                        return false;
                    }
                    admission_revision += 1;
                    admission_mode = request.admission;
                    admission_last_key = Some(request.key);
                    true
                }))
            || p.previous != last_hash
            || r.hash != sha(&serde_json::to_vec(p).map_err(|_| invalid())?)
            || !(match p.action.as_str() {
                "hub.create" => hubs.insert(p.id.clone()),
                "hub.delete" => hubs.remove(&p.id),
                "session.disconnect" => true,
                "provider.hold" => held_providers.insert(p.id.clone()),
                "enrollment.request" | "port.change" | "provider.plan" | "provider.openvpn-stop" | "admission.change" => true,
                _ => false,
            })
            || keys
                .insert(p.key.clone(), (p.id.clone(), p.request_hash.clone()))
                .is_some()
            || hubs.len() > MAX_HUBS
        {
            return Err(invalid());
        }
        last_hash = r.hash;
    }
    Ok(ControlReplay {
        hubs,
        keys,
        held_providers,
        enrollments,
        port_changes,
        last_hash,
        admission_revision,
        admission_mode,
        admission_last_key,
    })
}

impl ControlStore {
    #[cfg(any(unix, windows))]
    pub fn open(config: ControlConfig) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        if !super::valid_id(&config.organization_id)
            || !(32..=256).contains(&config.token.len())
            || !config.token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(invalid());
        }
        #[cfg(unix)]
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&config.journal_path)?;
        #[cfg(unix)]
        {
            // SAFETY: le descripteur appartient au fichier qui reste ouvert durant la vie du service.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            File::open(
                config
                    .journal_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new(".")),
            )?
            .sync_all()?;
        }
        #[cfg(windows)]
        let mut file = {
            use std::os::windows::fs::OpenOptionsExt;
            // Requires an existing journal in a directory with protected ACLs.
            // Exclusive share_mode(0) rejects concurrent opens and rename/delete.
            if std::fs::symlink_metadata(&config.journal_path)?
                .file_type()
                .is_symlink()
            {
                return Err(invalid());
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&config.journal_path)?;
            file.sync_all()?;
            file
        };
        if file.metadata()?.len() > MAX_BYTES {
            return Err(invalid());
        }
        let mut data = Vec::new();
        (&mut file).take(MAX_BYTES + 1).read_to_end(&mut data)?;
        let replay = replay_control_journal(&data, &config.organization_id)?;
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            organization: config.organization_id,
            token: config.token,
            hubs: replay.hubs,
            keys: replay.keys,
            enrollments: replay.enrollments,
            port_changes: replay.port_changes,
            held_providers: replay.held_providers,
            last_hash: replay.last_hash,
            admission_revision: replay.admission_revision,
            admission_mode: replay.admission_mode,
            admission_last_key: replay.admission_last_key,
            poisoned: false,
            #[cfg(test)]
            fail_next_write: false,
        })
    }
    #[cfg(not(any(unix, windows)))]
    pub fn open(_config: ControlConfig) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "journal de contrôle non disponible sur cette plateforme",
        ))
    }
    fn write_and_sync(&mut self, entry: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_next_write {
            self.fail_next_write = false;
            return Err(std::io::Error::other("injected journal write failure"));
        }
        self.file
            .write_all(entry)
            .and_then(|_| self.file.sync_all())
    }
    #[cfg(test)]
    pub(crate) fn inject_write_failure(&mut self) {
        self.fail_next_write = true;
    }
    #[cfg(test)]
    pub(crate) fn test_journal_bytes(&mut self) -> std::io::Result<Vec<u8>> {
        // Read through the owned handle: Windows keeps the journal exclusive.
        // Always restore the append position, including on a failed read.
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        let result = self.file.read_to_end(&mut bytes);
        let restore = self.file.seek(SeekFrom::End(0));
        result?;
        restore?;
        Ok(bytes)
    }
    pub(crate) fn admission_revision(&self) -> u64 {
        self.admission_revision
    }

    pub(crate) fn admission_mode(&self) -> AdmissionMode {
        self.admission_mode
    }

    pub(crate) fn change_admission(
        &mut self,
        request: &AdmissionMaintenanceRequest,
    ) -> Result<(), u16> {
        if self.poisoned {
            return Err(503);
        }
        if request.organization != self.organization {
            return Err(403);
        }
        if !super::valid_id(&request.organization)
            || !hex_hash(&request.reason_hash)
            || !valid_key(&request.key)
            || !request.valid_options()
        {
            return Err(400);
        }
        let body = serde_json::to_vec(request).map_err(|_| 503u16)?;
        let request_hash = sha(&body);
        if let Some((id, hash)) = self.keys.get(&request.key) {
            return if id == "engine"
                && hash == &request_hash
                && self.admission_last_key.as_deref() == Some(&request.key)
                && request.base_revision.checked_add(1) == Some(self.admission_revision)
                && request.admission == self.admission_mode
            {
                Ok(())
            } else {
                Err(409)
            };
        }
        if request.base_revision != self.admission_revision
            || request.admission == self.admission_mode
        {
            return Err(409);
        }
        let next_revision = self.admission_revision.checked_add(1).ok_or(429u16)?;
        if self.keys.len() >= MAX_RECORDS {
            return Err(429);
        }
        let payload = Payload {
            version: 1,
            sequence: self.keys.len() as u64 + 1,
            organization: self.organization.clone(),
            actor: "lab-control".into(),
            action: "admission.change".into(),
            id: "engine".into(),
            key: request.key.clone(),
            request_hash: request_hash.clone(),
            result: None,
            target: Some(String::from_utf8(body).map_err(|_| 503u16)?),
            previous: self.last_hash.clone(),
        };
        let entry_hash = sha(&serde_json::to_vec(&payload).map_err(|_| 503u16)?);
        let mut entry = serde_json::to_vec(&Record {
            payload,
            hash: entry_hash.clone(),
        })
        .map_err(|_| 503u16)?;
        entry.push(b'\n');
        if self.file.metadata().map_err(|_| 503u16)?.len() + entry.len() as u64 > MAX_BYTES {
            return Err(429);
        }
        if self.write_and_sync(&entry).is_err() {
            self.poisoned = true;
            return Err(503);
        }
        self.last_hash = entry_hash;
        self.keys
            .insert(request.key.clone(), ("engine".into(), request_hash));
        self.admission_revision = next_revision;
        self.admission_mode = request.admission;
        self.admission_last_key = Some(request.key.clone());
        Ok(())
    }

    pub fn healthy(&self) -> bool {
        !self.poisoned
    }
    pub fn poison(&mut self) {
        self.poisoned = true;
    }
    pub fn inspect_enrollment(
        &self,
        request: &crate::enrollment::EnrollmentRequest,
    ) -> Result<Option<&EnrollmentRecord>, u16> {
        if self.poisoned {
            return Err(503);
        }
        if request.organization != self.organization {
            return Err(403);
        }
        request.certificate_and_mac().map_err(|_| 400u16)?;
        let hash = sha(&serde_json::to_vec(request).map_err(|_| 503u16)?);
        if let Some((id, previous)) = self.keys.get(&request.idempotency_key) {
            return if id == &request.client_id && previous == &hash {
                self.enrollments.get(id).map(Some).ok_or(503)
            } else {
                Err(409)
            };
        }
        if self.enrollments.contains_key(&request.client_id) {
            return Err(409);
        }
        if self.keys.len() >= MAX_RECORDS {
            return Err(429);
        }
        Ok(None)
    }
    pub fn inspect_port_change(
        &self,
        request: &crate::enrollment::PortChangeRequest,
    ) -> Result<bool, u16> {
        if self.poisoned {
            return Err(503);
        }
        if request.organization != self.organization {
            return Err(403);
        }
        request.validate().map_err(|_| 400u16)?;
        let hash = sha(&serde_json::to_vec(request).map_err(|_| 503u16)?);
        if let Some((id, previous)) = self.keys.get(&request.idempotency_key) {
            return if id == &request.hub_id
                && previous == &hash
                && self.port_changes.contains_key(&request.idempotency_key)
            {
                Ok(true)
            } else {
                Err(409)
            };
        }
        if self.keys.len() >= MAX_RECORDS {
            return Err(429);
        }
        Ok(false)
    }

    pub fn commit_port_change(
        &mut self,
        request: &crate::enrollment::PortChangeRequest,
    ) -> Result<(), u16> {
        if self.inspect_port_change(request)? {
            return Err(409);
        }
        let bytes = serde_json::to_vec(request).map_err(|_| 503u16)?;
        let hash = sha(&bytes);
        let payload = Payload {
            version: 1,
            sequence: self.keys.len() as u64 + 1,
            organization: self.organization.clone(),
            actor: "lab-control".into(),
            action: "port.change".into(),
            id: request.hub_id.clone(),
            key: request.idempotency_key.clone(),
            request_hash: hash.clone(),
            result: None,
            target: Some(String::from_utf8(bytes).map_err(|_| 503u16)?),
            previous: self.last_hash.clone(),
        };
        let entry_hash = sha(&serde_json::to_vec(&payload).map_err(|_| 503u16)?);
        let mut entry = serde_json::to_vec(&Record {
            payload,
            hash: entry_hash.clone(),
        })
        .map_err(|_| 503u16)?;
        entry.push(b'\n');
        if self.file.metadata().map_err(|_| 503u16)?.len() + entry.len() as u64 > MAX_BYTES {
            return Err(429);
        }
        if self.write_and_sync(&entry).is_err() {
            self.poisoned = true;
            return Err(503);
        }
        self.last_hash = entry_hash;
        self.keys.insert(
            request.idempotency_key.clone(),
            (request.hub_id.clone(), hash),
        );
        self.port_changes
            .insert(request.idempotency_key.clone(), request.clone());
        Ok(())
    }
    pub fn commit_enrollment(
        &mut self,
        request: &crate::enrollment::EnrollmentRequest,
        revision: u64,
    ) -> Result<(), u16> {
        if self.inspect_enrollment(request)?.is_some() || revision == 0 {
            return Err(409);
        }
        let entry = EnrollmentRecord {
            request: request.clone(),
            revision,
        };
        let request_hash = sha(&serde_json::to_vec(request).map_err(|_| 503u16)?);
        let payload = Payload {
            version: 1,
            sequence: self.keys.len() as u64 + 1,
            organization: self.organization.clone(),
            actor: "lab-control".into(),
            action: "enrollment.request".into(),
            id: request.client_id.clone(),
            key: request.idempotency_key.clone(),
            request_hash: request_hash.clone(),
            result: None,
            target: Some(serde_json::to_string(&entry).map_err(|_| 503u16)?),
            previous: self.last_hash.clone(),
        };
        let entry_hash = sha(&serde_json::to_vec(&payload).map_err(|_| 503u16)?);
        let mut bytes = serde_json::to_vec(&Record {
            payload,
            hash: entry_hash.clone(),
        })
        .map_err(|_| 503u16)?;
        bytes.push(b'\n');
        if self.file.metadata().map_err(|_| 503u16)?.len() + bytes.len() as u64 > MAX_BYTES {
            return Err(429);
        }
        if self
            .file
            .write_all(&bytes)
            .and_then(|_| self.file.sync_all())
            .is_err()
        {
            self.poisoned = true;
            return Err(503);
        }
        self.last_hash = entry_hash;
        self.keys.insert(
            request.idempotency_key.clone(),
            (request.client_id.clone(), request_hash),
        );
        self.enrollments.insert(request.client_id.clone(), entry);
        Ok(())
    }
    #[cfg(all(test, unix))]
    pub fn inspect(&self, request: &CreateRequest) -> Result<bool, u16> {
        self.inspect_action(request, "hub.create")
    }
    pub fn inspect_action(&self, request: &CreateRequest, action: &str) -> Result<bool, u16> {
        if self.poisoned {
            return Err(503);
        }
        if request.organization != self.organization {
            return Err(403);
        }
        if !super::valid_id(&request.id)
            || request.name.trim().is_empty()
            || request.name.len() > 128
            || !hex_hash(&request.reason_hash)
            || !valid_key(&request.key)
        {
            return Err(400);
        }
        let h = Self::request_hash(request, action)?;
        if let Some((id, old_hash)) = self.keys.get(&request.key) {
            return if id == &request.id && old_hash == &h {
                Ok(true)
            } else {
                Err(409)
            };
        }
        if action == "session.disconnect" && !valid_session_target(&request.name) {
            return Err(400);
        }
        if !matches!(
            action,
            "hub.create" | "hub.delete" | "session.disconnect" | "provider.plan" | "provider.hold" | "provider.openvpn-stop"
        ) || (action == "hub.create" && self.hubs.contains(&request.id))
            || (action == "hub.delete" && !self.hubs.contains(&request.id))
            || (action == "provider.hold" && self.held_providers.contains(&request.id))
        {
            return Err(409);
        }
        if (action == "hub.create" && self.hubs.len() >= MAX_HUBS) || self.keys.len() >= MAX_RECORDS
        {
            return Err(429);
        }
        Ok(false)
    }
    fn request_hash(request: &CreateRequest, action: &str) -> Result<String, u16> {
        // Preserve v1 create fingerprints so old idempotency keys remain valid.
        let bytes = if action == "hub.create" {
            serde_json::to_vec(&(&request.id, &request.name, &request.reason_hash))
        } else {
            serde_json::to_vec(&(action, &request.id, &request.name, &request.reason_hash))
        }
        .map_err(|_| 503u16)?;
        Ok(sha(&bytes))
    }
    #[cfg(all(test, unix))]
    pub fn commit(&mut self, request: &CreateRequest) -> Result<(), u16> {
        self.commit_action(request, "hub.create")
    }
    pub fn commit_action(&mut self, request: &CreateRequest, action: &str) -> Result<(), u16> {
        let hash = Self::request_hash(request, action)?;
        let payload = Payload {
            version: 1,
            sequence: self.keys.len() as u64 + 1,
            organization: self.organization.clone(),
            actor: "lab-control".into(),
            action: action.into(),
            id: request.id.clone(),
            key: request.key.clone(),
            request_hash: hash.clone(),
            result: (action == "provider.plan").then(|| "candidate_prepared".into()),
            target: (action == "session.disconnect").then(|| request.name.clone()),
            previous: self.last_hash.clone(),
        };
        let entry_hash = sha(&serde_json::to_vec(&payload).map_err(|_| 503u16)?);
        let mut entry = serde_json::to_vec(&Record {
            payload,
            hash: entry_hash.clone(),
        })
        .map_err(|_| 503u16)?;
        entry.push(b'\n');
        if self.file.metadata().map_err(|_| 503u16)?.len() + entry.len() as u64 > MAX_BYTES {
            return Err(429);
        }
        if self.write_and_sync(&entry).is_err() {
            self.poisoned = true;
            return Err(503);
        }
        self.last_hash = entry_hash;
        if action == "hub.create" {
            self.hubs.insert(request.id.clone());
        } else if action == "hub.delete" {
            self.hubs.remove(&request.id);
        }
        if action == "provider.hold" {
            self.held_providers.insert(request.id.clone());
        }
        self.keys
            .insert(request.key.clone(), (request.id.clone(), hash));
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    fn config(path: &Path) -> ControlConfig {
        ControlConfig {
            organization_id: "org-a".into(),
            token: "z".repeat(32),
            journal_path: path.to_owned(),
        }
    }
    fn request() -> CreateRequest {
        CreateRequest {
            organization: "org-a".into(),
            id: "new-hub".into(),
            name: "Nouveau".into(),
            reason_hash: sha(b"reason"),
            key: "391a568f-bec0-4924-badd-94c5fa0b8caa".into(),
        }
    }
    #[test]
    fn durable_replay_scoping_lock_and_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        let mut store = ControlStore::open(config(&path)).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
        let mut r = request();
        assert_eq!(store.inspect(&r), Ok(false));
        store.commit(&r).unwrap();
        assert_eq!(store.inspect(&r), Ok(true));
        r.name = "different".into();
        assert_eq!(store.inspect(&r), Err(409));
        r.organization = "org-b".into();
        assert_eq!(store.inspect(&r), Err(403));
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert!(store.hubs.contains("new-hub"));
        assert_eq!(store.inspect(&request()), Ok(true));
        drop(store);
        let mut contents = std::fs::read(&path).unwrap();
        contents.pop();
        std::fs::write(&path, contents).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
    }
    #[test]
    fn held_provider_fence_survives_reopen_and_new_idempotency_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held-control.log");
        let mut store = ControlStore::open(config(&path)).unwrap();
        let mut r = request();
        r.id = "openvpn-lab".into();
        r.name = sha(b"signed session and provider tuple");
        assert_eq!(store.inspect_action(&r, "provider.hold"), Ok(false));
        store.commit_action(&r, "provider.hold").unwrap();
        assert_eq!(store.inspect_action(&r, "provider.hold"), Ok(true));
        assert!(!store.hubs.contains(&r.id));
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.inspect_action(&r, "provider.hold"), Ok(true));
        r.key = "391a568f-bec0-4924-badd-94c5fa0b8cab".into();
        assert_eq!(store.inspect_action(&r, "provider.hold"), Err(409));
        r.id = "other-provider".into();
        assert_eq!(store.inspect_action(&r, "provider.hold"), Ok(false));
        let data = std::fs::read_to_string(&path).unwrap();
        assert!(!data.contains("candidate_prepared"));
    }

    #[test]
    fn delete_is_durable_and_keys_are_action_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        let mut store = ControlStore::open(config(&path)).unwrap();
        let mut r = request();
        store.commit(&r).unwrap();
        assert_eq!(store.inspect_action(&r, "hub.delete"), Err(409));
        r.key = "391a568f-bec0-4924-badd-94c5fa0b8cab".into();
        assert_eq!(store.inspect_action(&r, "hub.delete"), Ok(false));
        store.commit_action(&r, "hub.delete").unwrap();
        assert_eq!(store.inspect_action(&r, "hub.delete"), Ok(true));
        assert_eq!(store.inspect_action(&r, "hub.create"), Err(409));
        let mut foreign = request();
        foreign.organization = "org-b".into();
        assert_eq!(store.inspect_action(&foreign, "hub.delete"), Err(403));
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert!(!store.hubs.contains("new-hub"));
        assert_eq!(store.inspect_action(&r, "hub.delete"), Ok(true));
    }
    #[test]
    fn crlf_and_whitespace_records_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        let mut store = ControlStore::open(config(&path)).unwrap();
        store.commit(&request()).unwrap();
        drop(store);
        let original = std::fs::read(&path).unwrap();
        assert_eq!(original.last(), Some(&b'\n'));
        let mut modified = original.clone();
        modified.insert(modified.len() - 1, b'\r');
        std::fs::write(&path, modified).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
        let mut padded = original;
        padded.insert(padded.len() - 1, b' ');
        std::fs::write(&path, padded).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
    }
    #[test]
    fn changed_valid_record_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        let mut store = ControlStore::open(config(&path)).unwrap();
        store.commit(&request()).unwrap();
        drop(store);
        let contents = std::fs::read_to_string(&path)
            .unwrap()
            .replace("new-hub", "bad-hub");
        std::fs::write(&path, contents).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_control_tests {
    use super::*;
    fn config(path: &std::path::Path) -> ControlConfig {
        ControlConfig {
            organization_id: "org-a".into(),
            token: "z".repeat(32),
            journal_path: path.to_owned(),
        }
    }
    fn request() -> CreateRequest {
        CreateRequest {
            organization: "org-a".into(),
            id: "new-hub".into(),
            name: "Nouveau".into(),
            reason_hash: sha(b"reason"),
            key: "391a568f-bec0-4924-badd-94c5fa0b8caa".into(),
        }
    }
    #[test]
    fn port_change_is_durable_scoped_and_idempotent() {
        use crate::enrollment::{PortChange, PortChangeRequest};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        std::fs::write(&path, b"").unwrap();
        let mut request = PortChangeRequest {
            organization: "org-a".into(),
            hub_id: "hub".into(),
            port_id: 1,
            certificate_thumbprint: "a".repeat(64),
            base_revision: 4,
            base_sha256: "b".repeat(64),
            idempotency_key: "391a568f-bec0-4924-badd-94c5fa0b8caa".into(),
            reason_hash: "c".repeat(64),
            change: PortChange::RevokeCertificate,
        };
        let mut store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.inspect_port_change(&request), Ok(false));
        store.commit_port_change(&request).unwrap();
        assert_eq!(store.inspect_port_change(&request), Ok(true));
        request.port_id = 2;
        assert_eq!(store.inspect_port_change(&request), Err(409));
        request.organization = "org-b".into();
        assert_eq!(store.inspect_port_change(&request), Err(403));
        request.organization = "org-a".into();
        request.port_id = 1;
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.inspect_port_change(&request), Ok(true));
        assert_eq!(store.port_changes.len(), 1);
    }
    #[test]
    fn crlf_record_cannot_be_silently_normalized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        std::fs::write(&path, b"").unwrap();
        let mut store = ControlStore::open(config(&path)).unwrap();
        store.commit_action(&request(), "hub.create").unwrap();
        drop(store);
        let mut bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        bytes.insert(bytes.len() - 1, b'\r');
        std::fs::write(&path, bytes).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
    }
    #[test]
    fn preprovision_and_exclusive_file_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        assert!(ControlStore::open(config(&path)).is_err());
        std::fs::write(&path, b"").unwrap();
        let store = ControlStore::open(config(&path)).unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
        assert!(std::fs::rename(&path, dir.path().join("moved.log")).is_err());
        drop(store);
        assert!(ControlStore::open(config(&path)).is_ok());
    }
    #[test]
    fn durable_replay_and_corruption_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        std::fs::write(&path, b"").unwrap();
        let mut store = ControlStore::open(config(&path)).unwrap();
        let first = request();
        assert_eq!(store.inspect_action(&first, "hub.create"), Ok(false));
        store.commit_action(&first, "hub.create").unwrap();
        assert_eq!(store.inspect_action(&first, "hub.create"), Ok(true));
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert!(store.hubs.contains("new-hub"));
        assert_eq!(store.inspect_action(&first, "hub.create"), Ok(true));
        let mut different = request();
        different.name = "changed".into();
        assert_eq!(store.inspect_action(&different, "hub.create"), Err(409));
        drop(store);
        std::fs::write(&path, b"truncated").unwrap();
        assert!(ControlStore::open(config(&path)).is_err());
    }
}

#[cfg(all(test, any(unix, windows)))]
mod admission_tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, ControlConfig) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.log");
        std::fs::write(&path, b"").unwrap();
        let config = ControlConfig {
            organization_id: "org-a".into(),
            token: "z".repeat(32),
            journal_path: path,
        };
        (dir, config)
    }
    fn config(path: &std::path::Path) -> ControlConfig {
        ControlConfig {
            organization_id: "org-a".into(),
            token: "z".repeat(32),
            journal_path: path.to_owned(),
        }
    }
    fn request() -> AdmissionMaintenanceRequest {
        AdmissionMaintenanceRequest {
            organization: "org-a".into(),
            base_revision: 0,
            admission: AdmissionMode::Draining,
            disconnect_existing: false,
            expected_policy: None,
            reason_hash: sha(b"reason"),
            key: "391a568f-bec0-4924-badd-94c5fa0b8caa".into(),
        }
    }
    #[test]
    fn preflight_empty_legacy_and_admission_history() {
        let empty = verify_control_journal(b"", "org-a").unwrap();
        assert_eq!(
            empty.journal_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(empty.record_count, 0);
        assert_eq!(empty.admission_revision, 0);
        assert_eq!(empty.admission, "open");
        assert!(verify_control_journal(b"", "").is_err());
        let (_dir, cfg) = setup();
        let path = cfg.journal_path.clone();
        let mut store = ControlStore::open(cfg).unwrap();
        let legacy = CreateRequest {
            organization: "org-a".into(),
            id: "hub".into(),
            name: "name".into(),
            reason_hash: sha(b"reason"),
            key: "391a568f-bec0-4924-badd-94c5fa0b8cac".into(),
        };
        store.commit_action(&legacy, "hub.create").unwrap();
        let legacy_bytes = store.test_journal_bytes().unwrap();
        let review = verify_control_journal(&legacy_bytes, "org-a").unwrap();
        assert_eq!(
            (
                review.record_count,
                review.admission_revision,
                review.admission
            ),
            (1, 0, "open")
        );
        assert!(verify_control_journal(&legacy_bytes, "org-b").is_err());
        store.change_admission(&request()).unwrap();
        let bytes = store.test_journal_bytes().unwrap();
        let review = verify_control_journal(&bytes, "org-a").unwrap();
        assert_eq!(review.schema, "kermaria-engine-control-journal-check-v1");
        assert_eq!(review.organization, "org-a");
        assert_eq!(
            (
                review.record_count,
                review.admission_revision,
                review.admission
            ),
            (2, 1, "draining")
        );
        assert_eq!(
            review.journal_sha256,
            "cdceb7de31be613a4c70e624fc7fe51e39a6a697b93c9f3a3e89246a8c6dcb9c"
        );
        let json = serde_json::to_value(&review).unwrap();
        assert_eq!(json["journalSha256"], review.journal_sha256);
        assert_eq!(json["recordCount"], 2);
        assert_eq!(json["admissionRevision"], 1);
        let mut reopen = request();
        reopen.base_revision = 1;
        reopen.admission = AdmissionMode::Open;
        reopen.key = "391a568f-bec0-4924-badd-94c5fa0b8cab".into();
        store.change_admission(&reopen).unwrap();
        let bytes = store.test_journal_bytes().unwrap();
        let review = verify_control_journal(&bytes, "org-a").unwrap();
        assert_eq!(
            (
                review.record_count,
                review.admission_revision,
                review.admission
            ),
            (3, 2, "open")
        );
        drop(store);
        let reopened = ControlStore::open(config(&path)).unwrap();
        assert_eq!(review.admission_revision, reopened.admission_revision());
        assert!(reopened.admission_mode() == AdmissionMode::Open);
    }

    #[test]
    fn preflight_rejects_corruption_and_noncanonical_bytes() {
        let (_dir, cfg) = setup();
        let mut store = ControlStore::open(cfg).unwrap();
        store.change_admission(&request()).unwrap();
        let bytes = store.test_journal_bytes().unwrap();
        let mut truncated = bytes.clone();
        truncated.pop();
        let mut crlf = bytes.clone();
        crlf.insert(crlf.len() - 1, b'\r');
        let mut modified = bytes.clone();
        modified[10] ^= 1;
        let mut invalid_utf8 = bytes.clone();
        invalid_utf8[0] = 0xff;
        let mut record: Record = serde_json::from_slice(&bytes).unwrap();
        let mut transition = request();
        transition.base_revision = 1;
        let body = serde_json::to_string(&transition).unwrap();
        record.payload.request_hash = sha(body.as_bytes());
        record.payload.target = Some(body);
        record.hash = sha(&serde_json::to_vec(&record.payload).unwrap());
        let semantic_corruption =
            format!("{}\n", serde_json::to_string(&record).unwrap()).into_bytes();
        for bad in [
            &truncated,
            &crlf,
            &modified,
            &invalid_utf8,
            &semantic_corruption,
        ] {
            assert!(verify_control_journal(bad, "org-a").is_err());
        }
        assert!(verify_control_journal(&vec![b' '; MAX_BYTES as usize + 1], "org-a").is_err());
    }

    #[test]
    fn durable_admission_replay_and_cas() {
        let (_dir, cfg) = setup();
        let path = cfg.journal_path.clone();
        let mut store = ControlStore::open(cfg).unwrap();
        assert_eq!(store.admission_revision(), 0);
        assert!(store.admission_mode() == AdmissionMode::Open);
        let mut first = request();
        assert_eq!(store.change_admission(&first), Ok(()));
        assert_eq!(store.change_admission(&first), Ok(()));
        first.reason_hash = sha(b"other");
        assert_eq!(store.change_admission(&first), Err(409));
        first.reason_hash = sha(b"reason");
        let mut other = request();
        other.key = "391a568f-bec0-4924-badd-94c5fa0b8cab".into();
        assert_eq!(store.change_admission(&other), Err(409));
        drop(store);
        let mut store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.admission_revision(), 1);
        assert!(store.admission_mode() == AdmissionMode::Draining);
        assert_eq!(store.change_admission(&first), Ok(()));
        other.base_revision = 1;
        other.admission = AdmissionMode::Open;
        assert_eq!(store.change_admission(&other), Ok(()));
        assert_eq!(store.change_admission(&first), Err(409));
        assert_eq!(store.change_admission(&other), Ok(()));
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.admission_revision(), 2);
        assert!(store.admission_mode() == AdmissionMode::Open);
    }
    #[test]
    fn disconnect_admission_survives_restart_and_replay_is_fenced() {
        let (_dir, cfg) = setup();
        let path = cfg.journal_path.clone();
        let mut store = ControlStore::open(cfg).unwrap();
        let legacy = request();
        assert!(!serde_json::to_string(&legacy).unwrap().contains("disconnectExisting"));
        store.change_admission(&legacy).unwrap();
        let mut open = request();
        open.base_revision = 1;
        open.admission = AdmissionMode::Open;
        open.key = "391a568f-bec0-4924-badd-94c5fa0b8cab".into();
        store.change_admission(&open).unwrap();
        let mut disconnect = request();
        disconnect.base_revision = 2;
        disconnect.key = "391a568f-bec0-4924-badd-94c5fa0b8cac".into();
        disconnect.disconnect_existing = true;
        store.change_admission(&disconnect).unwrap();
        drop(store);
        let mut store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.admission_revision(), 3);
        assert!(store.admission_mode() == AdmissionMode::Draining);
        assert_eq!(store.change_admission(&disconnect), Ok(()));
        open.base_revision = 3;
        open.key = "391a568f-bec0-4924-badd-94c5fa0b8cad".into();
        store.change_admission(&open).unwrap();
        assert_eq!(store.change_admission(&disconnect), Err(409));
        open.disconnect_existing = true;
        assert_eq!(store.change_admission(&open), Err(400));
        drop(store);
        let mut store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.admission_revision(), 4);
        assert!(store.admission_mode() == AdmissionMode::Open);
        assert_eq!(store.change_admission(&disconnect), Err(409));
    }
    #[test]
    fn admission_failed_write_poison_and_validation() {
        let (_dir, cfg) = setup();
        let path = cfg.journal_path.clone();
        let mut store = ControlStore::open(cfg).unwrap();
        let mut r = request();
        r.organization = "foreign".into();
        assert_eq!(store.change_admission(&r), Err(403));
        r.organization = "org-a".into();
        r.reason_hash = "invalid".into();
        assert_eq!(store.change_admission(&r), Err(400));
        r.reason_hash = sha(b"reason");
        r.admission = AdmissionMode::Open;
        assert_eq!(store.change_admission(&r), Err(409));
        r.admission = AdmissionMode::Draining;
        store.inject_write_failure();
        assert_eq!(store.change_admission(&r), Err(503));
        assert!(!store.healthy());
        assert_eq!(store.admission_revision(), 0);
        assert!(store.admission_mode() == AdmissionMode::Open);
        assert_eq!(store.change_admission(&r), Err(503));
        drop(store);
        let store = ControlStore::open(config(&path)).unwrap();
        assert!(store.healthy());
        assert_eq!(store.admission_revision(), 0);
        assert!(store.admission_mode() == AdmissionMode::Open);
    }
    #[test]
    fn legacy_entries_and_endurance_limit() {
        let (_dir, cfg) = setup();
        let path = cfg.journal_path.clone();
        let mut store = ControlStore::open(cfg).unwrap();
        let legacy = CreateRequest {
            organization: "org-a".into(),
            id: "hub".into(),
            name: "name".into(),
            reason_hash: sha(b"reason"),
            key: "391a568f-bec0-4924-badd-94c5fa0b8cac".into(),
        };
        store.commit_action(&legacy, "hub.create").unwrap();
        drop(store);
        let mut store = ControlStore::open(config(&path)).unwrap();
        assert_eq!(store.admission_revision(), 0);
        assert!(store.admission_mode() == AdmissionMode::Open);
        let mut collision = request();
        collision.key = legacy.key;
        assert_eq!(store.change_admission(&collision), Err(409));
        while store.keys.len() < MAX_RECORDS {
            store.keys.insert(
                format!("fixture-{}", store.keys.len()),
                (String::new(), String::new()),
            );
        }
        assert_eq!(store.change_admission(&request()), Err(429));
        assert_eq!(store.admission_revision(), 0);
        assert!(store.admission_mode() == AdmissionMode::Open);
    }

    #[test]
    fn replay_rejects_invalid_transition_even_with_recomputed_record_hash() {
        let (_dir, cfg) = setup();
        let path = cfg.journal_path.clone();
        let mut store = ControlStore::open(cfg).unwrap();
        store.change_admission(&request()).unwrap();
        drop(store);
        let data = std::fs::read_to_string(&path).unwrap();
        let original: Record = serde_json::from_str(data.trim_end()).unwrap();
        for mutation in 0..4 {
            let mut record: Record = serde_json::from_str(data.trim_end()).unwrap();
            match mutation {
                0 => record.payload.id = "other".into(),
                1 => record.payload.request_hash = "0".repeat(64),
                2 => record.payload.key = "391a568f-bec0-4924-badd-94c5fa0b8cab".into(),
                _ => {
                    let mut r = request();
                    r.base_revision = 1;
                    let body = serde_json::to_string(&r).unwrap();
                    record.payload.request_hash = sha(body.as_bytes());
                    record.payload.target = Some(body);
                }
            }
            record.hash = sha(&serde_json::to_vec(&record.payload).unwrap());
            std::fs::write(
                &path,
                format!("{}\n", serde_json::to_string(&record).unwrap()),
            )
            .unwrap();
            assert!(ControlStore::open(config(&path)).is_err());
        }
        assert_eq!(original.payload.action, "admission.change");
    }
}
