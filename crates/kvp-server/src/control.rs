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
impl ControlStore {
    #[cfg(any(unix, windows))]
    pub fn open(config: ControlConfig) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        fn invalid() -> std::io::Error {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "journal de contrôle invalide",
            )
        }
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
        let mut data = String::new();
        file.read_to_string(&mut data)?;
        if !data.is_empty() && !data.ends_with('\n') {
            return Err(invalid());
        }
        let mut hubs = BTreeSet::new();
        let mut keys = BTreeMap::new();
        let mut enrollments = BTreeMap::new();
        let mut port_changes = BTreeMap::new();
        let mut held_providers = BTreeSet::new();
        let mut last_hash = "0".repeat(64);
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
                || p.organization != config.organization_id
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
                    "hub.create" | "hub.delete" | "provider.hold"
                ) && p.target.is_some())
                || (p.action == "enrollment.request"
                    && !p.target.as_ref().is_some_and(|s| {
                        let Ok(entry) = serde_json::from_str::<EnrollmentRecord>(s) else {
                            return false;
                        };
                        entry.revision > 0
                            && entry.request.organization == config.organization_id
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
                            && request.organization == config.organization_id
                            && request.hub_id == p.id
                            && request.idempotency_key == p.key
                            && serde_json::to_string(&request).is_ok_and(|v| v == *s)
                            && serde_json::to_vec(&request).is_ok_and(|v| sha(&v) == p.request_hash)
                            && port_changes.insert(p.key.clone(), request).is_none()
                    }))
                || p.previous != last_hash
                || r.hash != sha(&serde_json::to_vec(p).map_err(|_| invalid())?)
                || !(match p.action.as_str() {
                    "hub.create" => hubs.insert(p.id.clone()),
                    "hub.delete" => hubs.remove(&p.id),
                    "session.disconnect" => true,
                    "provider.hold" => held_providers.insert(p.id.clone()),
                    "enrollment.request" | "port.change" | "provider.plan" => true,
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
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            organization: config.organization_id,
            token: config.token,
            hubs,
            keys,
            enrollments,
            port_changes,
            held_providers,
            last_hash,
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
            "hub.create" | "hub.delete" | "session.disconnect" | "provider.plan" | "provider.hold"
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
