//! LAB_ONLY authenticated replay journal. A trusted, independent anchor is
//! mandatory; a single local file cannot detect restoration of a valid prefix
//! or a full machine snapshot. The anchor also owns current-policy serialization.
//! The journal and DPAPI blob must reside in a pre-provisioned directory whose
//! Windows ACLs deny modification/read of the blob to untrusted users, prevent
//! path replacement/reparse traversal, and restrict writers to the service.
//! These ACLs, signer and policy identity are deployment prerequisites; this
//! module does not verify them. No peer or tunnel operations are performed.
use crate::{
    proof::{CurrentPolicyAndReplayGuard, GuardError},
    valid_id,
};
use ring::{digest::SHA256, hmac};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

const LIMIT: u64 = 16 * 1024 * 1024;
const DOMAIN: &[u8] = b"KVP-WG-REPLAY-JOURNAL-V1\0";

/// Must be independently durable and rollback-resistant. Methods serialize all
/// journal writers AND effective-policy updates, and fail on uncertainty. The
/// verify call also checks that the supplied policy is currently effective.
/// advance is an atomic compare-and-set; partial failures must be treated as
/// unknown. Never back this anchor solely with the same machine/snapshot.
pub trait ExternalAnchor {
    fn verify(&mut self, head: &[u8; 32], org: &str, policy: &[u8; 32]) -> Result<(), GuardError>;
    fn advance(
        &mut self,
        previous: &[u8; 32],
        next: &[u8; 32],
        org: &str,
        policy: &[u8; 32],
    ) -> Result<(), GuardError>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    scope: [u8; 32],
    revision: u64,
    grant: [u8; 32],
    previous: [u8; 32],
    tag: [u8; 32],
}
fn tag(
    key: &hmac::Key,
    scope: &[u8; 32],
    revision: u64,
    grant: &[u8; 32],
    previous: &[u8; 32],
) -> [u8; 32] {
    let mut ctx = hmac::Context::with_key(key);
    for part in [
        DOMAIN,
        scope.as_slice(),
        &revision.to_be_bytes(),
        grant.as_slice(),
        previous.as_slice(),
    ] {
        ctx.update(part);
    }
    let mut out = [0; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}
fn scope(org: &str, principal: &str) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&SHA256);
    ctx.update(DOMAIN);
    ctx.update(&(org.len() as u64).to_be_bytes());
    ctx.update(org.as_bytes());
    ctx.update(&(principal.len() as u64).to_be_bytes());
    ctx.update(principal.as_bytes());
    let mut out = [0; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}
fn genesis(key: &hmac::Key) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(hmac::sign(key, DOMAIN).as_ref());
    out
}

#[cfg(target_os = "linux")]
type HeldFile = crate::lab_key_registry::LockedFile;
#[cfg(not(target_os = "linux"))]
type HeldFile = File;

/// Holds the file lock for its lifetime. It never creates or repairs a missing
/// journal. The caller must use an initialized and independently anchored file.
pub struct FileGuard<A> {
    file: HeldFile,
    anchor: A,
    key: hmac::Key,
    head: [u8; 32],
    entries: BTreeMap<[u8; 32], (u64, [u8; 32])>,
    poisoned: bool,
}

#[cfg(windows)]
fn locked(path: &Path) -> std::io::Result<File> {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    // OPEN_REPARSE_POINT avoids following a final-component reparse point;
    // protected parent components are still a deployment requirement.
    OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .custom_flags(0x00200000)
        .open(path)
}
#[cfg(target_os = "linux")]
fn locked(path: &Path) -> std::io::Result<HeldFile> {
    // Shares the qualified-filesystem check and RAII flock guard with the
    // LAB key registry, including failure paths before FileGuard construction.
    crate::lab_key_registry::open_locked(path)
        .map_err(|_| std::io::Error::other("exclusive journal unavailable"))
}
#[cfg(not(any(windows, target_os = "linux")))]
fn locked(_: &Path) -> std::io::Result<HeldFile> {
    Err(std::io::Error::other("exclusive journal unavailable"))
}

impl<A: ExternalAnchor> FileGuard<A> {
    /// The 32-byte key must be unsealed from machine-protected storage by the
    /// caller. This function is also used with a fixture key in file tests.
    /// Existing initialized journal and independent anchor are mandatory.
    pub fn open(path: &Path, key: &[u8; 32], anchor: A) -> Result<Self, GuardError> {
        #[cfg(windows)]
        crate::machine_storage::require_machine_storage()?;
        if *key == [0; 32] {
            return Err(GuardError);
        }
        let mut file = locked(path).map_err(|_| GuardError)?;
        if !file.metadata().map_err(|_| GuardError)?.is_file()
            || file.metadata().map_err(|_| GuardError)?.len() > LIMIT
        {
            return Err(GuardError);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if file.metadata().map_err(|_| GuardError)?.file_attributes() & 0x400 != 0 {
                return Err(GuardError);
            }
        }
        let mut bytes = Vec::new();
        let reader: &mut File = &mut file;
        reader
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| GuardError)?;
        if bytes.len() < 32 || bytes.len() as u64 > LIMIT {
            return Err(GuardError);
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let mut head = genesis(&key);
        if bytes[..32] != head {
            return Err(GuardError);
        }
        let lines = &bytes[32..];
        if !lines.is_empty() && !lines.ends_with(b"\n") {
            return Err(GuardError);
        }
        let mut entries = BTreeMap::new();
        let records = if lines.is_empty() {
            lines
        } else {
            &lines[..lines.len() - 1]
        };
        for line in records.split(|b| *b == b'\n') {
            if line.is_empty() {
                if records.is_empty() {
                    break;
                }
                return Err(GuardError);
            }
            let e: Entry = serde_json::from_slice(line).map_err(|_| GuardError)?;
            if e.revision == 0
                || e.previous != head
                || e.tag != tag(&key, &e.scope, e.revision, &e.grant, &e.previous)
                || entries.get(&e.scope).is_some_and(|(n, _)| e.revision <= *n)
            {
                return Err(GuardError);
            }
            head = e.tag;
            entries.insert(e.scope, (e.revision, e.grant));
        }
        file.seek(SeekFrom::End(0)).map_err(|_| GuardError)?;
        Ok(Self {
            file,
            anchor,
            key,
            head,
            entries,
            poisoned: false,
        })
    }
}
impl<A: ExternalAnchor> CurrentPolicyAndReplayGuard for FileGuard<A> {
    fn check_and_commit(
        &mut self,
        org: &str,
        principal: &str,
        policy: &[u8; 32],
        revision: u64,
        grant: &[u8; 32],
    ) -> Result<(), GuardError> {
        if self.poisoned || !valid_id(org) || !valid_id(principal) || revision == 0 {
            return Err(GuardError);
        }
        if self.anchor.verify(&self.head, org, policy).is_err() {
            self.poisoned = true;
            return Err(GuardError);
        }
        let s = scope(org, principal);
        if let Some((old, hash)) = self.entries.get(&s) {
            if revision == *old && grant == hash {
                return Ok(());
            }
            if revision <= *old {
                return Err(GuardError);
            }
        }
        let next = tag(&self.key, &s, revision, grant, &self.head);
        let entry = Entry {
            scope: s,
            revision,
            grant: *grant,
            previous: self.head,
            tag: next,
        };
        let mut bytes = serde_json::to_vec(&entry).map_err(|_| GuardError)?;
        bytes.push(b'\n');
        let size = self.file.metadata().map_err(|_| GuardError)?.len();
        if size
            .checked_add(bytes.len() as u64)
            .is_none_or(|n| n > LIMIT)
        {
            return Err(GuardError);
        }
        // From the first write onward every failure is uncertain and poisons
        // this handle. A crash between sync and anchor CAS fails closed on open.
        self.poisoned = true;
        self.file
            .write_all(&bytes)
            .and_then(|_| self.file.sync_all())
            .map_err(|_| GuardError)?;
        self.anchor.advance(&self.head, &next, org, policy)?;
        self.entries.insert(s, (revision, *grant));
        self.head = next;
        self.poisoned = false;
        Ok(())
    }
}

/// Build genesis bytes for a trusted provisioning process. The provisioner must
/// atomically install and anchor them outside this module; never recreate a lost
/// journal during normal startup. The key must remain machine-protected.
pub fn provisioning_genesis(key: &[u8; 32]) -> [u8; 32] {
    genesis(&hmac::Key::new(hmac::HMAC_SHA256, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    #[derive(Clone)]
    struct Anchor(Rc<RefCell<AnchorState>>);
    struct AnchorState {
        head: [u8; 32],
        policy: [u8; 32],
        fail_advance: bool,
    }
    impl ExternalAnchor for Anchor {
        fn verify(
            &mut self,
            head: &[u8; 32],
            org: &str,
            policy: &[u8; 32],
        ) -> Result<(), GuardError> {
            let s = self.0.borrow();
            if &s.head != head || &s.policy != policy || org != "org-a" {
                return Err(GuardError);
            }
            Ok(())
        }
        fn advance(
            &mut self,
            old: &[u8; 32],
            next: &[u8; 32],
            org: &str,
            policy: &[u8; 32],
        ) -> Result<(), GuardError> {
            self.verify(old, org, policy)?;
            let mut s = self.0.borrow_mut();
            if s.fail_advance {
                return Err(GuardError);
            }
            s.head = *next;
            Ok(())
        }
    }
    fn setup() -> (tempfile::TempDir, std::path::PathBuf, [u8; 32], Anchor) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let key = [11; 32];
        let head = provisioning_genesis(&key);
        std::fs::write(&path, head).unwrap();
        let anchor = Anchor(Rc::new(RefCell::new(AnchorState {
            head,
            policy: [9; 32],
            fail_advance: false,
        })));
        (dir, path, key, anchor)
    }
    #[test]
    fn restart_monotonicity_and_exclusive_lock() {
        let (_dir, path, key, anchor) = setup();
        let mut first = FileGuard::open(&path, &key, anchor.clone()).unwrap();
        assert!(FileGuard::open(&path, &key, anchor.clone()).is_err());
        assert!(first
            .check_and_commit("org-a", "principal-a", &[9; 32], 2, &[2; 32])
            .is_ok());
        drop(first);
        let mut after = FileGuard::open(&path, &key, anchor).unwrap();
        assert!(after
            .check_and_commit("org-a", "principal-a", &[9; 32], 2, &[2; 32])
            .is_ok());
        assert!(after
            .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
            .is_err());
        assert!(after
            .check_and_commit("org-a", "principal-a", &[9; 32], 2, &[3; 32])
            .is_err());
        assert!(after
            .check_and_commit("org-a", "principal-a", &[9; 32], 3, &[3; 32])
            .is_ok());
    }
    #[test]
    fn missing_truncated_tampered_and_restored_prefix_fail_closed() {
        let (_dir, path, key, anchor) = setup();
        let original = std::fs::read(&path).unwrap();
        {
            let mut guard = FileGuard::open(&path, &key, anchor.clone()).unwrap();
            guard
                .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
                .unwrap();
        }
        let valid = std::fs::read(&path).unwrap();
        std::fs::write(&path, &original).unwrap();
        let mut restored = FileGuard::open(&path, &key, anchor.clone()).unwrap();
        assert!(restored
            .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
            .is_err());
        drop(restored);
        std::fs::write(&path, &valid[..valid.len() - 1]).unwrap();
        assert!(FileGuard::open(&path, &key, anchor.clone()).is_err());
        let mut altered = valid;
        altered[32] = b'X';
        std::fs::write(&path, &altered).unwrap();
        assert!(FileGuard::open(&path, &key, anchor.clone()).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(FileGuard::open(&path, &key, anchor).is_err());
    }
    #[test]
    fn failed_anchor_after_sync_poison_and_restart_refuse() {
        let (_dir, path, key, anchor) = setup();
        anchor.0.borrow_mut().fail_advance = true;
        let mut guard = FileGuard::open(&path, &key, anchor.clone()).unwrap();
        assert!(guard
            .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
            .is_err());
        anchor.0.borrow_mut().fail_advance = false;
        assert!(guard
            .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
            .is_err());
        drop(guard);
        let mut restarted = FileGuard::open(&path, &key, anchor).unwrap();
        assert!(restarted
            .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
            .is_err());
    }
    #[test]
    fn changed_policy_or_wrong_scope_refuse() {
        let (_dir, path, key, anchor) = setup();
        let mut guard = FileGuard::open(&path, &key, anchor).unwrap();
        assert!(guard
            .check_and_commit("org-a", "principal-a", &[8; 32], 1, &[1; 32])
            .is_err());
        assert!(guard
            .check_and_commit("org-a", "principal-a", &[9; 32], 1, &[1; 32])
            .is_err());
    }
}
