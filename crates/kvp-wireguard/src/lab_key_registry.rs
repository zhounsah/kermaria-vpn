//! LAB_ONLY local key registry. Not an admission or production authority.
//!
//! One locked append-only file serializes cooperative local processes. A separate
//! rollback-resistant anchor must be supplied and must itself hold an exclusive
//! policy/registry lease for this object's lifetime. Neither a file lock nor an
//! authenticated local journal can detect a full snapshot rollback by itself.
use base64::{engine::general_purpose::STANDARD, Engine};
use kvp_policy::{
    Error, ProviderProtocol, RevisionStore, VerifiedPolicy, WireGuardKeyRegistry, WireGuardKeyScope,
};
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const DOMAIN: &[u8] = b"KVP-WG-LAB-KEY-REGISTRY-V1\0";
const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RECORDS: usize = 4096;
const MAX_BINDINGS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryError;

/// Independent authority supplied by the caller. It must serialize policy
/// changes and registry writers across all organizations for the whole lifetime
/// of the registry/lease. `advance` must atomically compare the anchored head and
/// current policy before persisting the new head. No implementation ships here.
pub trait RegistryAnchor {
    fn verify_head(&mut self, head: &[u8; 32]) -> Result<(), RegistryError>;
    fn verify_policy(
        &mut self,
        organization: &str,
        revision: u64,
        policy_hash: &str,
    ) -> Result<(), RegistryError>;
    fn advance(
        &mut self,
        previous: &[u8; 32],
        next: &[u8; 32],
        organization: &str,
        revision: u64,
        policy_hash: &str,
    ) -> Result<(), RegistryError>;
}

/// Public identities only. This is input to a LAB fixture, not evidence that a
/// signed policy authorizes the identity; callers must independently verify it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub public_key: [u8; 32],
    pub organization_id: String,
    pub certificate_sha256: String,
    pub hub_id: String,
    pub port_id: u32,
    pub provider_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    sequence: u64,
    organization_id: String,
    revision: u64,
    policy_sha256: String,
    bindings: Vec<Binding>,
    previous: [u8; 32],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    payload: Payload,
    tag: [u8; 32],
}
#[derive(Clone)]
struct Current {
    revision: u64,
    policy_sha256: String,
    bindings: Vec<Binding>,
}
#[derive(Default)]
struct State {
    sequence: u64,
    organizations: BTreeMap<String, Current>,
    tombstones: BTreeMap<[u8; 32], Binding>,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn digest_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_binding(b: &Binding, org: &str) -> bool {
    b.public_key != [0; 32]
        && b.organization_id == org
        && valid_id(&b.organization_id)
        && digest_hex(&b.certificate_sha256)
        && valid_id(&b.hub_id)
        && b.port_id != 0
        && valid_id(&b.provider_id)
}
fn tag(key: &hmac::Key, payload: &Payload) -> Result<[u8; 32], RegistryError> {
    let bytes = serde_json::to_vec(payload).map_err(|_| RegistryError)?;
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(DOMAIN);
    ctx.update(&bytes);
    let mut out = [0; 32];
    out.copy_from_slice(ctx.sign().as_ref());
    Ok(out)
}
fn genesis(key: &hmac::Key) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(hmac::sign(key, DOMAIN).as_ref());
    out
}
fn hash(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

impl State {
    fn validate(&self, p: &Payload) -> Result<bool, RegistryError> {
        if !valid_id(&p.organization_id)
            || p.revision == 0
            || !digest_hex(&p.policy_sha256)
            || p.bindings.len() > MAX_BINDINGS
        {
            return Err(RegistryError);
        }
        let mut keys = BTreeSet::new();
        for b in &p.bindings {
            if !valid_binding(b, &p.organization_id)
                || !keys.insert(b.public_key)
                || self
                    .tombstones
                    .get(&b.public_key)
                    .is_some_and(|previous| previous != b)
            {
                return Err(RegistryError);
            }
        }
        if let Some(old) = self.organizations.get(&p.organization_id) {
            if p.revision < old.revision {
                return Err(RegistryError);
            }
            if p.revision == old.revision {
                return if p.policy_sha256 == old.policy_sha256 && p.bindings == old.bindings {
                    Ok(false)
                } else {
                    Err(RegistryError)
                };
            }
        }
        Ok(true)
    }
    fn apply(&mut self, p: &Payload) -> Result<(), RegistryError> {
        if p.sequence != self.sequence.checked_add(1).ok_or(RegistryError)? || !self.validate(p)? {
            return Err(RegistryError);
        }
        for b in &p.bindings {
            self.tombstones.insert(b.public_key, b.clone());
        }
        self.organizations.insert(
            p.organization_id.clone(),
            Current {
                revision: p.revision,
                policy_sha256: p.policy_sha256.clone(),
                bindings: p.bindings.clone(),
            },
        );
        self.sequence = p.sequence;
        Ok(())
    }
}

/// Owns the flock as soon as it is acquired, including failed journal opens.
pub(crate) struct LockedFile(File);
impl std::ops::Deref for LockedFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}
impl std::ops::DerefMut for LockedFile {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.0
    }
}
impl Drop for LockedFile {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the held descriptor remains valid throughout Drop.
            // Failure remains fail-closed if an inherited copy retains the lock.
            let _ = unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

// The HA LAB bank uses this same Linux allowlist; remote/unknown filesystems
// are not known to preserve same-inode flock exclusion and fail closed.
#[cfg(target_os = "linux")]
fn supported_filesystem(file: &File) -> Result<(), RegistryError> {
    use std::os::fd::AsRawFd;
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `info` points to writable storage; the descriptor is live.
    if unsafe { libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(RegistryError);
    }
    // SAFETY: fstatfs succeeded and initialized the structure.
    let magic = unsafe { info.assume_init() }.f_type;
    if !matches!(magic, 0xEF53 | 0x0102_1994) {
        return Err(RegistryError);
    }
    Ok(())
}
#[cfg(target_os = "linux")]
pub(crate) fn open_locked(path: &Path) -> Result<LockedFile, RegistryError> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| RegistryError)?;
    if !file.metadata().map_err(|_| RegistryError)?.is_file() {
        return Err(RegistryError);
    }
    supported_filesystem(&file)?;
    // Require close-on-exec on the actual descriptor; it does not prevent
    // inheritance during the interval between fork and exec.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err(RegistryError);
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(RegistryError);
    }
    Ok(LockedFile(file))
}
#[cfg(not(target_os = "linux"))]
fn open_locked(_: &Path) -> Result<LockedFile, RegistryError> {
    Err(RegistryError)
}

#[cfg(unix)]
fn same_file(file: &File, path: &Path) -> Result<(), RegistryError> {
    use std::os::unix::fs::MetadataExt;
    let held = file.metadata().map_err(|_| RegistryError)?;
    let named = std::fs::symlink_metadata(path).map_err(|_| RegistryError)?;
    if !held.is_file()
        || !named.is_file()
        || held.nlink() != 1
        || named.nlink() != 1
        || held.dev() != named.dev()
        || held.ino() != named.ino()
    {
        return Err(RegistryError);
    }
    Ok(())
}
#[cfg(not(unix))]
fn same_file(_: &File, _: &Path) -> Result<(), RegistryError> {
    Err(RegistryError)
}

fn read_file(file: &mut File, path: &Path) -> Result<Vec<u8>, RegistryError> {
    same_file(file, path)?;
    if file.metadata().map_err(|_| RegistryError)?.len() > MAX_BYTES {
        return Err(RegistryError);
    }
    file.seek(SeekFrom::Start(0)).map_err(|_| RegistryError)?;
    let mut bytes = Vec::new();
    (&mut *file)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RegistryError)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(RegistryError);
    }
    same_file(file, path)?;
    Ok(bytes)
}

/// Explicit LAB provisioning. Never use this to recover a missing/rolled-back
/// registry: the independent anchor must be provisioned separately. Parent path,
/// permissions and filesystem reliability are trusted LAB prerequisites.
#[cfg(target_os = "linux")]
pub fn initialize_new_lab(path: &Path, secret: &[u8; 32]) -> Result<[u8; 32], RegistryError> {
    use std::os::unix::fs::OpenOptionsExt;
    if !path.is_absolute() || *secret == [0; 32] {
        return Err(RegistryError);
    }
    // Refuse unsupported mounts before creating the journal. Trusted parent
    // directories remain a prerequisite; this is not an anti-rename scheme.
    let parent = File::open(path.parent().ok_or(RegistryError)?).map_err(|_| RegistryError)?;
    supported_filesystem(&parent)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| RegistryError)?;
    supported_filesystem(&file)?;
    let head = genesis(&hmac::Key::new(hmac::HMAC_SHA256, secret));
    file.write_all(&head)
        .and_then(|_| file.sync_all())
        .map_err(|_| RegistryError)?;
    Ok(head)
}

/// Exclusive lock is held until this registry or the owning lease is dropped.
pub struct LabRegistry<A> {
    file: LockedFile,
    path: PathBuf,
    anchor: A,
    key: hmac::Key,
    head: [u8; 32],
    file_hash: [u8; 32],
    state: State,
    poisoned: bool,
}
impl<A: RegistryAnchor> LabRegistry<A> {
    pub fn open(path: &Path, secret: &[u8; 32], mut anchor: A) -> Result<Self, RegistryError> {
        if !path.is_absolute() || *secret == [0; 32] {
            return Err(RegistryError);
        }
        let mut file = open_locked(path)?;
        let bytes = read_file(&mut file, path)?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let mut head = genesis(&key);
        if bytes.len() < 32
            || bytes[..32] != head
            || (!bytes[32..].is_empty() && !bytes.ends_with(b"\n"))
        {
            return Err(RegistryError);
        }
        let mut state = State::default();
        let records = &bytes[32..];
        let records = if records.is_empty() {
            records
        } else {
            &records[..records.len() - 1]
        };
        for line in records.split(|b| *b == b'\n') {
            if records.is_empty() {
                break;
            }
            if line.is_empty() || state.sequence as usize >= MAX_RECORDS {
                return Err(RegistryError);
            }
            let record: Record = serde_json::from_slice(line).map_err(|_| RegistryError)?;
            let payload = serde_json::to_vec(&record.payload).map_err(|_| RegistryError)?;
            let mut authenticated = Vec::with_capacity(DOMAIN.len() + payload.len());
            authenticated.extend_from_slice(DOMAIN);
            authenticated.extend_from_slice(&payload);
            if record.payload.previous != head
                || hmac::verify(&key, &authenticated, &record.tag).is_err()
            {
                return Err(RegistryError);
            }
            state.apply(&record.payload)?;
            head = record.tag;
        }
        anchor.verify_head(&head)?;
        let file_hash = hash(&bytes);
        Ok(Self {
            file,
            path: path.to_owned(),
            anchor,
            key,
            head,
            file_hash,
            state,
            poisoned: false,
        })
    }
    fn ensure_integrity(&mut self) -> Result<(), RegistryError> {
        if self.poisoned {
            return Err(RegistryError);
        }
        let result = (|| {
            let bytes = read_file(&mut self.file, &self.path)?;
            if hash(&bytes) != self.file_hash {
                return Err(RegistryError);
            }
            self.anchor.verify_head(&self.head)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    /// Import the complete WireGuard key snapshot from a signed policy that is
    /// current in its held revision store and the independent policy anchor.
    /// Legacy grants without a key are never installed. Revoked/omitted keys
    /// remain reserved as tombstones and cannot be assigned to another identity.
    pub fn install_verified(
        &mut self,
        policy: &VerifiedPolicy,
        store: &RevisionStore,
        now: u64,
    ) -> Result<(), RegistryError> {
        policy
            .check_current(now, store)
            .map_err(|_| RegistryError)?;
        let mut bindings = Vec::new();
        for grant in policy.provider_grants() {
            if grant.protocol != ProviderProtocol::Wireguard {
                continue;
            }
            let Some(encoded) = &grant.wireguard_public_key else {
                continue;
            };
            let key: [u8; 32] = STANDARD
                .decode(encoded)
                .map_err(|_| RegistryError)?
                .try_into()
                .map_err(|_| RegistryError)?;
            if key == [0; 32] || STANDARD.encode(key) != *encoded {
                return Err(RegistryError);
            }
            bindings.push(Binding {
                public_key: key,
                organization_id: grant.organization_id.clone(),
                certificate_sha256: grant.certificate_sha256.clone(),
                hub_id: grant.hub_id.clone(),
                port_id: grant.port_id,
                provider_id: grant.provider_id.clone(),
            });
        }
        self.install(
            &policy.policy().organization_id,
            policy.policy().revision,
            &kvp_policy::fingerprint(policy.document()),
            bindings,
        )
    }

    fn install(
        &mut self,
        organization: &str,
        revision: u64,
        policy_sha256: &str,
        bindings: Vec<Binding>,
    ) -> Result<(), RegistryError> {
        self.ensure_integrity()?;
        self.anchor
            .verify_policy(organization, revision, policy_sha256)?;
        let payload = Payload {
            sequence: self.state.sequence.checked_add(1).ok_or(RegistryError)?,
            organization_id: organization.into(),
            revision,
            policy_sha256: policy_sha256.into(),
            bindings,
            previous: self.head,
        };
        if !self.state.validate(&payload)? {
            return Ok(());
        }
        if self.state.sequence as usize >= MAX_RECORDS {
            return Err(RegistryError);
        }
        let next = tag(&self.key, &payload)?;
        let mut encoded = serde_json::to_vec(&Record {
            payload: payload.clone(),
            tag: next,
        })
        .map_err(|_| RegistryError)?;
        encoded.push(b'\n');
        let old_len = self.file.metadata().map_err(|_| RegistryError)?.len();
        if old_len > MAX_BYTES || encoded.len() as u64 > MAX_BYTES - old_len {
            return Err(RegistryError);
        }
        let previous_file_hash = self.file_hash;
        let result = (|| {
            self.file
                .seek(SeekFrom::End(0))
                .map_err(|_| RegistryError)?;
            self.file
                .write_all(&encoded)
                .and_then(|_| self.file.sync_all())
                .map_err(|_| RegistryError)?;
            let verify_appended = |bytes: &[u8]| -> Result<(), RegistryError> {
                let offset = old_len as usize;
                if bytes.len() != offset + encoded.len()
                    || hash(&bytes[..offset]) != previous_file_hash
                    || bytes[offset..] != encoded
                {
                    return Err(RegistryError);
                }
                Ok(())
            };
            let before_anchor = read_file(&mut self.file, &self.path)?;
            verify_appended(&before_anchor)?;
            self.anchor
                .advance(&self.head, &next, organization, revision, policy_sha256)?;
            let bytes = read_file(&mut self.file, &self.path)?;
            verify_appended(&bytes)?;
            self.state.apply(&payload)?;
            self.head = next;
            self.file_hash = hash(&bytes);
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    /// Moves the locked registry into an RAII guard; dropping it releases the
    /// local lock. A policy result obtained from it is never admission.
    pub fn into_lease(mut self) -> Result<LabKeyLease<A>, RegistryError> {
        self.ensure_integrity()?;
        Ok(LabKeyLease { registry: self })
    }
}

pub struct LabKeyLease<A> {
    registry: LabRegistry<A>,
}
impl<A: RegistryAnchor> LabKeyLease<A> {
    /// Local append sequence, meaningful only with the independent anchor.
    pub fn epoch(&self) -> u64 {
        self.registry.state.sequence
    }
}
impl<A: RegistryAnchor> WireGuardKeyRegistry for LabKeyLease<A> {
    fn check(&mut self, scope: &WireGuardKeyScope<'_>) -> Result<(), Error> {
        let r = &mut self.registry;
        r.ensure_integrity().map_err(|_| Error::Store)?;
        if r.anchor
            .verify_policy(
                scope.organization_id,
                scope.policy_revision,
                scope.policy_sha256,
            )
            .is_err()
        {
            r.poisoned = true;
            return Err(Error::Denied);
        }
        let current = r
            .state
            .organizations
            .get(scope.organization_id)
            .ok_or(Error::Denied)?;
        if current.revision != scope.policy_revision
            || current.policy_sha256 != scope.policy_sha256
            || !current.bindings.iter().any(|b| {
                &b.public_key == scope.key
                    && b.organization_id == scope.organization_id
                    && b.certificate_sha256 == scope.certificate_sha256
                    && b.hub_id == scope.hub_id
                    && b.port_id == scope.port_id
                    && b.provider_id == scope.provider_id
            })
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use ring::rand::{SecureRandom, SystemRandom};
    use std::{cell::RefCell, rc::Rc};

    struct AnchorState {
        head: [u8; 32],
        policies: BTreeMap<String, (u64, String)>,
        fail_advance: bool,
    }
    #[derive(Clone)]
    struct Anchor(Rc<RefCell<AnchorState>>);
    impl RegistryAnchor for Anchor {
        fn verify_head(&mut self, head: &[u8; 32]) -> Result<(), RegistryError> {
            if &self.0.borrow().head == head {
                Ok(())
            } else {
                Err(RegistryError)
            }
        }
        fn verify_policy(&mut self, org: &str, rev: u64, hash: &str) -> Result<(), RegistryError> {
            if self.0.borrow().policies.get(org) == Some(&(rev, hash.to_owned())) {
                Ok(())
            } else {
                Err(RegistryError)
            }
        }
        fn advance(
            &mut self,
            previous: &[u8; 32],
            next: &[u8; 32],
            org: &str,
            rev: u64,
            hash: &str,
        ) -> Result<(), RegistryError> {
            self.verify_head(previous)?;
            self.verify_policy(org, rev, hash)?;
            if self.0.borrow().fail_advance {
                return Err(RegistryError);
            }
            self.0.borrow_mut().head = *next;
            Ok(())
        }
    }
    fn policy(a: &Anchor, org: &str, rev: u64, hash: &str) {
        a.0.borrow_mut()
            .policies
            .insert(org.into(), (rev, hash.into()));
    }
    fn binding(org: &str, n: u8) -> Binding {
        Binding {
            public_key: [n; 32],
            organization_id: org.into(),
            certificate_sha256: "a".repeat(64),
            hub_id: "hub".into(),
            port_id: 1,
            provider_id: "wg".into(),
        }
    }
    fn fixture() -> (tempfile::TempDir, [u8; 32], Anchor) {
        let dir = tempfile::tempdir().unwrap();
        let mut secret = [0u8; 32];
        SystemRandom::new().fill(&mut secret).unwrap();
        let head = initialize_new_lab(&dir.path().join("registry"), &secret).unwrap();
        let anchor = Anchor(Rc::new(RefCell::new(AnchorState {
            head,
            policies: BTreeMap::new(),
            fail_advance: false,
        })));
        (dir, secret, anchor)
    }
    // No retry: preserve immediate visibility of any lock conflict.
    fn open_fixture(path: &Path, key: &[u8; 32], anchor: Anchor) -> LabRegistry<Anchor> {
        match LabRegistry::open(path, key, anchor) {
            Ok(registry) => registry,
            Err(_) => panic!(
                "fixture open failed; OS error {:?}",
                std::io::Error::last_os_error().raw_os_error()
            ),
        }
    }
    fn scope<'a>(b: &'a Binding, hash: &'a str, rev: u64) -> WireGuardKeyScope<'a> {
        WireGuardKeyScope {
            key: &b.public_key,
            organization_id: &b.organization_id,
            certificate_sha256: &b.certificate_sha256,
            hub_id: &b.hub_id,
            port_id: b.port_id,
            provider_id: &b.provider_id,
            policy_revision: rev,
            policy_sha256: hash,
        }
    }

    #[test]
    fn revision_binding_replay_revocation_and_cross_org_tombstones() {
        let (dir, key, anchor) = fixture();
        let path = dir.path().join("registry");
        let hash1 = "1".repeat(64);
        let hash2 = "2".repeat(64);
        let a = binding("org-a", 1);
        policy(&anchor, "org-a", 1, &hash1);
        let mut registry = open_fixture(&path, &key, anchor.clone());
        registry
            .install("org-a", 1, &hash1, vec![a.clone()])
            .unwrap();
        registry
            .install("org-a", 1, &hash1, vec![a.clone()])
            .unwrap();
        assert!(registry
            .install("org-a", 1, &hash1, vec![a.clone(), a.clone()])
            .is_err());
        assert!(registry.install("org-a", 1, &hash1, vec![]).is_err());
        let mut lease = registry.into_lease().unwrap();
        assert!(lease.check(&scope(&a, &hash1, 1)).is_ok());
        let mut changed = a.clone();
        changed.certificate_sha256 = "b".repeat(64);
        assert!(lease.check(&scope(&changed, &hash1, 1)).is_err());
        drop(lease);
        policy(&anchor, "org-a", 2, &hash2);
        let mut registry = open_fixture(&path, &key, anchor.clone());
        assert!(registry
            .install("org-a", 1, &hash1, vec![a.clone()])
            .is_err());
        registry.install("org-a", 2, &hash2, vec![]).unwrap();
        let mut lease = registry.into_lease().unwrap();
        assert!(lease.check(&scope(&a, &hash2, 2)).is_err());
        drop(lease);
        let b = binding("org-b", 1);
        policy(&anchor, "org-b", 1, &hash1);
        let mut registry = open_fixture(&path, &key, anchor.clone());
        assert!(registry.install("org-b", 1, &hash1, vec![b]).is_err());
        policy(&anchor, "org-a", 3, &hash1);
        let mut changed = a;
        changed.port_id = 2;
        assert!(registry.install("org-a", 3, &hash1, vec![changed]).is_err());
    }
    #[test]
    fn rollback_truncation_tamper_loss_and_anchor_failure_refuse() {
        let (dir, key, anchor) = fixture();
        let path = dir.path().join("registry");
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        policy(&anchor, "org-a", 1, &h1);
        let mut registry = open_fixture(&path, &key, anchor.clone());
        registry
            .install("org-a", 1, &h1, vec![binding("org-a", 1)])
            .unwrap();
        let old = std::fs::read(&path).unwrap();
        policy(&anchor, "org-a", 2, &h2);
        registry.install("org-a", 2, &h2, vec![]).unwrap();
        drop(registry);
        let latest = std::fs::read(&path).unwrap();
        std::fs::write(&path, &old).unwrap();
        assert!(LabRegistry::open(&path, &key, anchor.clone()).is_err());
        std::fs::write(&path, &latest[..latest.len() - 1]).unwrap();
        assert!(LabRegistry::open(&path, &key, anchor.clone()).is_err());
        let mut bad = latest.clone();
        let i = bad.len() / 2;
        bad[i] ^= 1;
        std::fs::write(&path, bad).unwrap();
        assert!(LabRegistry::open(&path, &key, anchor.clone()).is_err());
        std::fs::write(&path, &latest).unwrap();
        let mut registry = open_fixture(&path, &key, anchor.clone());
        policy(&anchor, "org-a", 3, &h1);
        anchor.0.borrow_mut().fail_advance = true;
        assert!(registry.install("org-a", 3, &h1, vec![]).is_err());
        assert!(registry.install("org-a", 3, &h1, vec![]).is_err());
        drop(registry);
        assert!(LabRegistry::open(&path, &key, anchor.clone()).is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(LabRegistry::open(&path, &key, anchor).is_err());
    }
    #[test]
    fn lease_fails_closed_on_stale_policy_and_file_replacement() {
        let (dir, key, anchor) = fixture();
        let path = dir.path().join("registry");
        let h = "1".repeat(64);
        let a = binding("org-a", 1);
        policy(&anchor, "org-a", 1, &h);
        let mut r = open_fixture(&path, &key, anchor.clone());
        r.install("org-a", 1, &h, vec![a.clone()]).unwrap();
        let mut lease = r.into_lease().unwrap();
        policy(&anchor, "org-a", 2, &"2".repeat(64));
        assert!(lease.check(&scope(&a, &h, 1)).is_err());
        policy(&anchor, "org-a", 1, &h);
        assert!(lease.check(&scope(&a, &h, 1)).is_err());
        drop(lease);
        let mut lease = open_fixture(&path, &key, anchor.clone())
            .into_lease()
            .unwrap();
        let copy = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, copy).unwrap();
        assert!(lease.check(&scope(&a, &h, 1)).is_err());
    }
    #[test]
    fn concurrent_mutation_during_anchor_advance_poisons_registry() {
        struct MutatingAnchor {
            inner: Anchor,
            path: PathBuf,
        }
        impl RegistryAnchor for MutatingAnchor {
            fn verify_head(&mut self, head: &[u8; 32]) -> Result<(), RegistryError> {
                self.inner.verify_head(head)
            }
            fn verify_policy(
                &mut self,
                org: &str,
                rev: u64,
                hash: &str,
            ) -> Result<(), RegistryError> {
                self.inner.verify_policy(org, rev, hash)
            }
            fn advance(
                &mut self,
                before: &[u8; 32],
                after: &[u8; 32],
                org: &str,
                rev: u64,
                hash: &str,
            ) -> Result<(), RegistryError> {
                self.inner.advance(before, after, org, rev, hash)?;
                OpenOptions::new()
                    .append(true)
                    .open(&self.path)
                    .map_err(|_| RegistryError)?
                    .write_all(b"unexpected")
                    .map_err(|_| RegistryError)
            }
        }
        let (dir, key, anchor) = fixture();
        let path = dir.path().join("registry");
        let h = "1".repeat(64);
        policy(&anchor, "org-a", 1, &h);
        let mut registry = LabRegistry::open(
            &path,
            &key,
            MutatingAnchor {
                inner: anchor.clone(),
                path: path.clone(),
            },
        )
        .unwrap();
        assert!(registry
            .install("org-a", 1, &h, vec![binding("org-a", 1)])
            .is_err());
        assert!(registry
            .install("org-a", 1, &h, vec![binding("org-a", 1)])
            .is_err());
        drop(registry);
        assert!(LabRegistry::open(&path, &key, anchor).is_err());
    }
    // Isolated child test: all code between fork and _exit uses only
    // async-signal-safe libc calls. No WireGuard process or secret is logged.
    #[test]
    fn fork_window_probe_child() {
        if std::env::var_os("KVP_LAB_FORK_PROBE").is_none() {
            return;
        }
        use std::os::fd::AsRawFd;
        enum Holder {
            Raw(File),
            Guard(LockedFile),
            Registry(LabRegistry<Anchor>),
        }
        for mode in 0..3 {
            let (dir, key, anchor) = fixture();
            let path = dir.path().join("registry");
            let holder = if mode == 2 {
                Holder::Registry(open_fixture(&path, &key, anchor))
            } else if mode == 1 {
                Holder::Guard(open_locked(&path).unwrap())
            } else {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .unwrap();
                assert_eq!(
                    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                    0
                );
                Holder::Raw(file)
            };
            let fd = match &holder {
                Holder::Raw(f) => f.as_raw_fd(),
                Holder::Guard(f) => f.as_raw_fd(),
                Holder::Registry(r) => r.file.as_raw_fd(),
            };
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
            let mut pipe = [0; 2];
            assert_eq!(
                unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let child = unsafe { libc::fork() };
            assert!(child >= 0);
            if child == 0 {
                unsafe {
                    libc::close(pipe[1]);
                    let mut byte = 0u8;
                    let n = libc::read(pipe[0], (&mut byte as *mut u8).cast(), 1);
                    libc::_exit(if n == 1 { 0 } else { 1 });
                }
            }
            unsafe {
                libc::close(pipe[0]);
            }
            drop(holder);
            // Closing the raw FD leaves the inherited lock held; dropping the
            // guard and registry explicitly unlock it while the child is alive.
            let contender = open_locked(&path);
            let blocked = contender.is_err();
            drop(contender);
            let byte = [1u8];
            let written = unsafe { libc::write(pipe[1], byte.as_ptr().cast(), 1) };
            unsafe {
                libc::close(pipe[1]);
            }
            let mut status = 0;
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            assert_eq!(written, 1);
            assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
            assert_eq!(blocked, mode == 0);
            assert!(open_locked(&path).is_ok());
        }
    }

    #[test]
    fn cloexec_keeps_fork_window_but_closes_after_exec() {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        use std::process::{Command, Stdio};
        if let (Some(raw), Some(path)) = (
            std::env::var_os("KVP_LAB_EXEC_FD"),
            std::env::var_os("KVP_LAB_EXEC_PATH"),
        ) {
            let fd: i32 = raw.to_string_lossy().parse().unwrap();
            let reference = std::fs::metadata(path).unwrap();
            let inherited = std::fs::metadata(format!("/proc/self/fd/{fd}"));
            assert!(
                !inherited.is_ok_and(|m| m.dev() == reference.dev() && m.ino() == reference.ino())
            );
            return;
        }
        let (dir, key, anchor) = fixture();
        let path = dir.path().join("registry");
        let plain = OpenOptions::new().read(true).open(&path).unwrap();
        let plain_flags = unsafe { libc::fcntl(plain.as_raw_fd(), libc::F_GETFD) };
        assert!(plain_flags >= 0 && plain_flags & libc::FD_CLOEXEC != 0);
        drop(plain);
        // Reproduce ec4adfb's original OpenOptions flags, without explicitly
        // requesting O_CLOEXEC, and inspect the kernel descriptor flag.
        use std::os::unix::fs::OpenOptionsExt;
        let original = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .unwrap();
        let original_flags = unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GETFD) };
        assert!(original_flags >= 0 && original_flags & libc::FD_CLOEXEC != 0);
        drop(original);
        let registry = open_fixture(&path, &key, anchor);
        let fd = registry.file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lab_key_registry::tests::cloexec_keeps_fork_window_but_closes_after_exec",
            ])
            .env("KVP_LAB_EXEC_FD", fd.to_string())
            .env("KVP_LAB_EXEC_PATH", &path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(child.success());
        drop(registry);
        // Run the deliberate fork-window experiment in a separate process.
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lab_key_registry::tests::fork_window_probe_child",
            ])
            .env("KVP_LAB_FORK_PROBE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(child.success());
    }

    #[test]
    fn rejects_real_unqualified_mount_when_supplied() {
        let Some(base) = std::env::var_os("KVP_LAB_UNSUPPORTED_MOUNT") else {
            return;
        };
        let base = Path::new(&base);
        assert!(supported_filesystem(&File::open(base).unwrap()).is_err());
        let dir = tempfile::tempdir_in(base).unwrap();
        let path = dir.path().join("registry");
        let mut secret = [0u8; 32];
        SystemRandom::new().fill(&mut secret).unwrap();
        assert!(initialize_new_lab(&path, &secret).is_err());
        assert!(!path.exists());
        File::create(&path).unwrap();
        assert!(open_locked(&path).is_err());
        struct ReplayAnchor;
        impl crate::replay_guard::ExternalAnchor for ReplayAnchor {
            fn verify(
                &mut self,
                _: &[u8; 32],
                _: &str,
                _: &[u8; 32],
            ) -> Result<(), crate::proof::GuardError> {
                Ok(())
            }
            fn advance(
                &mut self,
                _: &[u8; 32],
                _: &[u8; 32],
                _: &str,
                _: &[u8; 32],
            ) -> Result<(), crate::proof::GuardError> {
                Ok(())
            }
        }
        let replay = dir.path().join("replay-journal");
        std::fs::write(&replay, crate::replay_guard::provisioning_genesis(&secret)).unwrap();
        assert!(crate::replay_guard::FileGuard::open(&replay, &secret, ReplayAnchor).is_err());
    }

    struct TrustAnyHead;
    impl RegistryAnchor for TrustAnyHead {
        fn verify_head(&mut self, _: &[u8; 32]) -> Result<(), RegistryError> {
            Ok(())
        }
        fn verify_policy(&mut self, _: &str, _: u64, _: &str) -> Result<(), RegistryError> {
            Err(RegistryError)
        }
        fn advance(
            &mut self,
            _: &[u8; 32],
            _: &[u8; 32],
            _: &str,
            _: u64,
            _: &str,
        ) -> Result<(), RegistryError> {
            Err(RegistryError)
        }
    }
    #[test]
    fn child_lock_probe() {
        let Some(path) = std::env::var_os("KVP_LAB_REGISTRY_CHILD") else {
            return;
        };
        let mut secret = [0; 32];
        std::io::stdin().read_exact(&mut secret).unwrap();
        let opened = LabRegistry::open(Path::new(&path), &secret, TrustAnyHead).is_ok();
        assert_eq!(
            opened,
            std::env::var_os("KVP_LAB_EXPECT_OPEN").as_deref() == Some(std::ffi::OsStr::new("yes"))
        );
    }
    #[test]
    fn local_process_lock_is_held_until_lease_drop() {
        use std::process::{Command, Stdio};
        let (dir, key, anchor) = fixture();
        let path = dir.path().join("registry");
        let lease = LabRegistry::open(&path, &key, anchor)
            .unwrap()
            .into_lease()
            .unwrap();
        let probe = |expected: &str| {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "lab_key_registry::tests::child_lock_probe"])
                .env("KVP_LAB_REGISTRY_CHILD", &path)
                .env("KVP_LAB_EXPECT_OPEN", expected)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&key).unwrap();
            assert!(child.wait().unwrap().success());
        };
        probe("no");
        drop(lease);
        probe("yes");
    }
}
