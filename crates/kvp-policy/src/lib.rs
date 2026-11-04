//! LAB_ONLY : politique signée et journal anti-rejeu local.
use ring::{
    digest, hmac,
    signature::{UnparsedPublicKey, ED25519},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
    path::Path,
};
#[cfg(any(unix, windows))]
use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom},
};
use thiserror::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u16,
    pub lab_only: bool,
    pub organization_id: String,
    pub revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_sessions: usize,
    pub queue_capacity: usize,
    pub bindings: Vec<Binding>,
    pub rules: Vec<Rule>,
    /// SHA-256 des certificats DER, hexadécimal minuscule.
    pub revoked_subjects: Vec<String>,
    #[serde(default)]
    pub router: Option<RouterConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    pub interfaces: Vec<RouterInterface>,
    pub permits: Vec<RouterPermit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterInterface {
    pub id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub address: std::net::Ipv4Addr,
    pub network: std::net::Ipv4Addr,
    pub prefix: u8,
    pub mac: [u8; 6],
    pub mtu: u16,
    pub neighbors: Vec<RouterNeighbor>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterNeighbor {
    pub address: std::net::Ipv4Addr,
    pub mac: [u8; 6],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterPermit {
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub certificate_der: Vec<u8>,
    pub organization_id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub source_mac: [u8; 6],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub organization_id: String,
    pub hub_id: String,
    pub from_port: u32,
    pub to_port: u32,
}

/// A validated policy proposal, never an authorization until signed and verified.
/// The caller persists client_id separately; v2 policies contain no client identifier.
pub struct EnrollmentProposal<'a> {
    pub organization: &'a str,
    pub hub_id: &'a str,
    pub port_id: u32,
    pub vlan_id: u16,
    pub client_id: &'a str,
    pub mac: [u8; 6],
    pub certificate_der: &'a [u8],
    pub certificate_thumbprint: &'a str,
    pub acl: &'a [(u32, u32)],
}

/// Prepare a new v2 policy from the effective verified policy. An empty hub
/// starts with the requested VLAN and no ACL; existing hubs must match their VLAN.
/// The caller must independently check that an empty administrative hub exists.
/// This function
/// does not sign, publish, persist an identity, or commit a revision.
pub fn propose_enrollment(
    effective: &VerifiedPolicy,
    input: &EnrollmentProposal<'_>,
    now: u64,
    expires_at: u64,
) -> Result<Policy, Error> {
    let old = effective.policy();
    if input.organization != old.organization_id {
        return Err(Error::Denied);
    }
    if now < old.issued_at || now >= old.expires_at || expires_at <= now {
        return Err(Error::Time);
    }
    if !valid_id(input.hub_id)
        || !valid_id(input.client_id)
        || input.port_id == 0
        || !(1..=4094).contains(&input.vlan_id)
        || input.mac == [0; 6]
        || input.mac[0] & 1 != 0
        || input.certificate_der.is_empty()
        || input.certificate_der.len() > 8192
        || !is_hex_digest(input.certificate_thumbprint)
        || fingerprint(input.certificate_der) != input.certificate_thumbprint
        || old
            .revoked_subjects
            .iter()
            .any(|s| s == input.certificate_thumbprint)
        || input.acl.len() > 4096
        || old.bindings.len() >= 256
    {
        return Err(Error::Invalid);
    }
    let mut vlans = BTreeSet::new();
    for binding in old.bindings.iter().filter(|b| b.hub_id == input.hub_id) {
        vlans.insert(binding.vlan_id);
        if binding.port_id == input.port_id
            || binding.source_mac == input.mac
            || binding.certificate_der == input.certificate_der
        {
            return Err(Error::Invalid);
        }
    }
    if vlans.len() > 1
        || vlans.iter().any(|vlan| *vlan != input.vlan_id)
        || (vlans.is_empty() != input.acl.is_empty())
    {
        return Err(Error::Invalid);
    }
    let vlan = input.vlan_id;
    if old.router.as_ref().is_some_and(|router| {
        router.interfaces.iter().any(|i| {
            i.hub_id == input.hub_id
                && (i.port_id == input.port_id || (i.vlan_id == vlan && i.mac == input.mac))
        })
    }) {
        return Err(Error::Invalid);
    }
    let mut rules = BTreeSet::new();
    for &(from, to) in input.acl {
        let other = if from == input.port_id {
            to
        } else if to == input.port_id {
            from
        } else {
            return Err(Error::Invalid);
        };
        if other == input.port_id
            || !old
                .bindings
                .iter()
                .any(|b| b.hub_id == input.hub_id && b.port_id == other && b.vlan_id == vlan)
            || !rules.insert((from, to))
        {
            return Err(Error::Invalid);
        }
    }
    if old
        .rules
        .len()
        .checked_add(rules.len())
        .is_none_or(|n| n > 4096)
    {
        return Err(Error::Invalid);
    }
    let mut next = old.clone();
    next.revision = old.revision.checked_add(1).ok_or(Error::Replay)?;
    next.issued_at = now;
    next.expires_at = expires_at;
    next.bindings.push(Binding {
        certificate_der: input.certificate_der.to_vec(),
        organization_id: input.organization.to_owned(),
        hub_id: input.hub_id.to_owned(),
        port_id: input.port_id,
        vlan_id: vlan,
        source_mac: input.mac,
    });
    next.rules
        .extend(rules.into_iter().map(|(from_port, to_port)| Rule {
            organization_id: input.organization.to_owned(),
            hub_id: input.hub_id.to_owned(),
            from_port,
            to_port,
        }));
    Ok(next)
}

#[cfg(test)]
mod enrollment_proposal_tests {
    use super::*;

    fn policy() -> VerifiedPolicy {
        VerifiedPolicy(Policy {
            version: 2,
            lab_only: true,
            organization_id: "org-a".into(),
            revision: 2,
            issued_at: 10,
            expires_at: 100,
            max_sessions: 4,
            queue_capacity: 4,
            bindings: vec![Binding {
                certificate_der: vec![1],
                organization_id: "org-a".into(),
                hub_id: "hub".into(),
                port_id: 1,
                vlan_id: 10,
                source_mac: [2, 0, 0, 0, 0, 1],
            }],
            rules: vec![],
            revoked_subjects: vec![],
            router: None,
        })
    }

    #[test]
    fn proposal_enforces_scope_certificate_acl_vlan_and_time() {
        let p = policy();
        let cert = [2u8, 3, 4];
        let thumb = fingerprint(&cert);
        let acl = [(1, 2), (2, 1)];
        let mut request = EnrollmentProposal {
            organization: "org-a",
            hub_id: "hub",
            port_id: 2,
            vlan_id: 10,
            client_id: "client-a",
            mac: [2, 0, 0, 0, 0, 2],
            certificate_der: &cert,
            certificate_thumbprint: &thumb,
            acl: &acl,
        };
        let next = propose_enrollment(&p, &request, 20, 90).unwrap();
        assert_eq!(next.revision, 3);
        assert_eq!(next.bindings[1].vlan_id, 10);
        assert_eq!(next.rules.len(), 2);
        assert_eq!(p.policy().bindings.len(), 1);
        request.organization = "org-b";
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Denied
        );
        request.organization = "org-a";
        request.certificate_thumbprint =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.certificate_thumbprint = &thumb;
        request.acl = &[(2, 99)];
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.acl = &acl;
        assert_eq!(
            propose_enrollment(&p, &request, 100, 200).unwrap_err(),
            Error::Time
        );
        assert_eq!(
            propose_enrollment(&p, &request, 20, 20).unwrap_err(),
            Error::Time
        );
        request.port_id = 1;
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
    }

    #[test]
    fn first_port_proposal_has_explicit_vlan_and_no_acl() {
        let p = policy();
        let cert = [3u8, 4, 5];
        let thumb = fingerprint(&cert);
        let mut request = EnrollmentProposal {
            organization: "org-a",
            hub_id: "new-hub",
            port_id: 1,
            vlan_id: 42,
            client_id: "first",
            mac: [2, 0, 0, 0, 0, 2],
            certificate_der: &cert,
            certificate_thumbprint: &thumb,
            acl: &[],
        };
        let next = propose_enrollment(&p, &request, 20, 90).unwrap();
        assert_eq!(next.bindings.last().unwrap().vlan_id, 42);
        assert_eq!(next.bindings.last().unwrap().hub_id, "new-hub");
        assert!(next.rules.is_empty());
        request.vlan_id = 0;
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.vlan_id = 42;
        request.acl = &[(1, 2)];
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.acl = &[];
        request.hub_id = "hub";
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
    }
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
    #[error("stockage anti-rejeu indisponible ou corrompu")]
    Store,
    #[error("identité ou périmètre refusé")]
    Denied,
}

pub fn fingerprint(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn is_hex_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !is_hex_digest(s) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// LAB_ONLY : fichier local et répertoire protégés par les ACL appropriées.
/// Le journal ne détecte pas la suppression, la restauration ou un ancien
/// préfixe authentique sans ancrage externe ; les chemins et points de
/// réanalyse doivent aussi être protégés contre les modifications privilégiées.
/// Une seule instance en lecture/écriture est admise ; journal incomplet ou
/// altéré => refus fermé. Une lecture des attributs Windows peut rester possible.
/// Sous Windows, le fichier doit être préprovisionné : un fichier absent ne
/// sera pas recréé. La durabilité après panne électrique dépend du stockage et
/// de la procédure de provisionnement et n'est pas démontrée.
pub struct RevisionStore {
    file: File,
    scope: String,
    revision: u64,
    hash: String,
    journal_key: hmac::Key,
    last_tag: String,
    poisoned: bool,
    #[cfg(test)]
    fault: TestStoreFault,
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
enum TestStoreFault {
    #[default]
    None,
    PartialWrite,
    SyncFailure,
}

const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
fn open_locked_journal(path: &Path) -> Result<File, Error> {
    use std::os::fd::AsRawFd;
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(|_| Error::Store)?;
    // SAFETY: le fd est valide ; le verrou est conservé jusqu'à sa fermeture.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Store);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Store)?;
    Ok(file)
}

#[cfg(windows)]
fn open_locked_journal(path: &Path) -> Result<File, Error> {
    use std::os::windows::fs::OpenOptionsExt;
    // share_mode(0) refuse les autres accès en lecture/écriture et le
    // renommage/suppression tant que ce handle vit ; les lectures d'attributs
    // restent possibles. GENERIC_WRITE permet FlushFileBuffers ; le curseur
    // privé est placé en fin avant les écritures sous ce verrou exclusif.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .map_err(|_| Error::Store)?;
    file.sync_all().map_err(|_| Error::Store)?;
    Ok(file)
}

impl RevisionStore {
    #[cfg(any(unix, windows))]
    pub fn open(
        path: &Path,
        organization: &str,
        key: &[u8],
        journal_secret: &[u8],
    ) -> Result<Self, Error> {
        if !valid_id(organization)
            || key.is_empty()
            || key.len() > 256
            || !key.len().is_multiple_of(32)
            || journal_secret.len() != 32
        {
            return Err(Error::Store);
        }
        let mut file = open_locked_journal(path)?;
        let scope = organization.to_owned();
        let metadata = file.metadata().map_err(|_| Error::Store)?;
        if !metadata.is_file() || metadata.len() > MAX_JOURNAL_BYTES {
            return Err(Error::Store);
        }
        let mut data = String::new();
        (&mut file)
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_string(&mut data)
            .map_err(|_| Error::Store)?;
        if data.len() as u64 > MAX_JOURNAL_BYTES || (!data.is_empty() && !data.ends_with('\n')) {
            return Err(Error::Store);
        }
        let mut revision = 0;
        let mut hash = String::new();
        let journal_key = hmac::Key::new(hmac::HMAC_SHA256, journal_secret);
        let mut last_tag = "0".repeat(64);
        /* Only LF is canonical. str::lines would silently discard a CR in
         * CRLF, accepting modified journal bytes without authenticating it. */
        for line in data.split_terminator('\n') {
            let (message, tag) = line.rsplit_once(' ').ok_or(Error::Store)?;
            let fields: Vec<_> = message.split(' ').collect();
            if fields.len() != 6 || fields[0] != "v2" || fields[1] != scope || fields[5] != last_tag
            {
                return Err(Error::Store);
            }
            let n: u64 = fields[2].parse().map_err(|_| Error::Store)?;
            if n <= revision
                || !is_hex_digest(fields[3])
                || !is_hex_digest(fields[4])
                || !is_hex_digest(tag)
            {
                return Err(Error::Store);
            }
            let tag_bytes = decode_hex(tag).ok_or(Error::Store)?;
            hmac::verify(&journal_key, message.as_bytes(), &tag_bytes).map_err(|_| Error::Store)?;
            revision = n;
            hash = fields[3].to_owned();
            last_tag = tag.to_owned();
        }
        file.seek(SeekFrom::End(0)).map_err(|_| Error::Store)?;
        Ok(Self {
            file,
            scope,
            revision,
            hash,
            journal_key,
            last_tag,
            poisoned: false,
            #[cfg(test)]
            fault: TestStoreFault::None,
        })
    }
    #[cfg(not(any(unix, windows)))]
    pub fn open(
        _path: &Path,
        _organization: &str,
        _key: &[u8],
        _journal_secret: &[u8],
    ) -> Result<Self, Error> {
        Err(Error::Store)
    }
    fn commit(&mut self, revision: u64, bytes: &[u8], signer: &[u8]) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Store);
        }
        let hash = fingerprint(bytes);
        if revision == self.revision && hash == self.hash {
            return Ok(());
        }
        if revision <= self.revision {
            return Err(Error::Replay);
        }
        let message = format!(
            "v2 {} {} {} {} {}",
            self.scope,
            revision,
            hash,
            fingerprint(signer),
            self.last_tag
        );
        let tag: String = hmac::sign(&self.journal_key, message.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let entry = format!("{message} {tag}\n");
        let length = self.file.metadata().map_err(|_| Error::Store)?.len();
        if length > MAX_JOURNAL_BYTES || entry.len() as u64 > MAX_JOURNAL_BYTES - length {
            return Err(Error::Store);
        }
        if self.append_and_sync(entry.as_bytes()).is_err() {
            self.poisoned = true;
            return Err(Error::Store);
        }
        self.revision = revision;
        self.hash = hash;
        self.last_tag = tag;
        Ok(())
    }

    fn append_and_sync(&mut self, entry: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if matches!(self.fault, TestStoreFault::PartialWrite) {
            self.file.write_all(&entry[..entry.len() / 2])?;
            return Err(std::io::Error::other("LAB_ONLY injected partial write"));
        }
        self.file.write_all(entry)?;
        #[cfg(test)]
        if matches!(self.fault, TestStoreFault::SyncFailure) {
            return Err(std::io::Error::other("LAB_ONLY injected sync failure"));
        }
        self.file.sync_all()
    }
}

#[derive(Clone)]
pub struct VerifiedPolicy(Policy);
impl VerifiedPolicy {
    pub fn verify_and_commit(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        store: &mut RevisionStore,
    ) -> Result<Self, Error> {
        Self::verify_and_commit_checked(document, signature, key, expected_org, now, store, |_| {
            Ok(())
        })
    }

    /// Le moteur valide intégralement sa configuration avant l'avancement durable.
    pub fn verify_and_commit_checked(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        store: &mut RevisionStore,
        prepare: impl FnOnce(&Policy) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if store.poisoned {
            return Err(Error::Store);
        }
        if document.len() > 1_048_576 {
            return Err(Error::Invalid);
        }
        if key.is_empty() || key.len() > 256 || !key.len().is_multiple_of(32) {
            return Err(Error::Signature);
        }
        let signer = key
            .chunks_exact(32)
            .find(|candidate| {
                UnparsedPublicKey::new(&ED25519, candidate)
                    .verify(document, signature)
                    .is_ok()
            })
            .ok_or(Error::Signature)?;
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
            || p.bindings.is_empty()
            || p.bindings.len() > 256
            || p.rules.len() > 4096
            || p.revoked_subjects.len() > 256
        {
            return Err(Error::Invalid);
        }
        if now < p.issued_at || now >= p.expires_at {
            return Err(Error::Time);
        }
        let (mut identities, mut ports, mut macs) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let mut port_vlans = BTreeMap::new();
        for b in &p.bindings {
            if b.certificate_der.is_empty()
                || b.certificate_der.len() > 8192
                || b.organization_id != p.organization_id
                || !valid_id(&b.hub_id)
                || b.port_id == 0
                || !(1..=4094).contains(&b.vlan_id)
                || b.source_mac == [0; 6]
                || b.source_mac[0] & 1 != 0
                || !identities.insert((&b.certificate_der, &b.hub_id))
                || !ports.insert((&b.hub_id, b.port_id))
                || !macs.insert((&b.hub_id, b.vlan_id, b.source_mac))
            {
                return Err(Error::Invalid);
            }
            port_vlans.insert((&b.hub_id, b.port_id), b.vlan_id);
        }
        if let Some(router) = &p.router {
            if router.interfaces.is_empty()
                || router.interfaces.len() > 32
                || router.permits.len() > 256
            {
                return Err(Error::Invalid);
            }
            let mut ids = BTreeSet::new();
            for i in &router.interfaces {
                if !valid_id(&i.id)
                    || !valid_id(&i.hub_id)
                    || i.port_id == 0
                    || !(1..=4094).contains(&i.vlan_id)
                    || i.mac == [0; 6]
                    || i.mac[0] & 1 != 0
                    || i.neighbors.len() > 128
                    || !ids.insert(&i.id)
                    || !ports.insert((&i.hub_id, i.port_id))
                    || !macs.insert((&i.hub_id, i.vlan_id, i.mac))
                    || !p
                        .bindings
                        .iter()
                        .any(|b| b.hub_id == i.hub_id && b.vlan_id == i.vlan_id)
                {
                    return Err(Error::Invalid);
                }
                port_vlans.insert((&i.hub_id, i.port_id), i.vlan_id);
            }
            if router
                .permits
                .iter()
                .any(|r| r.from == r.to || !ids.contains(&r.from) || !ids.contains(&r.to))
            {
                return Err(Error::Invalid);
            }
        }
        let mut rules = BTreeSet::new();
        for r in &p.rules {
            if r.organization_id != p.organization_id
                || r.from_port == r.to_port
                || !ports.contains(&(&r.hub_id, r.from_port))
                || !ports.contains(&(&r.hub_id, r.to_port))
                || port_vlans.get(&(&r.hub_id, r.from_port))
                    != port_vlans.get(&(&r.hub_id, r.to_port))
                || !rules.insert((&r.hub_id, r.from_port, r.to_port))
            {
                return Err(Error::Invalid);
            }
        }
        let mut revoked = BTreeSet::new();
        for s in &p.revoked_subjects {
            if s.len() != 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || !revoked.insert(s)
            {
                return Err(Error::Invalid);
            }
        }
        prepare(&p)?;
        store.commit(p.revision, document, signer)?;
        Ok(Self(p))
    }
    pub fn authorize(
        &self,
        organization: &str,
        hub: &str,
        certificate: &[u8],
        now: u64,
    ) -> Result<&Binding, Error> {
        if now < self.0.issued_at || now >= self.0.expires_at {
            return Err(Error::Time);
        }
        if organization != self.0.organization_id
            || self.0.revoked_subjects.contains(&fingerprint(certificate))
        {
            return Err(Error::Denied);
        }
        self.0
            .bindings
            .iter()
            .find(|b| b.hub_id == hub && b.certificate_der == certificate)
            .ok_or(Error::Denied)
    }
    pub fn policy(&self) -> &Policy {
        &self.0
    }
    pub fn into_policy(self) -> Policy {
        self.0
    }
}

#[cfg(all(test, any(unix, windows)))]
mod revision_store_tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct TestFile(PathBuf);
    impl TestFile {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "kvp-journal-{}-{stamp}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            File::options()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            Self(path)
        }
    }
    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn open(path: &Path) -> RevisionStore {
        RevisionStore::open(path, "org_lab", &[1; 32], &[2; 32]).unwrap()
    }

    #[test]
    fn partial_write_poison_is_terminal_and_partial_record_fails_reopen() {
        let path = TestFile::new();
        let mut store = open(&path.0);
        store.commit(1, b"first", b"signer").unwrap();
        store.fault = TestStoreFault::PartialWrite;
        assert_eq!(store.commit(2, b"second", b"signer"), Err(Error::Store));
        assert_eq!(store.revision, 1);
        assert_eq!(store.commit(1, b"first", b"signer"), Err(Error::Store));
        assert_eq!(store.commit(3, b"third", b"signer"), Err(Error::Store));
        let prepared = std::cell::Cell::new(false);
        assert!(matches!(
            VerifiedPolicy::verify_and_commit_checked(
                b"{}",
                &[],
                &[1; 32],
                "org_lab",
                0,
                &mut store,
                |_| {
                    prepared.set(true);
                    Ok(())
                }
            ),
            Err(Error::Store)
        ));
        assert!(!prepared.get());
        drop(store);
        assert!(matches!(
            RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]),
            Err(Error::Store)
        ));
    }

    #[test]
    fn sync_failure_poison_is_terminal_even_if_full_record_was_written() {
        let path = TestFile::new();
        let mut store = open(&path.0);
        store.commit(1, b"first", b"signer").unwrap();
        store.fault = TestStoreFault::SyncFailure;
        assert_eq!(store.commit(2, b"second", b"signer"), Err(Error::Store));
        assert_eq!(store.revision, 1);
        assert_eq!(store.commit(1, b"first", b"signer"), Err(Error::Store));
        assert_eq!(store.commit(3, b"third", b"signer"), Err(Error::Store));
        drop(store);
        /* In this injected failure the full record is still visible. Reopen
         * validates the chain; it does not prove survival of a power failure. */
        let store = open(&path.0);
        assert_eq!(store.revision, 2);
    }

    #[test]
    fn oversized_file_is_rejected_before_replay() {
        let path = TestFile::new();
        File::options()
            .write(true)
            .open(&path.0)
            .unwrap()
            .set_len(MAX_JOURNAL_BYTES + 1)
            .unwrap();
        assert!(matches!(
            RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]),
            Err(Error::Store)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn missing_file_is_not_recreated() {
        let path = TestFile::new();
        std::fs::remove_file(&path.0).unwrap();
        assert!(matches!(
            RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]),
            Err(Error::Store)
        ));
        assert!(!path.0.exists());
    }
}
