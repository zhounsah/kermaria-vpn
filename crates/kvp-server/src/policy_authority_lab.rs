//! Autorité LAB distincte du moteur. Une observation courante n'est pas un permis VPN.
//!
//! L'émetteur externe signe les octets du document préfixés par DOMAIN. Ce
//! processus ne possède jamais sa clé privée et ne lit aucun journal moteur.
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(test)]
mod tests;
pub mod transport;

pub const DOMAIN: &[u8] = b"KERMARIA-POLICY-AUTHORITY-LAB-1\n";
pub const MAX_MESSAGE: usize = 65_536;
const MAX_STORE: u64 = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error("document ou signature d'autorité invalide")]
    Invalid,
    #[error("rollback ou équivocation refusé")]
    Conflict,
    #[error("autorité courante indisponible")]
    Unavailable,
    #[error("stockage d'autorité indisponible")]
    Store,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub version: u32,
    pub mode: String,
    pub authority_id: String,
    pub organization: String,
    pub revision: u64,
    /// Digest des octets exacts de la politique v2, validée séparément par le moteur.
    pub policy_sha256: String,
    pub previous_sha256: String,
    pub publication_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// Empreintes DER des feuilles TLS révoquées, y compris lecteurs/éditeurs.
    pub revoked_certificates: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub document: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub revision: u64,
    pub document_sha256: String,
}

/// Configuration hors journal, à protéger/provisionner dans un domaine distinct
/// du moteur. La séparation de comptes/VM n'est pas attestée par ce type.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: String,
    pub authority_id: String,
    pub organization: String,
    pub issuer_public_key: Vec<u8>,
    pub checkpoint: Checkpoint,
    pub store: PathBuf,
    pub server_certificate: PathBuf,
    pub server_key: PathBuf,
    pub client_ca: PathBuf,
    pub publisher_sha256: String,
    pub reader_sha256: String,
}

pub fn signing_message(document: &[u8]) -> Vec<u8> {
    [DOMAIN, document].concat()
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Config {
    pub fn validate(&self) -> Result<(), Error> {
        if self.mode != "LAB_ONLY"
            || !crate::valid_id(&self.authority_id)
            || !crate::valid_id(&self.organization)
            || self.issuer_public_key.len() != 32
            || self.checkpoint.revision == 0
            || !digest(&self.checkpoint.document_sha256)
            || !digest(&self.publisher_sha256)
            || !digest(&self.reader_sha256)
            || self.reader_sha256 == self.publisher_sha256
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

impl Publication {
    fn verify(&self, config: &Config) -> Result<Statement, Error> {
        if self.document.is_empty() || self.document.len() > MAX_MESSAGE / 8 {
            return Err(Error::Invalid);
        }
        UnparsedPublicKey::new(&ED25519, &config.issuer_public_key)
            .verify(&signing_message(&self.document), &self.signature)
            .map_err(|_| Error::Invalid)?;
        let s: Statement = serde_json::from_slice(&self.document).map_err(|_| Error::Invalid)?;
        if s.version != 1
            || s.mode != "LAB_ONLY"
            || s.authority_id != config.authority_id
            || s.organization != config.organization
            || s.revision == 0
            || !digest(&s.policy_sha256)
            || !digest(&s.previous_sha256)
            || !digest(&s.publication_id)
            || s.issued_at >= s.expires_at
            || s.expires_at - s.issued_at > 300
            || s.revoked_certificates.len() > 64
            || s.revoked_certificates.iter().any(|v| !digest(v))
            || s.revoked_certificates.iter().collect::<BTreeSet<_>>().len()
                != s.revoked_certificates.len()
        {
            return Err(Error::Invalid);
        }
        Ok(s)
    }
}

/// Journal propre à ce processus, signé, append-only et synchronisé avant ACK.
/// Le plancher provisionné est obligatoire : aucune création/reset implicite.
pub struct Authority {
    config: Config,
    file: File,
    bytes: Vec<u8>,
    current: Publication,
    statement: Statement,
    publications: BTreeSet<String>,
    poisoned: bool,
    last_wall: u64,
    clock: Instant,
    clock_wall: u64,
    #[cfg(test)]
    fault: u8,
}

impl Authority {
    pub fn open(config: Config) -> Result<Self, Error> {
        config.validate()?;
        let mut file = open_store(&config.store)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_STORE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Store)?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_STORE || !bytes.ends_with(b"\n") {
            return Err(Error::Store);
        }
        let mut previous: Option<(Publication, Statement)> = None;
        let mut anchor_found = false;
        let mut publications = BTreeSet::new();
        for line in bytes[..bytes.len() - 1].split(|b| *b == b'\n') {
            if line.len() > MAX_MESSAGE {
                return Err(Error::Store);
            }
            let publication: Publication =
                serde_json::from_slice(line).map_err(|_| Error::Store)?;
            // Les octets du journal sont canoniques ; CRLF/doublons sont refusés.
            if serde_json::to_vec(&publication).map_err(|_| Error::Store)? != line {
                return Err(Error::Store);
            }
            let s = publication.verify(&config)?;
            if !publications.insert(s.publication_id.clone()) {
                return Err(Error::Conflict);
            }
            if let Some((p, old)) = &previous {
                transition(p, old, &s)?;
            } else if s.previous_sha256 != "0".repeat(64) {
                return Err(Error::Conflict);
            }
            if s.revision == config.checkpoint.revision {
                if kvp_policy::fingerprint(&publication.document)
                    != config.checkpoint.document_sha256
                {
                    return Err(Error::Conflict);
                }
                anchor_found = true;
            }
            previous = Some((publication, s));
        }
        if !anchor_found {
            return Err(Error::Conflict);
        }
        let (current, statement) = previous.ok_or(Error::Store)?;
        let now = wall_now()?;
        Ok(Self {
            config,
            file,
            bytes,
            current,
            statement,
            publications,
            poisoned: false,
            last_wall: now,
            clock: Instant::now(),
            clock_wall: now,
            #[cfg(test)]
            fault: 0,
        })
    }

    fn time(&mut self) -> Result<u64, Error> {
        let now = wall_now()?;
        // Une régression détectée empoisonne l'instance. La borne monotone ne
        // rend jamais du temps au document après recul de l'horloge murale.
        if now < self.last_wall {
            self.poisoned = true;
        }
        self.last_wall = now;
        if self.poisoned {
            return Err(Error::Unavailable);
        }
        Ok(now.max(
            self.clock_wall
                .saturating_add(self.clock.elapsed().as_secs()),
        ))
    }

    fn intact(&mut self) -> Result<(), Error> {
        let result = (|| {
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                let path =
                    std::fs::symlink_metadata(&self.config.store).map_err(|_| Error::Store)?;
                let held = self.file.metadata().map_err(|_| Error::Store)?;
                if !path.is_file() || path.dev() != held.dev() || path.ino() != held.ino() {
                    return Err(Error::Store);
                }
            }
            if self.file.metadata().map_err(|_| Error::Store)?.len() != self.bytes.len() as u64 {
                return Err(Error::Store);
            }
            self.file.rewind().map_err(|_| Error::Store)?;
            let mut actual = Vec::new();
            (&mut self.file)
                .take(MAX_STORE + 1)
                .read_to_end(&mut actual)
                .map_err(|_| Error::Store)?;
            if actual != self.bytes {
                return Err(Error::Store);
            }
            Ok(())
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn publish(&mut self, publication: Publication) -> Result<&'static str, Error> {
        self.time()?;
        self.intact()?;
        let now = self.time()?;
        let s = publication.verify(&self.config)?;
        fresh(&s, now)?;
        if publication.document == self.current.document
            && publication.signature == self.current.signature
        {
            return Ok("unchanged");
        }
        transition(&self.current, &self.statement, &s)?;
        if self.publications.contains(&s.publication_id) {
            return Err(Error::Conflict);
        }
        let mut entry = serde_json::to_vec(&publication).map_err(|_| Error::Invalid)?;
        entry.push(b'\n');
        if self.bytes.len() + entry.len() > MAX_STORE as usize || entry.len() > MAX_MESSAGE {
            return Err(Error::Store);
        }
        // Aucun acquittement, ni lecture positive, après écriture/sync incertain.
        if self.append(&entry).is_err() {
            self.poisoned = true;
            return Err(Error::Store);
        }
        self.bytes.extend_from_slice(&entry);
        self.publications.insert(s.publication_id.clone());
        self.current = publication;
        self.statement = s;
        let after = self.time()?;
        fresh(&self.statement, after)?;
        Ok("published")
    }

    fn append(&mut self, entry: &[u8]) -> std::io::Result<()> {
        self.file.seek(SeekFrom::End(0))?;
        #[cfg(test)]
        if self.fault == 1 {
            self.file.write_all(&entry[..entry.len() / 2])?;
            return Err(std::io::Error::other("LAB_ONLY partial write"));
        }
        self.file.write_all(entry)?;
        #[cfg(test)]
        if self.fault == 2 {
            return Err(std::io::Error::other("LAB_ONLY sync failure"));
        }
        self.file.sync_all()
    }

    fn handle(&mut self, peer: &str, request: Request) -> Result<Reply, Error> {
        self.time()?;
        self.intact()?;
        let now = self.time()?;
        if self
            .statement
            .revoked_certificates
            .iter()
            .any(|p| p == peer)
        {
            return Ok(Reply::status("forbidden"));
        }
        match request {
            Request::Publish { publication } if peer == self.config.publisher_sha256 => {
                Ok(Reply::status(self.publish(publication)?))
            }
            Request::Observe {
                organization,
                revision,
                policy_sha256,
                certificate_sha256,
                nonce,
            } if peer == self.config.reader_sha256 => {
                if organization != self.config.organization
                    || !digest(&nonce)
                    || !digest(&certificate_sha256)
                {
                    return Ok(Reply::status("forbidden"));
                }
                fresh(&self.statement, now)?;
                if revision != self.statement.revision
                    || policy_sha256 != self.statement.policy_sha256
                {
                    return Err(Error::Conflict);
                }
                let status = if self
                    .statement
                    .revoked_certificates
                    .contains(&certificate_sha256)
                {
                    "revoked"
                } else {
                    "current"
                };
                Ok(Reply {
                    status: status.into(),
                    nonce: Some(nonce),
                    publication: Some(self.current.clone()),
                })
            }
            _ => Ok(Reply::status("forbidden")),
        }
    }
}

fn transition(current: &Publication, old: &Statement, next: &Statement) -> Result<(), Error> {
    if next.revision <= old.revision
        || next.previous_sha256 != kvp_policy::fingerprint(&current.document)
        || next.issued_at < old.issued_at
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn fresh(s: &Statement, now: u64) -> Result<(), Error> {
    if now < s.issued_at || now >= s.expires_at {
        Err(Error::Unavailable)
    } else {
        Ok(())
    }
}

fn wall_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Unavailable)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Publish {
        publication: Publication,
    },
    Observe {
        organization: String,
        revision: u64,
        policy_sha256: String,
        certificate_sha256: String,
        nonce: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub status: String,
    pub nonce: Option<String>,
    pub publication: Option<Publication>,
}

impl Reply {
    fn status(s: &str) -> Self {
        Self {
            status: s.into(),
            nonce: None,
            publication: None,
        }
    }
}

fn open_store(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0).custom_flags(0x00200000); // OPEN_REPARSE_POINT
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|_| Error::Store)?;
    let meta = file.metadata().map_err(|_| Error::Store)?;
    if !meta.is_file() || meta.len() > MAX_STORE {
        return Err(Error::Store);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(Error::Store);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: file owns a live fd; lock is held until its destruction.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Store);
        }
        let mut fs = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fs points to writable storage, inspected only after success.
        if unsafe { libc::fstatfs(file.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
            return Err(Error::Store);
        }
        // SAFETY: fstatfs succeeded.
        let kind = unsafe { fs.assume_init() }.f_type;
        if kind != 0xEF53 && kind != 0x01021994 {
            return Err(Error::Store);
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    return Err(Error::Store);
    #[allow(unreachable_code)]
    Ok(file)
}
