//! Décodage des demandes management ; aucune donnée ici n'est une attestation.
use std::collections::HashSet;
use std::io::{self, BufRead, Read};

const MAX_LINE: usize = 4096;
const MAX_ENV: usize = 128;

/// Contexte déclaratif : l'organisation vient de l'appelant, pas du flux.
/// Le digest provient de l'environnement management, non d'une vérification
/// de canal ni d'une vérification de certificat effectuée par ce module.
pub struct UntrustedEvidence<'a> {
    pub organization: &'a str,
    pub client_id: u32,
    pub key_id: u32,
    pub reauthentication: bool,
    pub certificate_sha256: &'a [u8; 32],
}

impl<'a> UntrustedEvidence<'a> {
    pub(crate) fn new(org: &'a str, request: &AtomicRequest, digest: &'a [u8; 32]) -> Self {
        Self {
            organization: org,
            client_id: request.client_id,
            key_id: request.key_id,
            reauthentication: request.reauth,
            certificate_sha256: digest,
        }
    }
}

/// Aucun résultat positif tant que canal, certificat, grant signé et révocation
/// ne sont pas liés à une autorité réelle. Les décisions restent consultatives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityVerdict {
    Unavailable,
    Denied,
    Revoked,
}

/// Un futur raccordement doit vérifier politique signée courante, anti-rejeu,
/// organisation, certificat, provider OpenVPN L3, session, routes, ACL et
/// révocation. Cette interface ne certifie pas l'origine de ses entrées.
pub trait Authority {
    fn assess(&mut self, evidence: &UntrustedEvidence<'_>) -> AuthorityVerdict;
}

pub struct UnavailableAuthority;
impl Authority for UnavailableAuthority {
    fn assess(&mut self, _: &UntrustedEvidence<'_>) -> AuthorityVerdict {
        AuthorityVerdict::Unavailable
    }
}

/// A complete Community CLIENT:CONNECT/REAUTH notification. The digest is
/// the remote leaf reported by Community, not any local configuration leaf.
/// Use only after authenticating the management socket and its owned process,
/// and verifying that process's client-certificate and revocation policy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingPeer {
    pub(crate) client_id: u32,
    pub(crate) key_id: u32,
    pub(crate) reauthentication: bool,
    pub(crate) peer_certificate_sha256: [u8; 32],
    pub(crate) stage_credentials_match: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StageCredentialField {
    LeaseName,
    StageSecret,
}

impl PendingPeer {
    pub fn peer_certificate_sha256(&self) -> &[u8; 32] {
        &self.peer_certificate_sha256
    }

    pub fn stage_credentials_match(&self) -> bool {
        self.stage_credentials_match
    }

    /// Decode one request header and its bounded ENV block. A missing leaf
    /// digest is an error. This API never sends an admission command.
    /// The callback compares the two ephemeral stage fields in memory. It
    /// must neither log nor retain values; only the full block can match.
    pub fn read(
        header: &str,
        input: &mut impl BufRead,
        compare_stage: impl FnMut(StageCredentialField, &str) -> bool,
    ) -> io::Result<Self> {
        let header = header.strip_prefix(">CLIENT:").ok_or_else(invalid)?;
        let mut fields = header.split(',');
        let reauthentication = match fields.next() {
            Some("CONNECT") => false,
            Some("REAUTH") => true,
            _ => return Err(invalid()),
        };
        let client_id = crate::number(fields.next().ok_or_else(invalid)?)?;
        let key_id = crate::number(fields.next().ok_or_else(invalid)?)?;
        if fields.next().is_some() {
            return Err(invalid());
        }
        let request =
            decode_block_checking_stage(input, reauthentication, client_id, key_id, compare_stage)?;
        Ok(Self {
            client_id,
            key_id,
            reauthentication,
            peer_certificate_sha256: request.digest.ok_or_else(invalid)?,
            stage_credentials_match: request.stage_credentials_match,
        })
    }
}

pub(crate) struct AtomicRequest {
    client_id: u32,
    key_id: u32,
    reauth: bool,
    digest: Option<[u8; 32]>,
    stage_credentials_match: bool,
}
impl AtomicRequest {
    pub(crate) fn is_reauth(&self) -> bool {
        self.reauth
    }
    pub(crate) fn digest(&self) -> Option<&[u8; 32]> {
        self.digest.as_ref()
    }
}

pub(crate) fn valid_organization(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid client authorization block",
    )
}

fn fingerprint(value: &str) -> io::Result<[u8; 32]> {
    let bytes = value.as_bytes();
    if bytes.len() != 95 {
        return Err(invalid());
    }
    let mut digest = [0u8; 32];
    for (i, out) in digest.iter_mut().enumerate() {
        let pos = i * 3;
        if i > 0 && bytes[pos - 1] != b':' {
            return Err(invalid());
        }
        let hi = (bytes[pos] as char).to_digit(16).ok_or_else(invalid)?;
        let lo = (bytes[pos + 1] as char).to_digit(16).ok_or_else(invalid)?;
        *out = ((hi << 4) | lo) as u8;
    }
    Ok(digest)
}

/// À appeler immédiatement après un en-tête CONNECT/REAUTH valide. Une fin
/// absente, des clés répétées, une empreinte mal formée ou des blocs imbriqués
/// interrompent le canal ; l'appelant doit arrêter le processus externe.
pub(crate) fn decode_block<R: BufRead>(
    input: &mut R,
    reauth: bool,
    client_id: u32,
    key_id: u32,
) -> io::Result<AtomicRequest> {
    decode_block_checking_stage(input, reauth, client_id, key_id, |_, _| false)
}

struct EnvironmentLine(Vec<u8>);
impl Drop for EnvironmentLine {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

fn decode_block_checking_stage<R: BufRead>(
    input: &mut R,
    reauth: bool,
    client_id: u32,
    key_id: u32,
    mut compare_stage: impl FnMut(StageCredentialField, &str) -> bool,
) -> io::Result<AtomicRequest> {
    let mut keys = HashSet::new();
    let mut digest = None;
    let mut lease_matches = false;
    let mut secret_matches = false;
    for _ in 0..=MAX_ENV {
        let mut line = EnvironmentLine(Vec::new());
        let n = Read::take(&mut *input, (MAX_LINE + 1) as u64).read_until(b'\n', &mut line.0)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete client authorization block",
            ));
        }
        if n > MAX_LINE || line.0.last() != Some(&b'\n') {
            return Err(invalid());
        }
        line.0.pop();
        if line.0.last() == Some(&b'\r') {
            line.0.pop();
        }
        let line = std::str::from_utf8(&line.0).map_err(|_| invalid())?;
        if line == ">CLIENT:ENV,END" {
            return Ok(AtomicRequest {
                client_id,
                key_id,
                reauth,
                digest,
                stage_credentials_match: lease_matches && secret_matches,
            });
        }
        if keys.len() == MAX_ENV {
            return Err(invalid());
        }
        let env = line.strip_prefix(">CLIENT:ENV,").ok_or_else(invalid)?;
        let (name, value) = env.split_once('=').ok_or_else(invalid)?;
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || value.chars().any(char::is_control)
            || !keys.insert(name.to_owned())
        {
            return Err(invalid());
        }
        match name {
            "tls_digest_sha256_0" => digest = Some(fingerprint(value)?),
            "username" => lease_matches = compare_stage(StageCredentialField::LeaseName, value),
            "password" => secret_matches = compare_stage(StageCredentialField::StageSecret, value),
            _ => {}
        }
    }
    Err(invalid())
}
