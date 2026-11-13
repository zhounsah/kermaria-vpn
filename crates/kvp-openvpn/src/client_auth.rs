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

pub(crate) struct AtomicRequest {
    client_id: u32,
    key_id: u32,
    reauth: bool,
    digest: Option<[u8; 32]>,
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
    let mut keys = HashSet::new();
    let mut digest = None;
    for _ in 0..=MAX_ENV {
        let mut line = Vec::new();
        let n = Read::take(&mut *input, (MAX_LINE + 1) as u64).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete client authorization block",
            ));
        }
        if n > MAX_LINE || line.last() != Some(&b'\n') {
            return Err(invalid());
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        let line = std::str::from_utf8(&line).map_err(|_| invalid())?;
        if line == ">CLIENT:ENV,END" {
            return Ok(AtomicRequest {
                client_id,
                key_id,
                reauth,
                digest,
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
        if name == "tls_digest_sha256_0" {
            digest = Some(fingerprint(value)?);
        }
    }
    Err(invalid())
}
