//! Lecture management `version` : observation déclarative, jamais authentification.
use std::io::{self, BufRead, Read, Write};

const MAX_LINE: usize = 1024;
const MAX_LINES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionObservation {
    pub description: String,
    pub management_version: u32,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid management version response",
    )
}

/// Envoie uniquement `version` puis lit jusqu'à `END` sur un flux réservé à
/// cette requête. Un événement CLIENT, tout message inattendu, erreur, doublon,
/// troncature ou réponse trop longue interrompt immédiatement la requête.
/// Le lecteur est emprunté pour conserver son tampon après `END` ; l'appelant
/// doit continuer à lire le même lecteur plutôt que de reprendre le flux brut.
/// L'appelant doit garantir les délais, la provenance et la fermeture du backend
/// sur toute erreur. Le résultat ne prouve pas l'identité ni le statut du backend.
pub fn query<R: BufRead + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> io::Result<VersionObservation> {
    output.write_all(b"version\n")?;
    output.flush()?;
    let mut description = None;
    let mut management_version = None;
    for _ in 0..MAX_LINES {
        let mut line = Vec::new();
        let n = Read::take(&mut *input, (MAX_LINE + 1) as u64).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete version response",
            ));
        }
        if n > MAX_LINE || line.last() != Some(&b'\n') {
            return Err(invalid());
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(invalid());
        }
        let line = std::str::from_utf8(&line).map_err(|_| invalid())?;
        if line == "END" {
            return Ok(VersionObservation {
                description: description.ok_or_else(invalid)?,
                management_version: management_version.ok_or_else(invalid)?,
            });
        }
        if line.starts_with(">INFO:") || line.starts_with(">HOLD:") {
            continue;
        }
        if let Some(value) = line.strip_prefix("OpenVPN Version: ") {
            if description.is_some() || !value.starts_with("OpenVPN ") || value.len() > 512 {
                return Err(invalid());
            }
            description = Some(value.to_owned());
        } else if let Some(value) = line.strip_prefix("Management Version: ") {
            if management_version.is_some()
                || value.is_empty()
                || value.len() > 5
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(invalid());
            }
            let version: u32 = value.parse().map_err(|_| invalid())?;
            if version == 0 {
                return Err(invalid());
            }
            management_version = Some(version);
        } else {
            return Err(invalid());
        }
    }
    Err(invalid())
}
