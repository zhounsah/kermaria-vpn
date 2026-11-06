//! Contrôleur management OpenVPN expérimental : refus uniquement.
//! Le canal et le cycle de vie du processus restent sous responsabilité de l'appelant.
use std::io::{self, BufRead, Read, Write};

pub mod provenance;
pub mod state_probe;
pub mod version_probe;

#[cfg(target_os = "linux")]
pub mod supervisor;

#[cfg(windows)]
pub mod windows_probe;

#[cfg(windows)]
pub mod windows_tcp_observation;

#[cfg(windows)]
pub mod windows_lab;

const MAX_LINE: usize = 4096;
const MAX_ENV_LINES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    ManagementHoldObserved,
    AdmissionDenied { client_id: u32, key_id: u32 },
    ReauthenticationDeniedAndKillRequested { client_id: u32, key_id: u32 },
    EstablishedObserved { client_id: u32 },
    DisconnectedObserved { client_id: u32 },
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    Connect(u32, u32),
    Reauth(u32, u32),
    Established(u32),
    Disconnect(u32),
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid management notification",
    )
}

fn number(s: &str) -> io::Result<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    s.parse().map_err(|_| invalid())
}

/// Traite le flux jusqu'à fermeture ; toute interruption doit arrêter le backend.
/// `audit` reçoit uniquement des identifiants numériques et des résultats observés.
/// Les réponses SUCCESS/ERROR ne sont pas interprétées comme preuve de fermeture.
pub fn run<R: BufRead, W: Write, F: FnMut(Event)>(
    mut input: R,
    mut output: W,
    mut audit: F,
) -> io::Result<()> {
    let mut pending = None;
    let mut env_lines = 0;
    loop {
        // read_until sur Take borne l'allocation avant validation de la ligne.
        let mut line = Vec::new();
        let n = Read::take(&mut input, (MAX_LINE + 1) as u64).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "management disconnected",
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
        if let Some(current) = pending {
            if line == ">CLIENT:ENV,END" {
                match current {
                    Pending::Connect(cid, kid) => {
                        writeln!(output, "client-deny {cid} {kid} \"policy unavailable\"")?;
                        output.flush()?;
                        audit(Event::AdmissionDenied {
                            client_id: cid,
                            key_id: kid,
                        });
                    }
                    Pending::Reauth(cid, kid) => {
                        writeln!(output, "client-deny {cid} {kid} \"policy unavailable\"")?;
                        writeln!(output, "client-kill {cid}")?;
                        output.flush()?;
                        audit(Event::ReauthenticationDeniedAndKillRequested {
                            client_id: cid,
                            key_id: kid,
                        });
                    }
                    Pending::Established(cid) => {
                        // Une session non suivie ne peut être considérée comme autorisée.
                        writeln!(output, "client-kill {cid}")?;
                        output.flush()?;
                        audit(Event::EstablishedObserved { client_id: cid });
                    }
                    Pending::Disconnect(cid) => {
                        audit(Event::DisconnectedObserved { client_id: cid })
                    }
                }
                pending = None;
                env_lines = 0;
            } else if line.starts_with(">CLIENT:ENV,") && env_lines < MAX_ENV_LINES {
                env_lines += 1;
            } else {
                return Err(invalid());
            }
            continue;
        }
        if let Some(body) = line.strip_prefix(">HOLD:") {
            if body != "Waiting for hold release"
                && body
                    .strip_prefix("Waiting for hold release:")
                    .is_none_or(|delay| number(delay).is_err())
            {
                return Err(invalid());
            }
            audit(Event::ManagementHoldObserved);
        } else if line.starts_with(">PASSWORD:") {
            return Err(io::Error::other("unexpected management password request"));
        } else if let Some(body) = line.strip_prefix(">CLIENT:") {
            let fields: Vec<_> = body.split(',').collect();
            pending = Some(match fields.as_slice() {
                ["CONNECT", cid, kid] => Pending::Connect(number(cid)?, number(kid)?),
                ["REAUTH", cid, kid] => Pending::Reauth(number(cid)?, number(kid)?),
                ["ESTABLISHED", cid] => Pending::Established(number(cid)?),
                ["DISCONNECT", cid] => Pending::Disconnect(number(cid)?),
                // ADDRESS est une observation, jamais une autorisation.
                ["ADDRESS", cid, _, "0" | "1"] => {
                    number(cid)?;
                    continue;
                }
                _ => return Err(invalid()),
            });
        } else if line.starts_with("ERROR:") || line.starts_with(">FATAL:") {
            return Err(io::Error::other("management backend error"));
        }
    }
}
