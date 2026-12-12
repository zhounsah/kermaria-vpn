//! Contrôleur management OpenVPN expérimental : admission produit refusée.
//! Des contrôleurs positifs de banc Linux/Windows exigent lab-probe et un opt-in.
//! Le canal et le cycle de vie du processus restent sous responsabilité de l'appelant.
use std::io::{self, BufRead, Read, Write};

pub mod client_auth;
pub mod provenance;
pub mod single_peer_admission;
pub mod state_probe;
pub mod udp_receive_buffer;
pub mod version_probe;

#[cfg(feature = "lab-probe")]
pub mod windows_tunnel_grant;

#[cfg(all(windows, feature = "lab-probe"))]
pub mod engine_binding;

#[cfg(target_os = "linux")]
pub mod supervisor;

#[cfg(windows)]
pub mod windows_community_package;

#[cfg(windows)]
pub mod windows_probe;

#[cfg(windows)]
pub mod windows_tcp_observation;

#[cfg(windows)]
pub mod windows_lab;

#[cfg(windows)]
pub mod windows_preflight;

#[cfg(windows)]
mod windows_job;

#[cfg(windows)]
mod windows_image;

#[cfg(all(windows, feature = "community-runtime"))]
mod windows_community_management;

#[cfg(all(windows, feature = "community-runtime"))]
#[path = "windows_tunnel_observation.rs"]
mod windows_community_observation;

#[cfg(all(windows, feature = "community-runtime"))]
mod windows_community_password;

#[cfg(all(windows, feature = "community-runtime"))]
mod windows_community_process;

#[cfg(all(windows, feature = "community-runtime"))]
pub mod windows_community_server;

#[cfg(all(windows, feature = "community-runtime"))]
pub mod windows_community_client;

#[cfg(all(windows, feature = "community-worker"))]
pub mod windows_peer_worker;

#[cfg(all(windows, feature = "lab-probe"))]
pub mod windows_community_held;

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

fn validate_hold(body: &str) -> io::Result<()> {
    if body == "Waiting for hold release"
        || body
            .strip_prefix("Waiting for hold release:")
            .is_some_and(|delay| number(delay).is_ok())
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// Traite le flux jusqu'à fermeture ; toute interruption doit arrêter le backend.
/// `audit` reçoit uniquement des identifiants numériques et des résultats observés.
/// Les réponses SUCCESS/ERROR ne sont pas interprétées comme preuve de fermeture.
pub fn run<R: BufRead, W: Write, F: FnMut(Event)>(input: R, output: W, audit: F) -> io::Result<()> {
    run_with_authority(
        input,
        output,
        None,
        &mut client_auth::UnavailableAuthority,
        audit,
    )
}

/// Le canal doit être authentifié et le backend arrêté sur toute erreur.
/// L'autorité actuelle ne peut produire qu'un refus, jamais une admission.
pub fn run_with_authority<R: BufRead, W: Write, F: FnMut(Event)>(
    mut input: R,
    mut output: W,
    organization: Option<&str>,
    authority: &mut impl client_auth::Authority,
    mut audit: F,
) -> io::Result<()> {
    let mut pending = None;
    let mut env_lines = 0;
    let mut seen = std::collections::HashSet::new();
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
            validate_hold(body)?;
            audit(Event::ManagementHoldObserved);
        } else if line.starts_with(">PASSWORD:") {
            return Err(io::Error::other("unexpected management password request"));
        } else if let Some(body) = line.strip_prefix(">CLIENT:") {
            let fields: Vec<_> = body.split(',').collect();
            pending = Some(match fields.as_slice() {
                [kind @ ("CONNECT" | "REAUTH"), cid, kid] => {
                    let cid = number(cid)?;
                    let kid = number(kid)?;
                    let request =
                        client_auth::decode_block(&mut input, *kind == "REAUTH", cid, kid)?;
                    if seen.len() >= 4096 || !seen.insert((cid, kid)) {
                        return Err(invalid());
                    }
                    if let (Some(org), Some(digest)) = (
                        organization.filter(|org| client_auth::valid_organization(org)),
                        request.digest(),
                    ) {
                        let _ = authority
                            .assess(&client_auth::UntrustedEvidence::new(org, &request, digest));
                    }
                    // L'autorité est consultative : aucune variante Allow n'existe.
                    writeln!(output, "client-deny {cid} {kid} \"policy unavailable\"")?;
                    if request.is_reauth() {
                        writeln!(output, "client-kill {cid}")?;
                    }
                    output.flush()?;
                    audit(if request.is_reauth() {
                        Event::ReauthenticationDeniedAndKillRequested {
                            client_id: cid,
                            key_id: kid,
                        }
                    } else {
                        Event::AdmissionDenied {
                            client_id: cid,
                            key_id: kid,
                        }
                    });
                    continue;
                }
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
