//! Lecture déclarative `state` du management OpenVPN : aucune admission.
use std::io::{self, BufRead, Read, Write};

const MAX_LINE: usize = 2048;
const MAX_LINES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendState {
    Initial,
    Connecting,
    Wait,
    Auth,
    GetConfig,
    AssignIp,
    AddRoutes,
    Connected,
    Reconnecting,
    Exiting,
    Resolve,
    TcpConnect,
    AuthPending,
}

/// Une déclaration du backend, sans preuve d'identité, de tunnel ou de droits.
/// Les adresses et descriptions reçues ne sont ni conservées ni exposées.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateObservation {
    pub timestamp_unix_seconds: u64,
    pub state: BackendState,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid management state response",
    )
}

/// Émet uniquement `state`. Toute notification, erreur, réponse ambiguë ou
/// tronquée est refusée. `END` doit suivre un unique état connu. L'appelant
/// doit authentifier le canal, imposer des délais et arrêter le backend en cas
/// d'erreur. Le lecteur emprunté conserve les octets reçus après `END`.
/// `Connected` décrit uniquement le texte du backend : ce n'est pas l'état
/// Connected de Kermaria et il ne prouve aucun trafic ou autorisation.
pub fn query<R: BufRead + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
) -> io::Result<StateObservation> {
    output.write_all(b"state\n")?;
    output.flush()?;
    let mut observation = None;
    for _ in 0..MAX_LINES {
        let mut line = Vec::new();
        let n = Read::take(&mut *input, (MAX_LINE + 1) as u64).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete management state response",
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
            return observation.ok_or_else(invalid);
        }
        if line.starts_with('>') || observation.is_some() {
            return Err(invalid());
        }
        let fields: Vec<_> = line.split(',').collect();
        if !(3..=9).contains(&fields.len())
            || fields[0].is_empty()
            || fields[0].len() > 20
            || !fields[0].bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid());
        }
        let timestamp_unix_seconds = fields[0].parse::<u64>().map_err(|_| invalid())?;
        if timestamp_unix_seconds == 0 {
            return Err(invalid());
        }
        let state = match fields[1] {
            "INITIAL" => BackendState::Initial,
            "CONNECTING" => BackendState::Connecting,
            "WAIT" => BackendState::Wait,
            "AUTH" => BackendState::Auth,
            "GET_CONFIG" => BackendState::GetConfig,
            "ASSIGN_IP" => BackendState::AssignIp,
            "ADD_ROUTES" => BackendState::AddRoutes,
            "CONNECTED" if fields[2] == "SUCCESS" => BackendState::Connected,
            "RECONNECTING" => BackendState::Reconnecting,
            "EXITING" => BackendState::Exiting,
            "RESOLVE" => BackendState::Resolve,
            "TCP_CONNECT" => BackendState::TcpConnect,
            "AUTH_PENDING" => BackendState::AuthPending,
            _ => return Err(invalid()),
        };
        observation = Some(StateObservation {
            timestamp_unix_seconds,
            state,
        });
    }
    Err(invalid())
}
