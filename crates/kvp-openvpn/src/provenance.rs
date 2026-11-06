//! Corrélation consultative de données TCP locales déclarées par l'appelant.
//! Ne crée aucun canal et ne constitue pas une authentification du pair.
use std::net::SocketAddrV4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpRow {
    /// Extrémité locale du processus qui s'est connecté.
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub owner_pid: u32,
    pub established: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assessment {
    /// Corrélation de données seulement ; ne pas utiliser comme autorisation.
    Candidate,
    Denied(Reason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    InvalidScope,
    Stale,
    TooManyRows,
    Missing,
    Ambiguous,
    WrongOwner,
}

/// Évalue une photographie supposée complète des connexions TCP locales.
/// `server` et `peer` proviennent de la socket acceptée, `owner_pid` du processus
/// enfant encore détenu. Les lignes, l'horloge et leur provenance sont fournies
/// par l'appelant et ne sont pas authentifiées ici. Le résultat est périssable.
/// Les PID peuvent être réutilisés ; cette fonction ne vérifie ni handle vivant,
/// ni image, ni signature, ni absence de course entre collecte et usage.
pub fn correlate(
    server: SocketAddrV4,
    peer: SocketAddrV4,
    owner_pid: u32,
    observed_at_ms: u64,
    now_ms: u64,
    max_age_ms: u64,
    rows: &[TcpRow],
) -> Assessment {
    if !server.ip().is_loopback()
        || !peer.ip().is_loopback()
        || server.port() == 0
        || peer.port() == 0
        || server == peer
        || owner_pid == 0
    {
        return Assessment::Denied(Reason::InvalidScope);
    }
    if max_age_ms == 0
        || max_age_ms > 1_000
        || observed_at_ms > now_ms
        || now_ms - observed_at_ms > max_age_ms
    {
        return Assessment::Denied(Reason::Stale);
    }
    if rows.len() > 65_536 {
        return Assessment::Denied(Reason::TooManyRows);
    }
    let mut matching = rows
        .iter()
        .filter(|r| r.local == peer && r.remote == server && r.established);
    let Some(row) = matching.next() else {
        return Assessment::Denied(Reason::Missing);
    };
    if matching.next().is_some() {
        return Assessment::Denied(Reason::Ambiguous);
    }
    if row.owner_pid != owner_pid {
        return Assessment::Denied(Reason::WrongOwner);
    }
    Assessment::Candidate
}
