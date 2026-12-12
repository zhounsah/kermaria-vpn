//! Strict, read-only OpenVPN Community status-version 3 parser.
//! Parsed counters and recyclable client IDs cannot authorize a VPN session.
//! The caller must independently verify server identity, certificate bindings,
//! current signed policy and exact L3 routes. No network calls are made here.

use std::{collections::HashSet, net::Ipv4Addr};

const MAX_BYTES: usize = 131_072;
const MAX_LINES: usize = 2_048;
const MAX_LINE_BYTES: usize = 4_096;
const MAX_CLIENTS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    TooLarge,
    TooManyLines,
    InvalidLine,
    MissingHeader,
    DuplicateHeader,
    InvalidHeader,
    InvalidClient,
    DuplicateClientId,
    TooManyClients,
    MissingEnd,
    TrailingData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientCounters {
    /// Process-local OpenVPN client ID, not a durable authenticated identity.
    pub client_id: u64,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub clients: Vec<ClientCounters>,
}

#[derive(Clone, Copy)]
struct Columns {
    count: usize,
    id: usize,
    rx: usize,
    tx: usize,
    ipv4: Option<usize>,
}

fn decimal(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Parse a complete tab-separated status-version 3 snapshot. This is only
/// diagnostic metadata, never a trusted authentication or admission decision.
pub fn parse_status_v3(raw: &str) -> Result<StatusSnapshot, ParseError> {
    let clients = parse_rows(raw, false)?
        .into_iter()
        .map(|(counts, _)| counts)
        .collect();
    Ok(StatusSnapshot { clients })
}

/// Require exactly one expected client ID and its primary IPv4 in the same
/// row. The caller still has to authenticate the server and bind the live
/// instance to its previous certificate and assigned address.
pub fn parse_single_ipv4_peer(
    raw: &str,
    id: u32,
    address: Ipv4Addr,
) -> Result<ClientCounters, ParseError> {
    let rows = parse_rows(raw, true)?;
    let [(counts, Some(observed))] = rows.as_slice() else {
        return Err(ParseError::InvalidClient);
    };
    if counts.client_id != u64::from(id) || *observed != address.to_string() {
        return Err(ParseError::InvalidClient);
    }
    Ok(*counts)
}

fn parse_rows(
    raw: &str,
    require_ipv4: bool,
) -> Result<Vec<(ClientCounters, Option<&str>)>, ParseError> {
    if raw.is_empty() {
        return Err(ParseError::Empty);
    }
    if raw.len() > MAX_BYTES {
        return Err(ParseError::TooLarge);
    }
    let mut columns: Option<Columns> = None;
    let mut ended = false;
    let mut clients = Vec::new();
    let mut ids = HashSet::new();
    for (index, raw_line) in raw.lines().enumerate() {
        if index >= MAX_LINES {
            return Err(ParseError::TooManyLines);
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.len() > MAX_LINE_BYTES || line.contains('\0') {
            return Err(ParseError::InvalidLine);
        }
        if line.is_empty() {
            continue;
        }
        if ended {
            return Err(ParseError::TrailingData);
        }
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() > 40 {
            return Err(ParseError::InvalidLine);
        }
        match fields[0] {
            "HEADER" if fields.get(1) == Some(&"CLIENT_LIST") => {
                if columns.is_some() {
                    return Err(ParseError::DuplicateHeader);
                }
                let names = &fields[2..];
                if names.is_empty() || names.iter().any(|s| s.is_empty()) {
                    return Err(ParseError::InvalidHeader);
                }
                let pos = |name: &str| -> Result<usize, ParseError> {
                    let mut found = names.iter().enumerate().filter(|(_, s)| **s == name);
                    let (i, _) = found.next().ok_or(ParseError::InvalidHeader)?;
                    if found.next().is_some() {
                        return Err(ParseError::InvalidHeader);
                    }
                    Ok(i + 1)
                };
                columns = Some(Columns {
                    count: fields.len() - 1,
                    id: pos("Client ID")?,
                    rx: pos("Bytes Received")?,
                    tx: pos("Bytes Sent")?,
                    ipv4: require_ipv4.then(|| pos("Virtual Address")).transpose()?,
                });
            }
            "CLIENT_LIST" => {
                let c = columns.ok_or(ParseError::MissingHeader)?;
                if fields.len() != c.count {
                    return Err(ParseError::InvalidClient);
                }
                let id = decimal(fields[c.id]).ok_or(ParseError::InvalidClient)?;
                let rx = decimal(fields[c.rx]).ok_or(ParseError::InvalidClient)?;
                let tx = decimal(fields[c.tx]).ok_or(ParseError::InvalidClient)?;
                if clients.len() >= MAX_CLIENTS {
                    return Err(ParseError::TooManyClients);
                }
                if !ids.insert(id) {
                    return Err(ParseError::DuplicateClientId);
                }
                clients.push((
                    ClientCounters {
                        client_id: id,
                        received_bytes: rx,
                        sent_bytes: tx,
                    },
                    c.ipv4.map(|position| fields[position]),
                ));
            }
            "END" if fields.len() == 1 => ended = true,
            "END" => return Err(ParseError::InvalidLine),
            // Other lines are metadata, never authorization evidence.
            _ => {}
        }
    }
    if columns.is_none() {
        return Err(ParseError::MissingHeader);
    }
    if !ended {
        return Err(ParseError::MissingEnd);
    }
    Ok(clients)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        [
            "TITLE\tOpenVPN LAB_ONLY",
            "TIME\tLAB_ONLY\t1760000000",
            "HEADER\tCLIENT_LIST\tCommon Name\tClient ID\tBytes Sent\tBytes Received\tReal Address",
            "CLIENT_LIST\tclient-one\t4\t300\t125\t192.0.2.2:1194",
            "GLOBAL_STATS\tMax queue length\t0",
            "END",
        ]
        .join("\n")
    }

    #[test]
    fn exact_single_peer_rejects_missing_or_foreign_virtual_address() {
        let own: Ipv4Addr = "10.1.2.3".parse().unwrap();
        let data = sample();
        assert!(parse_single_ipv4_peer(&data, 4, own).is_err());
        let data = data
            .replace(
                "Common Name\tClient ID",
                "Common Name\tVirtual Address\tClient ID",
            )
            .replace("client-one\t4", "client-one\t10.1.2.3\t4");
        assert_eq!(
            parse_single_ipv4_peer(&data, 4, own)
                .unwrap()
                .received_bytes,
            125
        );
        assert!(parse_single_ipv4_peer(&data, 5, own).is_err());
        assert!(parse_single_ipv4_peer(&data, 4, "10.1.2.4".parse().unwrap()).is_err());
    }

    #[test]
    fn records_only_non_authorizing_counters() {
        let status = parse_status_v3(&sample()).unwrap();
        assert_eq!(
            status.clients,
            vec![ClientCounters {
                client_id: 4,
                received_bytes: 125,
                sent_bytes: 300,
            }]
        );
        assert_eq!(
            parse_status_v3(&sample().replace("client-one", "different-subject"))
                .unwrap()
                .clients,
            status.clients
        );
    }

    #[test]
    fn partial_snapshots_fail_closed() {
        assert_eq!(parse_status_v3(""), Err(ParseError::Empty));
        assert_eq!(parse_status_v3("END"), Err(ParseError::MissingHeader));
        assert_eq!(
            parse_status_v3(&sample().replace("\nEND", "")),
            Err(ParseError::MissingEnd)
        );
        assert_eq!(
            parse_status_v3(&sample().replace("END", "END\nCLIENT_LIST\tinjected")),
            Err(ParseError::TrailingData)
        );
        assert_eq!(
            parse_status_v3(&sample().replace("HEADER\tCLIENT_LIST", "OTHER\tCLIENT_LIST")),
            Err(ParseError::MissingHeader)
        );
    }

    #[test]
    fn rejects_malformed_or_duplicate_client_entries() {
        let s = sample();
        assert_eq!(
            parse_status_v3(&s.replace("Client ID", "Other")),
            Err(ParseError::InvalidHeader)
        );
        assert_eq!(
            parse_status_v3(&s.replace("Client ID", "Client ID\tClient ID")),
            Err(ParseError::InvalidHeader)
        );
        assert_eq!(
            parse_status_v3(&s.replace("\t4\t300", "\t-4\t300")),
            Err(ParseError::InvalidClient)
        );
        assert_eq!(
            parse_status_v3(&s.replace("\t4\t300", "\t4\t18446744073709551616")),
            Err(ParseError::InvalidClient)
        );
        assert_eq!(
            parse_status_v3(&s.replace("\t192.0.2.2:1194", "")),
            Err(ParseError::InvalidClient)
        );
        let duplicate = s.replace(
            "\nEND",
            "\nCLIENT_LIST\tclient-two\t4\t4\t4\t192.0.2.3:1194\nEND",
        );
        assert_eq!(
            parse_status_v3(&duplicate),
            Err(ParseError::DuplicateClientId)
        );
    }

    #[test]
    fn caps_input_and_rejects_invalid_bytes() {
        assert_eq!(
            parse_status_v3(&"X".repeat(MAX_BYTES + 1)),
            Err(ParseError::TooLarge)
        );
        assert_eq!(
            parse_status_v3(&sample().replace("END", "X\0\nEND")),
            Err(ParseError::InvalidLine)
        );
    }
}
