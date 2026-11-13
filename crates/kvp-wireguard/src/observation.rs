//! LAB_ONLY read-only `wg show <interface> latest-handshakes` observer.
//!
//! Output is untrusted diagnostic data, not proof of a session, organization,
//! authentication, current connectivity, revocation, or adapter ownership.
//! Never invoke `dump`, `private-key`, `preshared-keys`, or a mutating command.
use crate::valid_id;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{collections::BTreeMap, path::PathBuf, process::Command};

const MAX_OUTPUT: usize = 65_536;
const MAX_PEERS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserveError {
    InvalidInterface,
    Unavailable,
    InvalidOutput,
    Inconsistent,
}

/// This is a peer's last reported handshake, not a live connectivity state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerHandshake {
    pub public_key: [u8; 32],
    /// Unix seconds reported by wg, or None when wg reports zero.
    pub last_handshake_unix: Option<u64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub peers: Vec<PeerHandshake>,
}

/// An implementor must issue only the read-only `latest-handshakes` query,
/// enforce a time and output bound, and never log output or error text.
pub trait HandshakeSource {
    fn latest_handshakes(&mut self, interface: &str) -> Result<Vec<u8>, ObserveError>;
}

/// A successful observation is an instantaneous untrusted snapshot only.
/// An error never means an empty set or a disconnected session.
pub fn observe(
    source: &mut impl HandshakeSource,
    interface: &str,
) -> Result<Snapshot, ObserveError> {
    if !valid_interface(interface) {
        return Err(ObserveError::InvalidInterface);
    }
    let data = source.latest_handshakes(interface)?;
    parse(&data)
}
/// Compare two independent bounded reads and refuse a changed or incomplete
/// view. Equal reads do not establish atomicity, ownership, provenance, or
/// continued validity: changes may occur before, between, or after the reads.
/// An error in either read remains an error, never an empty observation.
pub fn observe_consistent(
    source: &mut impl HandshakeSource,
    interface: &str,
) -> Result<Snapshot, ObserveError> {
    let first = observe(source, interface)?;
    let second = observe(source, interface)?;
    if first != second {
        return Err(ObserveError::Inconsistent);
    }
    Ok(second)
}
pub(crate) fn valid_interface(interface: &str) -> bool {
    valid_id(interface)
        && !interface.starts_with('-')
        && interface.len() <= 32
        && !interface.eq_ignore_ascii_case("all")
        && !interface.eq_ignore_ascii_case("interfaces")
}

/// A caller must independently authenticate the executable and protect its
/// path/ancestors against replacement. A filename check is not provenance.
pub struct WgHandshakeSource {
    executable: PathBuf,
}
impl WgHandshakeSource {
    pub fn new(executable: PathBuf) -> Result<Self, ObserveError> {
        if !executable.is_absolute()
            || !executable
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("wg.exe"))
        {
            return Err(ObserveError::Unavailable);
        }
        Ok(Self { executable })
    }
}
impl HandshakeSource for WgHandshakeSource {
    fn latest_handshakes(&mut self, interface: &str) -> Result<Vec<u8>, ObserveError> {
        if !valid_interface(interface) {
            return Err(ObserveError::InvalidInterface);
        }
        crate::process::run(Command::new(&self.executable).args([
            "show",
            interface,
            "latest-handshakes",
        ]))
        .map_err(|_| ObserveError::Unavailable)
    }
}

/// Parse wg's per-interface, tab-separated output. Empty success is meaningful
/// only as an empty observation; malformed, truncated or oversized output fails.
pub fn parse(data: &[u8]) -> Result<Snapshot, ObserveError> {
    if data.len() > MAX_OUTPUT || (!data.is_empty() && !data.ends_with(b"\n")) {
        return Err(ObserveError::InvalidOutput);
    }
    let text = std::str::from_utf8(data).map_err(|_| ObserveError::InvalidOutput)?;
    let mut peers = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() || peers.len() >= MAX_PEERS {
            return Err(ObserveError::InvalidOutput);
        }
        let (encoded, time) = line.split_once('\t').ok_or(ObserveError::InvalidOutput)?;
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|_| ObserveError::InvalidOutput)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| ObserveError::InvalidOutput)?;
        if key == [0; 32]
            || STANDARD.encode(key) != encoded
            || time.is_empty()
            || !time.bytes().all(|b| b.is_ascii_digit())
            || (time.len() > 1 && time.starts_with('0'))
        {
            return Err(ObserveError::InvalidOutput);
        }
        let seconds: u64 = time.parse().map_err(|_| ObserveError::InvalidOutput)?;
        if peers
            .insert(key, (seconds != 0).then_some(seconds))
            .is_some()
        {
            return Err(ObserveError::InvalidOutput);
        }
    }
    Ok(Snapshot {
        peers: peers
            .into_iter()
            .map(|(public_key, last_handshake_unix)| PeerHandshake {
                public_key,
                last_handshake_unix,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake {
        output: Result<Vec<u8>, ObserveError>,
        calls: Vec<String>,
    }
    impl HandshakeSource for Fake {
        fn latest_handshakes(&mut self, interface: &str) -> Result<Vec<u8>, ObserveError> {
            self.calls.push(interface.to_owned());
            self.output.clone()
        }
    }
    fn line(key: u8, time: &str) -> String {
        format!("{}\t{time}\n", STANDARD.encode([key; 32]))
    }
    #[test]
    fn observed_empty_and_handshakes_are_not_connected_state() {
        let mut fake = Fake {
            output: Ok(format!("{}{}", line(1, "0"), line(2, "1700000000")).into_bytes()),
            calls: vec![],
        };
        let snapshot = observe(&mut fake, "lab-wg").unwrap();
        assert_eq!(fake.calls, ["lab-wg"]);
        assert_eq!(snapshot.peers.len(), 2);
        assert_eq!(snapshot.peers[0].last_handshake_unix, None);
        assert_eq!(snapshot.peers[1].last_handshake_unix, Some(1_700_000_000));
        fake.output = Ok(vec![]);
        assert!(observe(&mut fake, "lab-wg").unwrap().peers.is_empty());
        fake.output = Err(ObserveError::Unavailable);
        assert_eq!(observe(&mut fake, "lab-wg"), Err(ObserveError::Unavailable));
    }
    #[test]
    fn rejects_wrong_interface_without_query() {
        let mut fake = Fake {
            output: Ok(vec![]),
            calls: vec![],
        };
        for name in ["", "all", "ALL", "interfaces", "--help", "bad name", "x/y"] {
            // --help is syntactically safe as a name but not safe as an option.
            assert_eq!(
                observe(&mut fake, name),
                Err(ObserveError::InvalidInterface)
            );
        }
        assert!(fake.calls.is_empty());
    }
    #[test]
    fn rejects_ambiguous_malformed_and_incomplete_output() {
        let valid = line(1, "42");
        for input in [
            format!("{valid}{valid}"),
            format!("{}\t42", STANDARD.encode([1; 32])),
            format!("{}\t-1\n", STANDARD.encode([1; 32])),
            format!("{}\t01\n", STANDARD.encode([1; 32])),
            format!("{}\t18446744073709551616\n", STANDARD.encode([1; 32])),
            format!("{}\t0\n", STANDARD.encode([0; 32])),
            format!("{}\t0\textra\n", STANDARD.encode([1; 32])),
            "bogus\t0\n".into(),
            "\n".into(),
        ] {
            assert_eq!(parse(input.as_bytes()), Err(ObserveError::InvalidOutput));
        }
        assert_eq!(
            parse(&vec![b'x'; MAX_OUTPUT + 1]),
            Err(ObserveError::InvalidOutput)
        );
        assert_eq!(parse(&[0xff, b'\n']), Err(ObserveError::InvalidOutput));
        assert!(parse(format!("{}\r\n", line(1, "3").trim_end()).as_bytes()).is_ok());
    }
    #[test]
    fn rejects_more_than_the_peer_limit() {
        let mut data = String::new();
        for index in 0..=MAX_PEERS {
            let mut key = [1u8; 32];
            key[..8].copy_from_slice(&(index as u64).to_be_bytes());
            data.push_str(&format!("{}\t0\n", STANDARD.encode(key)));
        }
        assert!(data.len() < MAX_OUTPUT);
        assert_eq!(parse(data.as_bytes()), Err(ObserveError::InvalidOutput));
    }
    #[test]
    fn process_source_refuses_untrusted_path_shape() {
        assert!(WgHandshakeSource::new(PathBuf::from("wg.exe")).is_err());
        assert!(
            WgHandshakeSource::new(std::env::current_dir().unwrap().join("wrong.exe")).is_err()
        );
    }
}

#[cfg(test)]
mod consistency_tests {
    use super::*;
    use std::collections::VecDeque;
    struct Sequential {
        values: VecDeque<Result<Vec<u8>, ObserveError>>,
        calls: usize,
    }
    impl HandshakeSource for Sequential {
        fn latest_handshakes(&mut self, _: &str) -> Result<Vec<u8>, ObserveError> {
            self.calls += 1;
            self.values.pop_front().expect("unexpected observation")
        }
    }
    fn response(entries: &[(u8, u64)]) -> Vec<u8> {
        entries
            .iter()
            .map(|(key, time)| format!("{}\t{}\n", STANDARD.encode([*key; 32]), time))
            .collect::<String>()
            .into_bytes()
    }
    fn source(values: Vec<Result<Vec<u8>, ObserveError>>) -> Sequential {
        Sequential {
            values: values.into(),
            calls: 0,
        }
    }
    #[test]
    fn same_peers_in_different_order_are_consistent() {
        let mut s = source(vec![
            Ok(response(&[(1, 5), (2, 0)])),
            Ok(response(&[(2, 0), (1, 5)])),
        ]);
        let snapshot = observe_consistent(&mut s, "lab-wg").unwrap();
        assert_eq!(snapshot.peers.len(), 2);
        assert_eq!(s.calls, 2);
    }
    #[test]
    fn changed_peers_or_timestamp_are_inconsistent() {
        for (first, second) in [
            (response(&[(1, 5)]), response(&[])),
            (response(&[]), response(&[(1, 5)])),
            (response(&[(1, 5)]), response(&[(1, 6)])),
            (response(&[(1, 5)]), response(&[(2, 5)])),
        ] {
            let mut s = source(vec![Ok(first), Ok(second)]);
            assert_eq!(
                observe_consistent(&mut s, "lab-wg"),
                Err(ObserveError::Inconsistent)
            );
            assert_eq!(s.calls, 2);
        }
    }
    #[test]
    fn errors_and_truncated_second_read_fail_closed() {
        let mut s = source(vec![Err(ObserveError::Unavailable)]);
        assert_eq!(
            observe_consistent(&mut s, "lab-wg"),
            Err(ObserveError::Unavailable)
        );
        assert_eq!(s.calls, 1);
        let mut s = source(vec![Ok(response(&[])), Err(ObserveError::Unavailable)]);
        assert_eq!(
            observe_consistent(&mut s, "lab-wg"),
            Err(ObserveError::Unavailable)
        );
        let mut s = source(vec![Ok(response(&[])), Ok(b"truncated".to_vec())]);
        assert_eq!(
            observe_consistent(&mut s, "lab-wg"),
            Err(ObserveError::InvalidOutput)
        );
        let mut s = source(vec![]);
        assert_eq!(
            observe_consistent(&mut s, "all"),
            Err(ObserveError::InvalidInterface)
        );
        assert_eq!(s.calls, 0);
    }
}
