//! A bounded setting for one owned Community UDP socket.
//! No operating-system buffer defaults or driver settings are changed.
use std::io;

pub const MAX_REQUEST_BYTES: u32 = 1024 * 1024;
pub const MAX_EFFECTIVE_BYTES: u32 = 2 * MAX_REQUEST_BYTES;
const MIN_REQUEST_BYTES: u32 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveBuffer(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiveBufferObservation {
    pub previous_bytes: u32,
    pub effective_bytes: u32,
}

impl ReceiveBuffer {
    pub fn new(bytes: u32) -> io::Result<Self> {
        if !(MIN_REQUEST_BYTES..=MAX_REQUEST_BYTES).contains(&bytes) {
            return Err(invalid());
        }
        Ok(Self(bytes))
    }

    pub fn bytes(self) -> u32 {
        self.0
    }

    pub fn directive(self) -> String {
        format!("rcvbuf {}\n", self.0)
    }

    /// The caller must separately authenticate the complete configuration
    /// bytes. Only one canonical, bounded suffix is allowed after the template.
    pub fn match_signed_template(template: &str, signed_bytes: &[u8]) -> io::Result<Option<Self>> {
        let suffix = signed_bytes
            .strip_prefix(template.as_bytes())
            .ok_or_else(invalid)?;
        if suffix.is_empty() {
            return Ok(None);
        }
        let bytes = std::str::from_utf8(suffix)
            .ok()
            .and_then(|s| s.strip_prefix("rcvbuf "))
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(decimal)
            .ok_or_else(invalid)?;
        Self::new(bytes).map(Some)
    }

    /// Message emitted by Community after querying SO_RCVBUF with getsockopt.
    /// The caller must authenticate the backend/process and scope the message
    /// to the current socket lifecycle before using it as an observation.
    pub fn observe(self, message: &str) -> io::Result<ReceiveBufferObservation> {
        let (receive, send) = message
            .strip_prefix("Socket Buffers: R=[")
            .and_then(|s| s.strip_suffix(']'))
            .and_then(|s| s.split_once("] S=["))
            .ok_or_else(invalid)?;
        let (previous_bytes, effective_bytes) = pair(receive).ok_or_else(invalid)?;
        let _ = pair(send).ok_or_else(invalid)?;
        if !(self.0..=MAX_EFFECTIVE_BYTES).contains(&effective_bytes) {
            return Err(invalid());
        }
        Ok(ReceiveBufferObservation {
            previous_bytes,
            effective_bytes,
        })
    }
}

fn decimal(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

fn pair(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once("->")?;
    Some((decimal(a)?, decimal(b)?))
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "OpenVPN UDP receive buffer refused",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_template_with_at_most_one_bounded_setting() {
        let base = "proto udp4\n";
        assert_eq!(
            ReceiveBuffer::match_signed_template(base, base.as_bytes()).unwrap(),
            None
        );
        let budget = ReceiveBuffer::new(1_048_576).unwrap();
        let same = format!("{base}{}", budget.directive());
        assert_eq!(
            ReceiveBuffer::match_signed_template(base, same.as_bytes()).unwrap(),
            Some(budget)
        );
        for suffix in [
            "rcvbuf 0\n",
            "rcvbuf 1048577\n",
            "rcvbuf 065536\n",
            "rcvbuf 65536\r\n",
            "rcvbuf 32768\n",
            "rcvbuf 65536\nrcvbuf 65536\n",
            "rcvbuf 65536\nup /unknown\n",
            "sndbuf 1048576\n",
        ] {
            assert!(ReceiveBuffer::match_signed_template(
                base,
                format!("{base}{suffix}").as_bytes()
            )
            .is_err());
        }
        assert!(ReceiveBuffer::match_signed_template(base, b"proto tcp\nrcvbuf 65536\n").is_err());
    }

    #[test]
    fn only_a_measured_receive_result_within_the_budget_is_admissible() {
        let budget = ReceiveBuffer::new(1_048_576).unwrap();
        for found in [1_048_576, 2_097_152] {
            let frame = format!("Socket Buffers: R=[212992->{found}] S=[212992->212992]");
            assert_eq!(budget.observe(&frame).unwrap().effective_bytes, found);
        }
        for found in ["196608", "2097153", "-1", "1048576] other", "01048576"] {
            let frame = format!("Socket Buffers: R=[212992->{found}] S=[212992->212992]");
            assert!(budget.observe(&frame).is_err());
        }
    }
}
