//! One Community peer per broker stage. The controller must authenticate and own
//! the management channel. The caller still owns interface admission and teardown.
use crate::client_auth::{decode_block, PendingPeer};
use std::{
    io::{self, BufRead, Read, Write},
    net::Ipv4Addr,
    time::Instant,
};

pub struct SinglePeerAdmission {
    certificate: [u8; 32],
    assigned: Ipv4Addr,
    mask: Ipv4Addr,
    deadline: Instant,
    consumed: bool,
}

impl SinglePeerAdmission {
    /// Inputs must come from the already verified broker stage. This only
    /// constrains the response emitted to Community; it grants no WFP access.
    pub fn new(
        certificate: [u8; 32],
        assigned: Ipv4Addr,
        prefix: u8,
        deadline: Instant,
    ) -> io::Result<Self> {
        if certificate == [0; 32]
            || !assigned.is_private()
            || !(1..=30).contains(&prefix)
            || Instant::now() >= deadline
        {
            return Err(invalid());
        }
        let mask = u32::MAX << (32 - prefix);
        if matches!(u32::from(assigned) & !mask, 0) || u32::from(assigned) & !mask == !mask {
            return Err(invalid());
        }
        Ok(Self {
            certificate,
            assigned,
            mask: Ipv4Addr::from(mask),
            deadline,
            consumed: false,
        })
    }

    pub fn netmask(&self) -> Ipv4Addr {
        self.mask
    }

    pub fn assigned_ip(&self) -> Ipv4Addr {
        self.assigned
    }

    /// The callback checks the same live stage and owns the bootstrap gate.
    /// No routes, DNS, shell directives or free authorization text are allowed.
    /// The successful command may release Community's own peer initialization;
    /// the broker's separately confirmed WFP permit is still necessary for data.
    pub fn respond(
        &mut self,
        request: PendingPeer,
        output: &mut impl Write,
        check_current_stage: impl FnOnce(&PendingPeer, Ipv4Addr) -> io::Result<()>,
    ) -> io::Result<bool> {
        let eligible = !self.consumed
            && !request.reauthentication
            && request.stage_credentials_match
            && request.peer_certificate_sha256 == self.certificate
            && Instant::now() < self.deadline;
        let allow = if eligible {
            // Reserve the one decision before any authorizer call or backend I/O.
            self.consumed = true;
            check_current_stage(&request, self.assigned).is_ok() && Instant::now() < self.deadline
        } else {
            false
        };
        if allow {
            write!(
                output,
                "client-auth {} {}\nifconfig-push {} {}\nEND\n",
                request.client_id, request.key_id, self.assigned, self.mask
            )?;
        } else {
            writeln!(
                output,
                "client-deny {} {} \"lease refused\"",
                request.client_id, request.key_id
            )?;
            if request.reauthentication {
                writeln!(output, "client-kill {}", request.client_id)?;
            }
        }
        output.flush()?;
        Ok(allow)
    }
}

/// Correlated from Community's subsequent ESTABLISHED and primary ADDRESS
/// notifications. This describes the observed client instance, not a WFP grant.
pub struct EstablishedPeer {
    peer: PendingPeer,
    assigned: Ipv4Addr,
}

impl EstablishedPeer {
    pub fn client_id(&self) -> u32 {
        self.peer.client_id
    }

    pub fn key_id(&self) -> u32 {
        self.peer.key_id
    }

    pub fn peer_certificate_sha256(&self) -> &[u8; 32] {
        self.peer.peer_certificate_sha256()
    }

    pub fn assigned_ip(&self) -> Ipv4Addr {
        self.assigned
    }

    /// The reader must be the same authenticated channel that issued client-auth,
    /// with I/O bounded by the stage deadline. Either event can arrive first.
    pub fn observe(
        reader: &mut impl BufRead,
        peer: PendingPeer,
        assigned: Ipv4Addr,
    ) -> io::Result<Self> {
        let mut established = false;
        let mut address_seen = false;
        let expected_address = assigned.to_string();
        for _ in 0..64 {
            let mut line = Vec::new();
            let count = Read::take(&mut *reader, 4097).read_until(b'\n', &mut line)?;
            if !(1..=4096).contains(&count) || line.last() != Some(&b'\n') {
                return Err(invalid());
            }
            let line = std::str::from_utf8(&line[..count - 1])
                .map_err(|_| invalid())?
                .trim_end_matches('\r');
            if let Some(id) = line.strip_prefix(">CLIENT:ESTABLISHED,") {
                if established || crate::number(id)? != peer.client_id {
                    return Err(invalid());
                }
                let observation = decode_block(reader, false, peer.client_id, peer.key_id)?;
                if observation.digest() != Some(peer.peer_certificate_sha256()) {
                    return Err(invalid());
                }
                established = true;
            } else if let Some(tuple) = line.strip_prefix(">CLIENT:ADDRESS,") {
                let mut fields = tuple.split(',');
                let id = crate::number(fields.next().ok_or_else(invalid)?)?;
                if address_seen
                    || id != peer.client_id
                    || fields.next() != Some(expected_address.as_str())
                    || fields.next() != Some("1")
                    || fields.next().is_some()
                {
                    return Err(invalid());
                }
                address_seen = true;
            } else if line.starts_with(">CLIENT:")
                || line.starts_with("ERROR:")
                || line.starts_with(">FATAL:")
                || line.starts_with(">HOLD:")
                || line.starts_with(">PASSWORD:")
            {
                return Err(invalid());
            }
            if established && address_seen {
                return Ok(Self { peer, assigned });
            }
        }
        Err(invalid())
    }
}

#[cfg(feature = "community-runtime")]
pub fn read_live_peer(
    input: &mut impl BufRead,
    output: &mut impl Write,
    expected: &EstablishedPeer,
) -> io::Result<kvp_openvpn_readonly::ClientCounters> {
    output.write_all(b"status 3\n")?;
    output.flush()?;
    let mut snapshot = Vec::new();
    for _ in 0..2048 {
        let start = snapshot.len();
        let size = Read::take(&mut *input, 4097).read_until(b'\n', &mut snapshot)?;
        if !(1..=4096).contains(&size)
            || snapshot.len() > 131_072
            || snapshot.last() != Some(&b'\n')
        {
            return Err(invalid());
        }
        let line = &snapshot[start..];
        if line.starts_with(b">") || line.starts_with(b"ERROR:") {
            // Any asynchronous notification interrupts the expected isolated
            // peer observation, including disconnects and reauthentication.
            return Err(invalid());
        }
        if matches!(line, b"END\n" | b"END\r\n") {
            let text = std::str::from_utf8(&snapshot).map_err(|_| invalid())?;
            return kvp_openvpn_readonly::parse_single_ipv4_peer(
                text,
                expected.client_id(),
                expected.assigned_ip(),
            )
            .map_err(|_| invalid());
        }
    }
    Err(invalid())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "invalid Community peer stage",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_auth::{PendingPeer, StageCredentialField};
    use std::{io::Cursor, time::Duration};

    const CERT: [u8; 32] = [0xab; 32];

    fn request(kind: &str, password: &str) -> PendingPeer {
        let hash = ["AB"; 32].join(":");
        let body = format!(">CLIENT:ENV,username=lease\n>CLIENT:ENV,password={password}\n>CLIENT:ENV,tls_digest_sha256_0={hash}\n>CLIENT:ENV,END\n");
        PendingPeer::read(
            &format!(">CLIENT:{kind},0,3"),
            &mut Cursor::new(body),
            |field, value| match field {
                StageCredentialField::LeaseName => value == "lease",
                StageCredentialField::StageSecret => value == "fixture",
            },
        )
        .unwrap()
    }

    fn gate() -> SinglePeerAdmission {
        SinglePeerAdmission::new(
            CERT,
            "10.1.3.8".parse().unwrap(),
            24,
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap()
    }

    #[test]
    fn exact_address_emitted_once_and_renegotiation_denied() {
        let mut output = Vec::new();
        let mut gate = gate();
        assert!(!gate
            .respond(request("CONNECT", "wrong"), &mut output, |_, _| panic!())
            .unwrap());
        output.clear();
        assert!(gate
            .respond(request("CONNECT", "fixture"), &mut output, |_, _| Ok(()))
            .unwrap());
        assert_eq!(
            output,
            b"client-auth 0 3\nifconfig-push 10.1.3.8 255.255.255.0\nEND\n"
        );
        output.clear();
        assert!(!gate
            .respond(request("CONNECT", "fixture"), &mut output, |_, _| panic!())
            .unwrap());
        assert!(!gate
            .respond(request("REAUTH", "fixture"), &mut output, |_, _| panic!())
            .unwrap());
        assert!(output.ends_with(b"client-kill 0\n"));
    }

    #[test]
    fn lost_authority_consumes_only_decision_and_emits_no_peer_config() {
        let mut output = Vec::new();
        let mut gate = gate();
        assert!(!gate
            .respond(request("CONNECT", "fixture"), &mut output, |_, _| Err(
                io::Error::from(io::ErrorKind::PermissionDenied)
            ))
            .unwrap());
        assert!(!gate
            .respond(request("CONNECT", "fixture"), &mut output, |_, _| panic!())
            .unwrap());
        assert!(!String::from_utf8_lossy(&output).contains("ifconfig-push"));
    }
}
