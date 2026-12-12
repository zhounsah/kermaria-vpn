//! One Community peer per broker stage. The controller must authenticate and own
//! the management channel. The caller still owns interface admission and teardown.
use crate::client_auth::PendingPeer;
use std::{
    io::{self, Write},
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
