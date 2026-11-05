//! Control boundary for an existing WireGuard tunnel. No peer creation is exposed.
//! Ownership and serialization must be provided by a trusted external authority;
//! wg has no compare-and-delete operation. No process-local lock is sufficient
//! against other administrators or a tunnel service restoring configuration.
use crate::{valid_id, Peer};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    process::{Command, Stdio},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendError {
    Unavailable,
    InvalidResponse,
    OwnershipLost,
    AdmissionUnavailable,
}

/// Observation of runtime configuration only, not a handshake or session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observation {
    pub present: bool,
}

/// Implementations must operate on exactly the named interface, and never log
/// raw output, secrets, or executable arguments. Errors imply unknown state.
pub trait Backend {
    fn contains(&mut self, interface: &str, key: &[u8; 32]) -> Result<Observation, BackendError>;
    fn remove(&mut self, interface: &str, key: &[u8; 32]) -> Result<(), BackendError>;
}

/// A trusted, externally enforced exclusive lease and durable ownership record.
/// `check` must validate interface instance, organization, key, and lease on each
/// call. Implementors must prevent other writers and service reconfiguration for
/// the entire operation. No implementation of this authority ships here.
pub trait Ownership {
    fn check(
        &mut self,
        interface: &str,
        organization: &str,
        key: &[u8; 32],
    ) -> Result<(), BackendError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    AdmissionClosed,
    RevokedObserved,
    Quarantine,
}

pub struct Adapter<B, O> {
    backend: B,
    ownership: O,
    interface: String,
    state: State,
}
impl<B: Backend, O: Ownership> Adapter<B, O> {
    pub fn new(backend: B, ownership: O, interface: &str) -> Result<Self, BackendError> {
        // A deliberately narrow subset of legal WireGuard interface names.
        if !valid_id(interface) || interface.len() > 32 {
            return Err(BackendError::InvalidResponse);
        }
        Ok(Self {
            backend,
            ownership,
            interface: interface.into(),
            state: State::AdmissionClosed,
        })
    }
    pub fn state(&self) -> State {
        self.state
    }
    /// Signed public-key-to-identity binding is unavailable: never opens a port.
    pub fn admit(&mut self, _peer: &Peer) -> Result<(), BackendError> {
        Err(BackendError::AdmissionUnavailable)
    }
    /// Read peer presence only while ownership is current. An observation does
    /// not prove a handshake, a connected session, or policy authorization.
    pub fn observe(&mut self, peer: &Peer) -> Result<Observation, BackendError> {
        let result = (|| {
            self.ownership
                .check(&self.interface, &peer.organization, &peer.public_key)?;
            let observation = self.backend.contains(&self.interface, &peer.public_key)?;
            self.ownership
                .check(&self.interface, &peer.organization, &peer.public_key)?;
            Ok(observation)
        })();
        if result.is_err() {
            self.state = State::Quarantine;
        }
        result
    }
    /// Deletes only a peer covered by an externally enforced ownership lease.
    /// RevokedObserved means runtime absence was observed under that lease, not
    /// that a stored configuration cannot restore it or that traffic is blocked.
    pub fn revoke(&mut self, peer: &Peer) -> State {
        self.state = State::Quarantine;
        let result = (|| {
            self.ownership
                .check(&self.interface, &peer.organization, &peer.public_key)?;
            let before = self.backend.contains(&self.interface, &peer.public_key)?;
            self.ownership
                .check(&self.interface, &peer.organization, &peer.public_key)?;
            if before.present {
                self.backend.remove(&self.interface, &peer.public_key)?;
            }
            self.ownership
                .check(&self.interface, &peer.organization, &peer.public_key)?;
            if self
                .backend
                .contains(&self.interface, &peer.public_key)?
                .present
            {
                return Err(BackendError::InvalidResponse);
            }
            self.ownership
                .check(&self.interface, &peer.organization, &peer.public_key)?;
            Ok(())
        })();
        if result.is_ok() {
            self.state = State::RevokedObserved;
        }
        self.state
    }
}

/// Backend for the official WireGuard `wg` utility on Windows. The caller must
/// supply an absolute path to an authenticated, administrator-protected wg.exe;
/// this module cannot verify its publisher, ACLs, interface ownership, or lease.
/// `show ... peers` exposes only public keys; private-key and dump queries are
/// deliberately absent. No command output or process error text is logged.
pub struct WgCli {
    executable: PathBuf,
}
impl WgCli {
    pub fn new(executable: PathBuf) -> Result<Self, BackendError> {
        if !executable.is_absolute()
            || !executable
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("wg.exe"))
        {
            return Err(BackendError::Unavailable);
        }
        Ok(Self { executable })
    }
    fn run(&self, args: &[&str]) -> Result<Vec<u8>, BackendError> {
        let out = Command::new(&self.executable)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| BackendError::Unavailable)?;
        if !out.status.success() || out.stdout.len() > 65536 {
            return Err(BackendError::Unavailable);
        }
        Ok(out.stdout)
    }
}
fn parse_peers(data: &[u8]) -> Result<BTreeSet<[u8; 32]>, BackendError> {
    let text = std::str::from_utf8(data).map_err(|_| BackendError::InvalidResponse)?;
    let mut result = BTreeSet::new();
    for line in text.lines() {
        if line.is_empty() || result.len() >= 1024 {
            return Err(BackendError::InvalidResponse);
        }
        let bytes = STANDARD
            .decode(line)
            .map_err(|_| BackendError::InvalidResponse)?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| BackendError::InvalidResponse)?;
        if key == [0; 32] || !result.insert(key) {
            return Err(BackendError::InvalidResponse);
        }
    }
    Ok(result)
}
impl Backend for WgCli {
    fn contains(&mut self, interface: &str, key: &[u8; 32]) -> Result<Observation, BackendError> {
        if !valid_id(interface) || interface.len() > 32 {
            return Err(BackendError::InvalidResponse);
        }
        let peers = parse_peers(&self.run(&["show", interface, "peers"])?)?;
        Ok(Observation {
            present: peers.contains(key),
        })
    }
    fn remove(&mut self, interface: &str, key: &[u8; 32]) -> Result<(), BackendError> {
        if !valid_id(interface) || interface.len() > 32 || *key == [0; 32] {
            return Err(BackendError::InvalidResponse);
        }
        let encoded = STANDARD.encode(key);
        self.run(&["set", interface, "peer", &encoded, "remove"])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Prefix;
    use std::{cell::RefCell, net::Ipv4Addr, rc::Rc};

    #[derive(Default)]
    struct MockData {
        present: bool,
        remove_calls: usize,
        read_calls: usize,
        fail_read_at: Option<usize>,
        fail_remove: bool,
        ignore_remove: bool,
    }
    struct MockBackend(Rc<RefCell<MockData>>);
    impl Backend for MockBackend {
        fn contains(&mut self, _: &str, _: &[u8; 32]) -> Result<Observation, BackendError> {
            let mut d = self.0.borrow_mut();
            d.read_calls += 1;
            if d.fail_read_at == Some(d.read_calls) {
                return Err(BackendError::Unavailable);
            }
            Ok(Observation { present: d.present })
        }
        fn remove(&mut self, _: &str, _: &[u8; 32]) -> Result<(), BackendError> {
            let mut d = self.0.borrow_mut();
            d.remove_calls += 1;
            if d.fail_remove {
                return Err(BackendError::Unavailable);
            }
            if !d.ignore_remove {
                d.present = false;
            }
            Ok(())
        }
    }
    struct MockOwnership {
        checks: usize,
        fail_at: Option<usize>,
        organization: &'static str,
        key: [u8; 32],
    }
    impl Ownership for MockOwnership {
        fn check(
            &mut self,
            interface: &str,
            organization: &str,
            key: &[u8; 32],
        ) -> Result<(), BackendError> {
            self.checks += 1;
            if interface != "lab-wg"
                || organization != self.organization
                || key != &self.key
                || self.fail_at == Some(self.checks)
            {
                return Err(BackendError::OwnershipLost);
            }
            Ok(())
        }
    }
    fn peer(org: &str, key: [u8; 32]) -> Peer {
        let route = Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
        Peer::propose(org, key, vec![route], org, &[route]).unwrap()
    }
    fn setup(
        data: Rc<RefCell<MockData>>,
        fail_at: Option<usize>,
    ) -> Adapter<MockBackend, MockOwnership> {
        Adapter::new(
            MockBackend(data),
            MockOwnership {
                checks: 0,
                fail_at,
                organization: "org-a",
                key: [1; 32],
            },
            "lab-wg",
        )
        .unwrap()
    }
    #[test]
    fn removal_readback_and_idempotence() {
        let data = Rc::new(RefCell::new(MockData {
            present: true,
            ..Default::default()
        }));
        let mut adapter = setup(data.clone(), None);
        let peer = peer("org-a", [1; 32]);
        assert_eq!(
            adapter.admit(&peer),
            Err(BackendError::AdmissionUnavailable)
        );
        assert_eq!(adapter.observe(&peer), Ok(Observation { present: true }));
        assert_eq!(adapter.revoke(&peer), State::RevokedObserved);
        assert!(!data.borrow().present);
        assert_eq!(adapter.revoke(&peer), State::RevokedObserved);
        assert_eq!(data.borrow().remove_calls, 1);
    }
    #[test]
    fn wrong_scope_or_lost_lease_never_deletes() {
        for (org, key, failure) in [
            ("org-b", [1; 32], None),
            ("org-a", [2; 32], None),
            ("org-a", [1; 32], Some(2)),
        ] {
            let data = Rc::new(RefCell::new(MockData {
                present: true,
                ..Default::default()
            }));
            let mut adapter = setup(data.clone(), failure);
            assert_eq!(adapter.revoke(&peer(org, key)), State::Quarantine);
            assert_eq!(data.borrow().remove_calls, 0);
            assert_eq!(
                adapter.admit(&peer(org, key)),
                Err(BackendError::AdmissionUnavailable)
            );
            assert_eq!(adapter.state(), State::Quarantine);
        }
    }
    #[test]
    fn failed_or_unverifiable_removal_stays_quarantined() {
        for case in 0..5 {
            let mut d = MockData {
                present: true,
                ..Default::default()
            };
            match case {
                0 => d.fail_read_at = Some(1),
                1 => d.fail_remove = true,
                2 => d.fail_read_at = Some(2),
                3 => d.ignore_remove = true,
                _ => {}
            }
            let data = Rc::new(RefCell::new(d));
            let mut adapter = setup(data, if case == 4 { Some(4) } else { None });
            assert_eq!(adapter.revoke(&peer("org-a", [1; 32])), State::Quarantine);
        }
    }
    #[test]
    fn parser_rejects_partial_or_ambiguous_output() {
        let encoded = STANDARD.encode([1; 32]);
        assert!(parse_peers(b"").unwrap().is_empty());
        assert!(parse_peers(format!("{encoded}\n").as_bytes())
            .unwrap()
            .contains(&[1; 32]));
        assert!(parse_peers(format!("{encoded}\n{encoded}\n").as_bytes()).is_err());
        assert!(parse_peers(b"invalid\n").is_err());
        assert!(parse_peers(format!("{}\n", STANDARD.encode([0; 32])).as_bytes()).is_err());
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    #[test]
    fn cli_rejects_relative_and_wrong_executable() {
        assert!(WgCli::new(PathBuf::from("wg.exe")).is_err());
        assert!(WgCli::new(std::env::current_dir().unwrap().join("other.exe")).is_err());
    }
}
