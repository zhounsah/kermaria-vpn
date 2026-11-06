//! Read-only Windows peer observation. No ownership authority ships here.
use crate::{
    backend::Ownership,
    observation::{self, HandshakeSource, ObserveError, WgHandshakeSource},
    valid_id,
};
use std::path::{Path, PathBuf};

/// Authority supplied by the caller, not inferred from a filename or wg output.
/// It must authenticate the intended official executable and keep the executable,
/// all path components and dependencies protected from substitution for the
/// entire operation; it must reject unavailable or uncertain evidence. A check
/// before and after a process alone cannot prevent a replacement race.
pub trait ExecutableAuthority {
    fn check(&mut self, executable: &Path) -> Result<(), ObserveError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// The public key appeared in the read-only output while both leases held.
    /// This is not Connected, admission, identity authentication or revocation.
    Present,
    Quarantine,
}

struct Observer<S, O, E> {
    source: S,
    ownership: O,
    executable_authority: E,
    executable: PathBuf,
    quarantined: bool,
}

impl<S: HandshakeSource, O: Ownership, E: ExecutableAuthority> Observer<S, O, E> {
    fn observe(&mut self, organization: &str, interface: &str, key: &[u8; 32]) -> State {
        if self.quarantined {
            return State::Quarantine;
        }
        self.quarantined = true;
        if !valid_id(organization)
            || !observation::valid_interface(interface)
            || *key == [0; 32]
            || self.ownership.check(interface, organization, key).is_err()
            || self.executable_authority.check(&self.executable).is_err()
        {
            return State::Quarantine;
        }
        let read = observation::observe(&mut self.source, interface);
        // Check both authorities even after a failed read; neither can turn a
        // failed or incomplete observation into a positive result.
        let binary_ok = self.executable_authority.check(&self.executable).is_ok();
        let owner_ok = self.ownership.check(interface, organization, key).is_ok();
        if binary_ok
            && owner_ok
            && read.is_ok_and(|snapshot| snapshot.peers.iter().any(|p| &p.public_key == key))
        {
            self.quarantined = false;
            State::Present
        } else {
            State::Quarantine
        }
    }
}

/// Uses the official Windows wg CLI's read-only latest-handshakes query. Both
/// authorities are mandatory external trust boundaries and must hold throughout
/// the operation. No built-in implementation asserts real interface ownership
/// or trusted executable provenance. Quarantine persists for this instance.
pub struct WindowsObserver<O, E>(Observer<WgHandshakeSource, O, E>);

impl<O: Ownership, E: ExecutableAuthority> WindowsObserver<O, E> {
    /// Only an absolute path named wg.exe is accepted. The supplied authority
    /// must also establish provenance, path integrity and safe execution.
    pub fn new(
        executable: PathBuf,
        ownership: O,
        executable_authority: E,
    ) -> Result<Self, ObserveError> {
        let source = WgHandshakeSource::new(executable.clone())?;
        Ok(Self(Observer {
            source,
            ownership,
            executable_authority,
            executable,
            quarantined: false,
        }))
    }

    pub fn observe(&mut self, organization: &str, interface: &str, key: &[u8; 32]) -> State {
        self.0.observe(organization, interface, key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendError;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct Trace {
        owner: usize,
        executable: usize,
        reads: usize,
        owner_fail: Option<usize>,
        executable_fail: Option<usize>,
    }
    struct Owner(Rc<RefCell<Trace>>);
    impl Ownership for Owner {
        fn check(
            &mut self,
            interface: &str,
            organization: &str,
            key: &[u8; 32],
        ) -> Result<(), BackendError> {
            let mut t = self.0.borrow_mut();
            t.owner += 1;
            if interface != "lab-wg"
                || organization != "org-a"
                || *key != [1; 32]
                || t.owner_fail == Some(t.owner)
            {
                Err(BackendError::OwnershipLost)
            } else {
                Ok(())
            }
        }
    }
    struct Binary(Rc<RefCell<Trace>>);
    impl ExecutableAuthority for Binary {
        fn check(&mut self, _: &Path) -> Result<(), ObserveError> {
            let mut t = self.0.borrow_mut();
            t.executable += 1;
            if t.executable_fail == Some(t.executable) {
                Err(ObserveError::Unavailable)
            } else {
                Ok(())
            }
        }
    }
    struct Fake(Rc<RefCell<Trace>>, Result<Vec<u8>, ObserveError>);
    impl HandshakeSource for Fake {
        fn latest_handshakes(&mut self, _: &str) -> Result<Vec<u8>, ObserveError> {
            self.0.borrow_mut().reads += 1;
            self.1.clone()
        }
    }
    fn fixture(
        result: Result<Vec<u8>, ObserveError>,
        owner_fail: Option<usize>,
        binary_fail: Option<usize>,
    ) -> (Observer<Fake, Owner, Binary>, Rc<RefCell<Trace>>) {
        let trace = Rc::new(RefCell::new(Trace {
            owner_fail,
            executable_fail: binary_fail,
            ..Default::default()
        }));
        let observer = Observer {
            source: Fake(trace.clone(), result),
            ownership: Owner(trace.clone()),
            executable_authority: Binary(trace.clone()),
            executable: PathBuf::from("lab-fake-wg.exe"),
            quarantined: false,
        };
        (observer, trace)
    }
    fn present() -> Vec<u8> {
        format!("{}\t1\n", STANDARD.encode([1; 32])).into_bytes()
    }

    #[test]
    fn ownership_and_binary_are_checked_before_and_after() {
        let (mut o, trace) = fixture(Ok(present()), None, None);
        assert_eq!(o.observe("org-a", "lab-wg", &[1; 32]), State::Present);
        let t = trace.borrow();
        assert_eq!((t.owner, t.executable, t.reads), (2, 2, 1));
    }
    #[test]
    fn errors_absence_or_lost_authority_quarantine_and_stay_closed() {
        for (data, owner, binary) in [
            (Ok(present()), Some(1), None),
            (Ok(present()), Some(2), None),
            (Ok(present()), None, Some(1)),
            (Ok(present()), None, Some(2)),
            (Ok(Vec::new()), None, None),
            (Ok(b"invalid\n".to_vec()), None, None),
            (Err(ObserveError::Unavailable), None, None),
        ] {
            let (mut o, trace) = fixture(data, owner, binary);
            assert_eq!(o.observe("org-a", "lab-wg", &[1; 32]), State::Quarantine);
            let reads = trace.borrow().reads;
            assert_eq!(o.observe("org-a", "lab-wg", &[1; 32]), State::Quarantine);
            assert_eq!(trace.borrow().reads, reads);
        }
    }
    #[test]
    fn invalid_scope_and_interface_never_spawn() {
        for (org, interface, key) in [
            ("", "lab-wg", [1; 32]),
            ("org-b", "lab-wg", [1; 32]),
            ("org-a", "all", [1; 32]),
            ("org-a", "lab-wg", [0; 32]),
        ] {
            let (mut o, trace) = fixture(Ok(present()), None, None);
            assert_eq!(o.observe(org, interface, &key), State::Quarantine);
            assert_eq!(trace.borrow().reads, 0);
        }
    }
    #[test]
    fn production_constructor_rejects_untrusted_path_shape() {
        let t = Rc::new(RefCell::new(Trace::default()));
        assert!(
            WindowsObserver::new(PathBuf::from("wg.exe"), Owner(t.clone()), Binary(t)).is_err()
        );
    }

    #[test]
    fn actual_source_fails_closed_when_executable_is_missing() {
        let temp = tempfile::tempdir().unwrap();
        let trace = Rc::new(RefCell::new(Trace::default()));
        let mut observer = WindowsObserver::new(
            temp.path().join("wg.exe"),
            Owner(trace.clone()),
            Binary(trace.clone()),
        )
        .unwrap();
        assert_eq!(
            observer.observe("org-a", "lab-wg", &[1; 32]),
            State::Quarantine
        );
        let t = trace.borrow();
        assert_eq!((t.owner, t.executable), (2, 2));
    }

    // LAB_ONLY fake Windows process, not wg.exe and no WireGuard interaction.
    #[cfg(windows)]
    #[test]
    fn fake_windows_process_output_and_failures() {
        struct Process(&'static str);
        impl HandshakeSource for Process {
            fn latest_handshakes(&mut self, _: &str) -> Result<Vec<u8>, ObserveError> {
                let mut command = std::process::Command::new(
                    std::env::var_os("COMSPEC").ok_or(ObserveError::Unavailable)?,
                );
                command.args(["/d", "/c", self.0]);
                crate::process::run(&mut command).map_err(|_| ObserveError::Unavailable)
            }
        }
        for (line, expected) in [
            (
                "echo AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\t1",
                State::Present,
            ),
            ("echo broken", State::Quarantine),
            ("exit /b 3", State::Quarantine),
        ] {
            let t = Rc::new(RefCell::new(Trace::default()));
            let mut o = Observer {
                source: Process(line),
                ownership: Owner(t.clone()),
                executable_authority: Binary(t),
                executable: PathBuf::from("fake-only"),
                quarantined: false,
            };
            assert_eq!(o.observe("org-a", "lab-wg", &[1; 32]), expected);
        }
    }
}
