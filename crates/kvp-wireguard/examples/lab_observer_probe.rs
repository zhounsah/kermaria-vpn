//! LAB_ONLY native probe: a test lease, never production ownership evidence.
#[cfg(target_os = "linux")]
fn main() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use kvp_wireguard::{
        backend::{BackendError, Ownership},
        linux_observer::{LinuxObserver, State},
    };
    use std::{io::Read, path::PathBuf};
    struct LabLease([u8; 32]);
    impl Ownership for LabLease {
        fn check(
            &mut self,
            interface: &str,
            organization: &str,
            key: &[u8; 32],
        ) -> Result<(), BackendError> {
            if interface == "kvpwa" && organization == "lab-org" && key == &self.0 {
                Ok(())
            } else {
                Err(BackendError::OwnershipLost)
            }
        }
    }
    fn run() -> Result<(), ()> {
        if std::env::var("KVP_WG_NATIVE_LAB_ONLY").as_deref() != Ok("LAB_ONLY") {
            return Err(());
        }
        let binary = PathBuf::from(std::env::var_os("KVP_WG_LAB_BINARY").ok_or(())?);
        let expected = "8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4";
        let mut hash = [0u8; 32];
        for (i, byte) in hash.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&expected[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
        }
        let mut input = Vec::new();
        std::io::stdin()
            .take(46)
            .read_to_end(&mut input)
            .map_err(|_| ())?;
        let text = std::str::from_utf8(&input)
            .map_err(|_| ())?
            .trim_end_matches('\n');
        let key: [u8; 32] = STANDARD
            .decode(text)
            .map_err(|_| ())?
            .try_into()
            .map_err(|_| ())?;
        let mut observer = LinuxObserver::new(&binary, &hash, LabLease(key)).map_err(|_| ())?;
        if observer.observe("lab-org", "kvpwa", &key) != State::Present {
            return Err(());
        }
        println!("observer=present");
        Ok(())
    }
    if run().is_err() {
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
