//! LAB_ONLY opt-in interoperability check against the exact Ubuntu package.
//! No interfaces, peers, secrets, services or tunnels are created.
#![cfg(target_os = "linux")]
use kvp_wireguard::observation::{observe, HandshakeSource, ObserveError};
use ring::digest::{digest, SHA256};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const EXPECTED_SHA256: &str = "8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4";
const ABSENT_INTERFACE: &str = "kvpabsent12";

fn run(path: &Path, args: &[&str]) -> Output {
    // timeout bounds the test process; wg is verified before its execution.
    // stderr and returned data are never printed or embedded in assertions.
    Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", "5s"])
        .arg(path)
        .args(args)
        .env_clear()
        .output()
        .expect("process unavailable")
}
fn assert_lab_namespace() {
    let here = std::fs::read_link("/proc/self/ns/net").expect("network namespace unavailable");
    let init = std::fs::read_link("/proc/1/ns/net").expect("baseline namespace unavailable");
    assert_ne!(here, init, "network namespace must differ from PID 1");
    for family in ["-4", "-6"] {
        let output = run(
            Path::new("/usr/sbin/ip"),
            &[family, "route", "show", "table", "all"],
        );
        assert!(
            output.status.success() && output.stdout.is_empty(),
            "namespace must have no routes"
        );
    }
    let output = run(
        Path::new("/usr/sbin/ip"),
        &["link", "show", "dev", ABSENT_INTERFACE],
    );
    assert!(
        output.status.code() == Some(1),
        "test interface must not exist"
    );
}
fn verified_wg() -> PathBuf {
    assert_eq!(std::env::var("KVP_WG_INTEROP_LAB_ONLY").as_deref(), Ok("1"));
    let path = PathBuf::from(std::env::var_os("KVP_WG_INTEROP_BIN").expect("missing binary path"));
    assert!(path.is_absolute() && path.canonicalize().is_ok_and(|resolved| resolved == path));
    // Fail if any ancestor is replaceable by an unprivileged user. A root-owned
    // sticky directory such as /tmp is accepted; root remains in the TCB.
    for ancestor in path.ancestors() {
        let md = std::fs::symlink_metadata(ancestor).expect("metadata unavailable");
        assert!(
            !md.file_type().is_symlink() && md.uid() == 0,
            "untrusted binary path"
        );
        let mode = md.mode();
        assert!(
            mode & 0o022 == 0 || (md.is_dir() && mode & 0o1000 != 0),
            "writable binary path"
        );
    }
    assert!(std::fs::metadata(&path).expect("binary unavailable").len() <= 2_000_000);
    let bytes = std::fs::read(&path).expect("binary unavailable");
    assert!(bytes.len() <= 2_000_000);
    let hash = digest(&SHA256, &bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(hash, EXPECTED_SHA256, "unexpected binary");
    path
}
struct RealReadOnly {
    binary: PathBuf,
}
impl HandshakeSource for RealReadOnly {
    fn latest_handshakes(&mut self, interface: &str) -> Result<Vec<u8>, ObserveError> {
        // Bound this test source to the single known-absent interface.
        if interface != ABSENT_INTERFACE {
            return Err(ObserveError::InvalidInterface);
        }
        let output = run(
            &self.binary,
            &["show", ABSENT_INTERFACE, "latest-handshakes"],
        );
        if !output.status.success() {
            return Err(ObserveError::Unavailable);
        }
        Ok(output.stdout)
    }
}

#[test]
#[ignore = "LAB_ONLY: verified Ubuntu wg binary and isolated route-free netns required"]
fn real_ubuntu_wg_version_and_nonexistent_interface_fail_closed() {
    assert_eq!(std::env::var("KVP_WG_INTEROP_LAB_ONLY").as_deref(), Ok("1"));
    assert_lab_namespace();
    let binary = verified_wg();
    let version = run(&binary, &["--version"]);
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        b"wireguard-tools v1.0.20250521 - https://git.zx2c4.com/wireguard-tools/\n"
    );
    let direct = run(&binary, &["show", ABSENT_INTERFACE, "latest-handshakes"]);
    assert!(direct.status.code() == Some(1) && direct.stdout.is_empty());
    let mut source = RealReadOnly { binary };
    assert_eq!(
        observe(&mut source, ABSENT_INTERFACE),
        Err(ObserveError::Unavailable)
    );
}
