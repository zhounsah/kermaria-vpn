#![cfg(windows)]
use kvp_openvpn::windows_preflight::{prepare, LaunchBlocker, PreflightConfig, HOLD_CONFIG};
use std::fs::OpenOptions;
use std::io;
use std::net::{Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);
// Vecteur SHA-256 public standard "abc" ; fichier inerte, jamais exécuté.
const ABC_SHA256: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];
struct Fixture {
    directory: PathBuf,
    executable: PathBuf,
    configuration: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "preflight-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        std::fs::create_dir_all(&directory).unwrap();
        let executable = directory.join("inert.exe");
        let configuration = directory.join("hold.ovpn");
        std::fs::write(&executable, b"abc").unwrap();
        std::fs::write(&configuration, HOLD_CONFIG).unwrap();
        Self {
            directory,
            executable,
            configuration,
        }
    }
    fn config(&self) -> PreflightConfig<'_> {
        PreflightConfig {
            lab_only: "LAB_ONLY",
            executable: &self.executable,
            executable_sha256: ABC_SHA256,
            configuration: &self.configuration,
            timeout: Duration::from_secs(3),
        }
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_file(&self.executable).unwrap();
        std::fs::remove_file(&self.configuration).unwrap();
        std::fs::remove_dir(&self.directory).unwrap();
    }
}

#[test]
fn native_reservations_pin_files_but_cannot_authorize_launch() {
    let f = Fixture::new();
    let gate = prepare(&f.config()).unwrap();
    assert_eq!(gate.image_observation(), None);
    assert_eq!(
        gate.blockers(),
        [
            LaunchBlocker::ExecutableAndDependencyTrustUnavailable,
            LaunchBlocker::AuthenticatedManagementUnavailable,
            LaunchBlocker::AtomicContainedLaunchUnqualified,
        ]
    );
    let port = gate.reserved_port().unwrap();
    for path in [&f.executable, &f.configuration] {
        assert!(OpenOptions::new().write(true).open(path).is_err());
        assert!(std::fs::remove_file(path).is_err());
        assert!(std::fs::rename(path, path.with_extension("moved")).is_err());
        // Le lecteur peut rester ouvert ; sa présence n'autorise aucun lancement.
        assert!(OpenOptions::new().read(true).open(path).is_ok());
    }
    assert_eq!(
        gate.supervise().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert!(TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, port).into(),
        Duration::from_millis(100)
    )
    .is_err());
    for path in [&f.executable, &f.configuration] {
        assert!(OpenOptions::new().write(true).open(path).is_ok());
    }
}

#[test]
fn native_ancestors_cannot_be_renamed_until_gate_is_dropped() {
    let f = Fixture::new();
    let moved = f.directory.with_extension("moved");
    let gate = prepare(&f.config()).unwrap();
    assert!(std::fs::rename(&f.directory, &moved).is_err());
    // Les écritures ordinaires dans le parent restent autorisées.
    let unrelated = f.directory.join("unrelated.txt");
    std::fs::write(&unrelated, b"LAB_ONLY unrelated").unwrap();
    std::fs::remove_file(&unrelated).unwrap();
    drop(gate);
    std::fs::rename(&f.directory, &moved).unwrap();
    std::fs::rename(&moved, &f.directory).unwrap();
}

#[test]
fn native_existing_delete_handle_on_parent_prevents_pinning() {
    use std::os::windows::fs::OpenOptionsExt;
    let f = Fixture::new();
    let directory = OpenOptions::new()
        .access_mode(0x0001_0000) // DELETE
        .share_mode(7)
        .custom_flags(0x0200_0000)
        .open(&f.directory)
        .unwrap();
    assert!(prepare(&f.config()).is_err());
    drop(directory);
    assert!(prepare(&f.config()).is_ok());
}

#[test]
fn rejects_win32_aliases_and_normalized_dot_spelling() {
    let f = Fixture::new();
    for suffix in [
        ".\\inert.exe",
        "inert.exe.",
        "inert.exe ",
        "NUL.exe",
        "COM1.exe",
        "LPT².exe",
    ] {
        // join ne supprime pas le composant '.' dans l'orthographe fournie.
        let path = f.directory.join(suffix);
        let mut config = f.config();
        config.executable = &path;
        assert!(prepare(&config).is_err());
    }
}

#[test]
fn community_diagnostic_rejects_inert_image_and_missing_opt_in() {
    use kvp_openvpn::windows_preflight::{prepare_community_held, CommunityPreflightConfig};
    let f = Fixture::new();
    let image = f.directory.join("openvpn.exe");
    std::fs::write(&image, b"abc").unwrap();
    let mut config = CommunityPreflightConfig {
        lab_only: "LAB_ONLY",
        executable: &image,
        executable_sha256: ABC_SHA256,
        timeout: Duration::from_secs(3),
    };
    // Bon pin de la fixture, mais ce n'est pas une image PE : jamais lancée.
    assert_eq!(
        prepare_community_held(&config).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    config.lab_only = "";
    assert_eq!(
        prepare_community_held(&config).err().unwrap().kind(),
        io::ErrorKind::InvalidInput
    );
    config.lab_only = "LAB_ONLY";
    config.executable_sha256[0] ^= 1;
    assert_eq!(
        prepare_community_held(&config).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    config.timeout = Duration::from_nanos(1);
    assert_eq!(
        prepare_community_held(&config).err().unwrap().kind(),
        io::ErrorKind::TimedOut
    );
    // Tous les échecs ont libéré feuille et ancêtres.
    OpenOptions::new().write(true).open(&image).unwrap();
    std::fs::remove_file(&image).unwrap();
}

#[test]
fn rejects_bad_hash_and_configuration_without_leaking_locks() {
    let f = Fixture::new();
    let mut config = f.config();
    config.executable_sha256[0] ^= 1;
    assert_eq!(
        prepare(&config).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    for suffix in [
        "remote 127.0.0.1 9\n",
        "config other.ovpn\n",
        "plugin unknown.dll\n",
        "up script\n",
        "management 0.0.0.0 9\n",
        "hold release\n",
        "\0",
        "\r\n",
    ] {
        std::fs::write(&f.configuration, format!("{HOLD_CONFIG}{suffix}")).unwrap();
        assert_eq!(
            prepare(&f.config()).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(OpenOptions::new().write(true).open(&f.executable).is_ok());
    }
}

#[test]
fn rejects_missing_opt_in_invalid_deadlines_paths_and_oversize() {
    let f = Fixture::new();
    for value in ["", "PRODUCTION", "lab_only"] {
        let mut config = f.config();
        config.lab_only = value;
        assert_eq!(
            prepare(&config).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for timeout in [Duration::ZERO, Duration::from_secs(11)] {
        let mut config = f.config();
        config.timeout = timeout;
        assert_eq!(
            prepare(&config).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for path in [
        PathBuf::from("relative.exe"),
        f.directory.join("..\\inert.exe"),
        f.executable.with_extension("exe:stream"),
        PathBuf::from("\\\\localhost\\C$\\inert.exe"),
    ] {
        let mut config = f.config();
        config.executable = &path;
        assert!(prepare(&config).is_err());
    }
    std::fs::write(&f.configuration, [b'x'; 1025]).unwrap();
    assert_eq!(
        prepare(&f.config()).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    // Fichier sparse/étendu : refus par taille avant lecture/allocation de 128 MiB.
    OpenOptions::new()
        .write(true)
        .open(&f.executable)
        .unwrap()
        .set_len(128 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        prepare(&f.config()).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn drop_and_unwind_release_all_reservations() {
    let f = Fixture::new();
    let gate = prepare(&f.config()).unwrap();
    let port = gate.reserved_port().unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _gate = gate;
        panic!("intentional LAB_ONLY unwind");
    }));
    assert!(result.is_err());
    assert!(TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, port).into(),
        Duration::from_millis(100)
    )
    .is_err());
    assert!(OpenOptions::new()
        .write(true)
        .open(&f.configuration)
        .is_ok());
}

#[test]
fn existing_writer_missing_file_and_expired_budget_fail_closed() {
    let f = Fixture::new();
    let writer = OpenOptions::new().write(true).open(&f.executable).unwrap();
    assert!(prepare(&f.config()).is_err());
    drop(writer);
    let mut config = f.config();
    config.timeout = Duration::from_nanos(1);
    assert_eq!(
        prepare(&config).err().unwrap().kind(),
        io::ErrorKind::TimedOut
    );
    let missing = f.directory.join("missing.exe");
    config = f.config();
    config.executable = &missing;
    assert_eq!(
        prepare(&config).err().unwrap().kind(),
        io::ErrorKind::NotFound
    );
    // Les refus n'ont conservé aucun verrou ni lancé le fichier inerte.
    assert!(OpenOptions::new().write(true).open(&f.executable).is_ok());
}
