//! Test opt-in LAB_ONLY : aucun profil, secret, CA, TUN ou connexion VPN.
#![cfg(target_os = "linux")]
use std::{
    fs,
    io::{self, BufRead, BufReader, Read},
    os::{
        fd::AsRawFd,
        unix::{
            fs::DirBuilderExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

// SHA-256 du certificat public server.crt d'exemple fourni par l'archive
// OpenVPN 2.7.8 vérifiée. Aucun serveur ni fichier de certificat n'est utilisé.
const LAB_PUBLIC_SAMPLE_FINGERPRINT: &str = "18:0A:6D:FA:3D:5C:B5:D4:8F:FF:2C:7F:45:53:14:FD:71:99:D8:0C:EE:07:68:0D:4A:00:EE:95:D9:59:C9:1B";
const QUALIFIED_BINARY_SHA256: &str =
    "41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b";

fn preflight() -> String {
    assert_eq!(
        std::env::var("KVP_OPENVPN_REAL_VERSION").as_deref(),
        Ok("LAB_ONLY")
    );
    let host_ns = std::env::var("KVP_LAB_HOST_NETNS").expect("namespace hôte requis");
    assert!(host_ns.starts_with("net:[") && host_ns.ends_with(']'));
    assert_ne!(
        fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_string_lossy(),
        host_ns
    );
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    let mut lo = false;
    for line in interfaces.lines().skip(2) {
        assert_eq!(line.split_once(':').unwrap().0.trim(), "lo");
        lo = true;
    }
    assert!(lo);
    let routes = fs::read_to_string("/proc/net/route").unwrap();
    assert!(routes.lines().next().is_some());
    assert_eq!(
        routes
            .lines()
            .skip(1)
            .filter(|s| !s.trim().is_empty())
            .count(),
        0
    );
    for line in fs::read_to_string("/proc/net/ipv6_route")
        .unwrap()
        .lines()
        .filter(|s| !s.trim().is_empty())
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 10);
        assert_eq!(fields[9], "lo");
        let flags = u32::from_str_radix(fields[8], 16).unwrap();
        assert!(
            flags & 0x200 != 0
                || (fields[0] == "00000000000000000000000000000001" && fields[1] == "80")
        );
    }
    assert!(!Path::new("/dev/net/tun").exists(), "TUN interdit");
    let binary = std::env::var("KVP_OPENVPN_BINARY").expect("binaire requis");
    assert!(Path::new(&binary).is_absolute());
    assert_eq!(
        std::env::var("KVP_OPENVPN_BINARY_SHA256").as_deref(),
        Ok(QUALIFIED_BINARY_SHA256)
    );
    let digest = Command::new("/usr/bin/sha256sum")
        .arg("--")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(digest.status.success());
    assert_eq!(
        std::str::from_utf8(&digest.stdout)
            .unwrap()
            .split_whitespace()
            .next(),
        Some(QUALIFIED_BINARY_SHA256)
    );
    binary
}

struct LabDir(PathBuf);
impl Drop for LabDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("management.sock"));
        let _ = fs::remove_dir(&self.0);
    }
}
struct Backend(Child);
impl Drop for Backend {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[repr(C)]
struct PeerCredentials {
    pid: i32,
    uid: u32,
    gid: u32,
}
unsafe extern "C" {
    fn getsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *mut std::ffi::c_void,
        size: *mut u32,
    ) -> i32;
    fn geteuid() -> u32;
}
fn assert_child_peer(stream: &UnixStream, child: &Child) {
    let mut cred = PeerCredentials {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<PeerCredentials>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            (&mut cred as *mut PeerCredentials).cast(),
            &mut size,
        )
    };
    assert_eq!(rc, 0, "SO_PEERCRED indisponible");
    assert_eq!(size as usize, std::mem::size_of::<PeerCredentials>());
    assert_eq!(
        cred.pid as u32,
        child.id(),
        "processus management inattendu"
    );
    assert_eq!(cred.uid, unsafe { geteuid() }, "UID management inattendu");
}

#[test]
#[ignore = "LAB_ONLY : binaire Community qualifié et namespace isolé requis"]
fn real_management_version_in_hold() {
    let binary = preflight();
    let path = std::env::temp_dir().join(format!("kvp-openvpn-hold-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .expect("répertoire exclusif");
    let dir = LabDir(path);
    let socket = dir.0.join("management.sock");
    let listener = UnixListener::bind(&socket).expect("socket Unix");
    listener.set_nonblocking(true).unwrap();
    let child = Command::new(binary)
        .args([
            "--dev",
            "null",
            "--tls-client",
            "--peer-fingerprint",
            LAB_PUBLIC_SAMPLE_FINGERPRINT,
            "--pull",
            "--auth-user-pass",
            "--bind",
            "--route-noexec",
            "--ifconfig-noexec",
            "--management",
        ])
        .arg(&socket)
        .args([
            "unix",
            "--management-client",
            "--management-hold",
            "--management-query-passwords",
            "--verb",
            "1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("démarrage OpenVPN");
    let mut child = Backend(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = child.0.try_wait().unwrap() {
                    let mut out = String::new();
                    if let Some(stream) = child.0.stdout.take() {
                        let _ = stream.take(4096).read_to_string(&mut out);
                    }
                    panic!("OpenVPN arrêté avant management : {status} : {out}");
                }
                if Instant::now() >= deadline {
                    let _ = child.0.kill();
                    let _ = child.0.wait();
                    let mut out = String::new();
                    if let Some(stream) = child.0.stdout.take() {
                        let _ = stream.take(4096).read_to_string(&mut out);
                    }
                    let mut err = String::new();
                    if let Some(stream) = child.0.stderr.take() {
                        let _ = stream.take(4096).read_to_string(&mut err);
                    }
                    panic!("délai management expiré : {out} {err}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept management : {e}"),
        }
    };
    assert_child_peer(&stream, &child.0);
    println!("LAB_ONLY : PID et UID du pair Unix vérifiés");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut output = stream.try_clone().unwrap();
    let mut input = BufReader::new(stream);
    let mut held = false;
    for _ in 0..8 {
        let mut line = Vec::new();
        let n = Read::take(&mut input, 1025)
            .read_until(b'\n', &mut line)
            .expect("lecture hold");
        assert!(n > 0 && n <= 1024 && line.last() == Some(&b'\n'));
        if line.starts_with(b">HOLD:") {
            held = true;
            break;
        }
        assert!(
            line.starts_with(b">INFO:"),
            "événement inattendu avant hold"
        );
    }
    assert!(held, "hold non observé");
    let version =
        kvp_openvpn::version_probe::query(&mut input, &mut output).expect("management version");
    assert!(version.description.starts_with("OpenVPN 2.7.8 "));
    assert!(version.management_version > 0);
    println!(
        "LAB_ONLY : HOLD observé ; {} ; management={}",
        version.description, version.management_version
    );
    // Aucune commande hold release ; la fermeture du canal provoque SIGTERM.
    drop(input);
    drop(output);
    drop(listener);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            println!("LAB_ONLY : arrêt observé après fermeture du canal : {status}");
            break;
        }
        assert!(Instant::now() < deadline, "arrêt non confirmé");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut log = String::new();
    if let Some(stream) = child.0.stdout.take() {
        stream.take(8193).read_to_string(&mut log).unwrap();
    }
    assert!(log.len() <= 8192, "journal stdout tronqué");
    assert!(!log.contains("Initialization Sequence Completed"));
    assert!(!log.contains("CONNECTED"));
    let mut errors = String::new();
    if let Some(stream) = child.0.stderr.take() {
        stream.take(8193).read_to_string(&mut errors).unwrap();
    }
    assert!(errors.len() <= 8192, "journal stderr tronqué");
    assert!(!errors.contains("Initialization Sequence Completed"));
    assert!(!errors.contains("CONNECTED"));
    println!("LAB_ONLY : aucune initialisation VPN ni état CONNECTED dans les sorties observées");
    fs::remove_file(&socket).expect("suppression de la socket LAB");
    fs::remove_dir(&dir.0).expect("suppression du répertoire LAB");
    assert!(!dir.0.exists(), "nettoyage LAB non confirmé");
    println!("LAB_ONLY : socket et répertoire supprimés");
}
