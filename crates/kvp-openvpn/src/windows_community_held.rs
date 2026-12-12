//! Supervision native Community HOLD, exclusivement banc DEV LAB_ONLY.
//! L'entrée HOLD reste passive ; l'extension `tunnel` exige un grant LAB séparé.
use crate::windows_community_management::{authenticate_held, line, prompt};
#[cfg(test)]
use crate::windows_community_management::held;
use crate::windows_community_password::Password;
use crate::windows_community_process::{self as native, Process};

#[path = "windows_community_tunnel.rs"]
pub mod tunnel;

use crate::windows_image::{check_deadline, PinnedFile};
use crate::windows_preflight::{prepare_community_held, CommunityPreflightConfig};
use crate::windows_tcp_observation::observe_peer;
use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

const IMAGE: &str = r"C:\Program Files\OpenVPN\bin\openvpn.exe";
const IMAGE_HASH: &str = "02d1f147e58de4e12735d9d4614a40d69a87a4874928b962aa235264fa364ea1";
// Payload du MSI Community 2.7.8-I002 dÃƒÂ©jÃƒÂ  qualifiÃƒÂ© sur la VM DEV. Pins publics
// de banc, pas autoritÃƒÂ© produit ni mÃƒÂ©canisme de mise ÃƒÂ  jour indÃƒÂ©pendant.
const LIBRARIES: &[(&str, &str)] = &[
    (
        "libcrypto-3-x64.dll",
        "1bbececb5ccb120a2003d105ace388fec5ffa174dd8268ba51a6d4f29d41a94f",
    ),
    (
        "libssl-3-x64.dll",
        "434801bbecc42f2b861c9da535baacb8d8720d3f463f92129a1667edda8aad9c",
    ),
    (
        "libpkcs11-helper-1.dll",
        "6636876cf2682a45b411d516bf592f40c3c811fe1f415fbe17ef363da6a63e35",
    ),
    (
        "vcruntime140.dll",
        "c51c64dfb7c445ecf0001f69c27e13299ddcfba0780efa72b866a7487b7491c7",
    ),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Observe,
    Deadline,
    WrongPassword,
    /// BarriÃƒÂ¨re observable permettant au banc de tuer le propriÃƒÂ©taire du Job.
    OwnerWait,
    BackendExit,
}

fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected Community management frame",
    )
}
fn digest(text: &str) -> io::Result<[u8; 32]> {
    if text.len() != 64 {
        return Err(invalid());
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(bytes)
}

fn pin_dependencies(directory: &Path, deadline: Instant) -> io::Result<Vec<PinnedFile>> {
    let pins = [
        digest(LIBRARIES[0].1)?,
        digest(LIBRARIES[1].1)?,
        digest(LIBRARIES[2].1)?,
        digest(LIBRARIES[3].1)?,
    ];
    crate::windows_community_package::pin_dependencies(directory, pins, deadline)
}

/// Lecture sans tampon cachÃƒÂ©, ASCII et taille bornÃƒÂ©s. Le timeout absolu n'est
/// jamais renouvelÃƒÂ© par un octet lent ; aucune sortie backend brute n'est rendue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    HeldAndStopped,
    PasswordRejectedAndStopped,
}

fn exchange(
    stream: &mut TcpStream,
    child: &Process,
    secret: &mut Password,
    mode: Mode,
    deadline: Instant,
) -> io::Result<()> {
    // La mÃƒÂªme socket reste dÃƒÂ©tenue : contrÃƒÂ´le avant tout secret puis aprÃƒÂ¨s
    // authentification et commandes. PID liÃƒÂ© au handle vivant + heure/image.
    if mode == Mode::WrongPassword {
        child.modules(Path::new(IMAGE), &native::system_directory()?, LIBRARIES)?;
        observe_peer(stream, child.pid(), || child.identity(Path::new(IMAGE)))?;
        prompt(stream, deadline)?;
        stream.set_write_timeout(Some(
            deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)),
        ))?;
        // Community masque ERROR tant que le mot de passe n'est pas validÃ©.
        // Deux nouveaux prompts puis EOF aprÃ¨s trois tentatives prouvent le
        // refus rÃ©el ; un simple silence/timeout n'est jamais un PASS nÃ©gatif.
        for attempt in 0..3 {
            stream.write_all(b"LAB_ONLY-deliberately-wrong\n")?;
            if attempt < 2 {
                prompt(stream, deadline)?;
            }
        }
        let closed = line(stream, deadline);
        secret.remove()?;
        return match closed {
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(invalid()),
        };
    }
    authenticate_held(stream, child, Path::new(IMAGE), LIBRARIES, secret, deadline)?;
    eprintln!("LAB_ONLY stage=authenticated");
    eprintln!("LAB_ONLY stage=hold_observed");
    Ok(())
}

/// RÃƒÂ©utilise le prÃƒÂ©vol de l'image puis qualifie ses dÃƒÂ©pendances avant le seul
/// lancement fixe. La bibliothÃƒÂ¨que produit `supervise_backend` reste fermÃƒÂ©e.
/// L'identitÃƒÂ© ordinateur est une garde d'accident, pas une attestation distante.
pub fn run(lab_only: &str, mode: Mode) -> io::Result<Outcome> {
    if lab_only != "LAB_ONLY" {
        return Err(denied("LAB_ONLY required"));
    }
    native::require_dev()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    eprintln!("LAB_ONLY stage=image_preflight");
    let image = Path::new(IMAGE);
    let gate = prepare_community_held(&CommunityPreflightConfig {
        lab_only,
        executable: image,
        executable_sha256: digest(IMAGE_HASH)?,
        timeout: Duration::from_secs(10),
    })?;
    eprintln!("LAB_ONLY stage=dependencies");
    let _dependencies = pin_dependencies(image.parent().ok_or_else(invalid)?, deadline)?;
    let (_image, listener, job) = gate.into_community_lab_resources()?;
    let mut secret = Password::create(deadline)?;
    let system = native::system_directory()?;
    // Pas de remote : mÃƒÂªme une libÃƒÂ©ration extÃƒÂ©rieure accidentelle ne dispose
    // d'aucune destination. Empreinte nulle publique, aucun certificat/clÃƒÂ© VPN.
    let fingerprint = ["00"; 32].join(":");
    let command = format!("openvpn --dev null --tls-client --peer-fingerprint {fingerprint} --pull --auth-user-pass --bind --route-noexec --ifconfig-noexec --disable-dco --management-hold --management-query-passwords --management-client --management 127.0.0.1 {} \"{}\" --verb 0", listener.port()?, secret.path.display());
    check_deadline(deadline)?;
    eprintln!("LAB_ONLY stage=atomic_create");
    let child = Process::spawn(job, image, &command, &system)?;
    let result = (|| {
        child.resume()?;
        let mut stream = loop {
            check_deadline(deadline)?;
            child.identity(image)?;
            match listener.accept() {
                Ok(stream) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_nonblocking(false)?;
        eprintln!("LAB_ONLY stage=management");
        exchange(&mut stream, &child, &mut secret, mode, deadline)?;
        if mode != Mode::WrongPassword {
            println!(
                "LAB_ONLY child_pid={} atomic_job=true hold_released=false",
                child.pid()
            );
            if matches!(mode, Mode::Deadline | Mode::OwnerWait | Mode::BackendExit) {
                // Watchdog du binaire : aucun objet session que l'appelant peut
                // conserver sans poll. Le Job ferme aussi sur mort du propriÃƒÂ©taire.
                let wait_until = Instant::now()
                    + Duration::from_secs(if matches!(mode, Mode::OwnerWait | Mode::BackendExit) {
                        30
                    } else {
                        1
                    });
                while Instant::now() < wait_until {
                    child.identity(image)?;
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
        stream.shutdown(Shutdown::Both)?;
        Ok(())
    })();
    // La preuve de fermeture domine une erreur d'observation, sans masquer un rÃƒÂ©sidu.
    child.stop()?;
    secret.remove()?;
    result.map(|()| {
        if mode == Mode::WrongPassword {
            Outcome::PasswordRejectedAndStopped
        } else {
            Outcome::HeldAndStopped
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn frame(bytes: &[u8], prompt_frame: bool) -> io::Result<String> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let bytes = bytes.to_vec();
        let sender = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let _ = stream.write_all(&bytes);
        });
        let (mut stream, _) = listener.accept().unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = if prompt_frame {
            prompt(&mut stream, deadline).map(|()| "prompt".to_owned())
        } else {
            line(&mut stream, deadline)
        };
        sender.join().unwrap();
        result
    }
    #[test]
    fn bounded_management_frames_and_unterminated_prompt() {
        assert_eq!(frame(b"ENTER PASSWORD:", true).unwrap(), "prompt");
        assert!(frame(b"ENTER PASSWORD!", true).is_err());
        assert!(frame(b"ENTER PASS", true).is_err());
        assert_eq!(
            frame(b"SUCCESS: hold=1\r\n", false).unwrap(),
            "SUCCESS: hold=1"
        );
        assert!(frame(b">HOLD:truncated", false).is_err());
        assert!(frame(b"control\x01\n", false).is_err());
        assert!(frame(&[b'x'; 1025], false).is_err());
    }
    #[test]
    fn absolute_management_deadline_rejects_silent_peer() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let before = Instant::now();
        assert_eq!(
            line(&mut stream, before + Duration::from_millis(60))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(before.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn held_parser_and_pins_are_strict() {
        for value in [
            ">HOLD:Waiting for hold release",
            ">HOLD:Waiting for hold release:0",
        ] {
            assert!(held(value));
        }
        for value in [
            ">HOLD:Waiting for hold release:",
            ">HOLD:Waiting for hold release:4294967296",
            ">HOLD:Waiting for hold release:0 trailing",
            ">STATE:CONNECTED",
        ] {
            assert!(!held(value));
        }
        assert_eq!(digest(IMAGE_HASH).unwrap().len(), 32);
        for (_, hash) in LIBRARIES {
            assert!(digest(hash).is_ok());
        }
    }
    #[test]
    fn requires_opt_in_and_actual_dev_guest() {
        assert_eq!(
            run("", Mode::Observe).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        if native::require_dev().is_err() {
            assert_eq!(
                run("LAB_ONLY", Mode::Observe).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
    #[test]
    fn private_password_lifetime_is_targeted() {
        let mut secret = Password::create(Instant::now() + Duration::from_secs(5)).unwrap();
        assert!(secret.path.is_file());
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .open(&secret.path)
            .is_err());
        assert_eq!(secret.bytes().len(), 65);
        assert!(secret.bytes()[..64].iter().all(|b| b.is_ascii_hexdigit()));
        let root = secret.path.parent().unwrap().to_path_buf();
        secret.remove().unwrap();
        assert!(!root.exists());
    }
}
