//! Banc Windows LAB_ONLY : observation puis fermeture, sans commande management.
use crate::windows_tcp_observation::{observe, NativeObservation};
use std::io;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::FromRawSocket;
use std::process::Child;
use std::time::{Duration, Instant};

const INVALID_SOCKET: usize = usize::MAX;
const SOCKET_ERROR: i32 = -1;
const SOL_SOCKET: i32 = 0xffff;
const SO_EXCLUSIVEADDRUSE: i32 = -5;

#[repr(C)]
struct SockAddrIn {
    family: u16,
    port: u16,
    address: u32,
    zero: [u8; 8],
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSASocketW(
        family: i32,
        kind: i32,
        protocol: i32,
        info: *const std::ffi::c_void,
        group: u32,
        flags: u32,
    ) -> usize;
    fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, size: i32) -> i32;
    fn bind(s: usize, address: *const SockAddrIn, size: i32) -> i32;
    fn listen(s: usize, backlog: i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn WSAGetLastError() -> i32;
}

fn last_socket_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

struct SocketGuard(usize);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            unsafe {
                closesocket(self.0);
            }
        }
    }
}

/// Écoute exclusivement sur IPv4 loopback et un port éphémère, avec réservation
/// exclusive avant bind. Ne prouve ni identité ni sécurité du canal management.
pub struct ExclusiveLoopbackListener(TcpListener);
pub type ExclusiveLabListener = ExclusiveLoopbackListener;
impl ExclusiveLoopbackListener {
    pub fn bind() -> io::Result<Self> {
        // L'initialisation Winsock de std est acquise avant les appels natifs.
        drop(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?);
        // Pas de fenêtre entre création et suppression de HANDLE_FLAG_INHERIT :
        // aucun enfant concurrent ne doit conserver l'écouteur après sa fermeture.
        let raw = unsafe { WSASocketW(2, 1, 6, std::ptr::null(), 0, 0x81) };
        // AF_INET, SOCK_STREAM, TCP ; OVERLAPPED | NO_HANDLE_INHERIT (Windows 8+).
        if raw == INVALID_SOCKET {
            return Err(last_socket_error());
        }
        let mut guard = SocketGuard(raw);
        let exclusive: i32 = 1;
        if unsafe {
            setsockopt(
                raw,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&exclusive as *const i32).cast(),
                4,
            )
        } == SOCKET_ERROR
        {
            return Err(last_socket_error());
        }
        let addr = SockAddrIn {
            family: 2,
            port: 0,
            address: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
            zero: [0; 8],
        };
        if unsafe { bind(raw, &addr, std::mem::size_of::<SockAddrIn>() as i32) } == SOCKET_ERROR {
            return Err(last_socket_error());
        }
        if unsafe { listen(raw, 1) } == SOCKET_ERROR {
            return Err(last_socket_error());
        }
        // Le transfert unique du handle rend TcpListener responsable de sa fermeture.
        guard.0 = INVALID_SOCKET;
        let listener = unsafe { TcpListener::from_raw_socket(raw as _) };
        listener.set_nonblocking(true)?;
        if !matches!(listener.local_addr()?, SocketAddr::V4(a) if *a.ip() == Ipv4Addr::LOCALHOST && a.port() != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected listener address",
            ));
        }
        Ok(Self(listener))
    }
    pub fn port(&self) -> io::Result<u16> {
        Ok(self.0.local_addr()?.port())
    }

    #[cfg(feature = "community-runtime")]
    pub(crate) fn accept(&self) -> io::Result<TcpStream> {
        self.0.accept().map(|(stream, _)| stream)
    }
}

struct OwnedChild(Child);
impl OwnedChild {
    fn stop(&mut self) -> io::Result<()> {
        if self.0.try_wait()?.is_none() {
            if let Err(error) = self.0.kill() {
                if self.0.try_wait()?.is_none() {
                    return Err(error);
                }
            }
            self.0.wait()?;
        }
        Ok(())
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Prend possession d'un enfant déjà lancé, attend une connexion bornée, observe
/// sa provenance via Windows, ferme le socket et arrête/récolte l'enfant. Aucun
/// octet n'est envoyé ni lu. L'observation n'est pas une autorisation. L'appelant
/// est responsable de ne fournir qu'un enfant LAB_ONLY ; aucune commande de
/// lancement OpenVPN n'est exposée ici. Toute erreur ferme et arrête également.
pub fn observe_and_stop(
    listener: ExclusiveLabListener,
    child: Child,
    timeout: Duration,
) -> io::Result<NativeObservation> {
    observe_with(listener, child, timeout, |_, _, observation, _| {
        Ok(observation)
    })
}

/// Observation passive LAB_ONLY : aucun octet n'est envoyé au pair. L'événement
/// HOLD est déclaratif ; la table TCP ne prouve pas l'identité ni la possession
/// continue de la socket. Le résultat n'autorise ni commande ni admission.
/// La durée est une échéance globale (acceptation, lecture et deuxième relevé).
pub fn observe_hold_and_stop(
    listener: ExclusiveLabListener,
    child: Child,
    timeout: Duration,
) -> io::Result<NativeObservation> {
    observe_with(listener, child, timeout, |stream, child, _, deadline| {
        read_hold(stream, deadline)?;
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "hold observation timeout",
            ));
        }
        let observation = observe(stream, child)?;
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "hold observation timeout",
            ));
        }
        Ok(observation)
    })
}

fn read_hold(stream: &mut TcpStream, deadline: Instant) -> io::Result<()> {
    // Lecture octet par octet : aucun tampon ne masque d'événement ultérieur.
    // Le délai restant est recalculé afin qu'un pair lent ne prolonge pas le test.
    for _ in 0..16 {
        let mut line = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "hold observation timeout",
                ));
            }
            stream.set_read_timeout(Some(remaining))?;
            let mut byte = [0u8; 1];
            match stream.read(&mut byte) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "management disconnected",
                    ))
                }
                Ok(_) => (),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "hold observation timeout",
                    ))
                }
                Err(e) => return Err(e),
            }
            if byte[0] == b'\n' {
                break;
            }
            if line.len() >= 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid management notification",
                ));
            }
            line.push(byte[0]);
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid management notification",
            ));
        }
        let line = std::str::from_utf8(&line).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid management notification",
            )
        })?;
        if line.starts_with(">INFO:") {
            continue;
        }
        if let Some(delay) = line.strip_prefix(">HOLD:Waiting for hold release") {
            if delay.is_empty()
                || delay.strip_prefix(':').is_some_and(|n| {
                    !n.is_empty()
                        && n.len() <= 10
                        && n.bytes().all(|b| b.is_ascii_digit())
                        && n.parse::<u32>().is_ok()
                })
            {
                return Ok(());
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected management notification",
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "too many management notifications",
    ))
}

fn observe_with<T>(
    listener: ExclusiveLabListener,
    child: Child,
    timeout: Duration,
    operation: impl FnOnce(&mut TcpStream, &mut Child, NativeObservation, Instant) -> io::Result<T>,
) -> io::Result<T> {
    let mut child = OwnedChild(child);
    let result = (|| {
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid LAB_ONLY timeout",
            ));
        }
        let deadline = Instant::now() + timeout;
        loop {
            if child.0.try_wait()?.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "child exited before observation",
                ));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "management observation timeout",
                ));
            }
            match listener.0.accept() {
                Ok((mut stream, _)) => {
                    // Windows peut conserver FIONBIO sur le socket accepté.
                    // Les lectures suivantes utilisent un délai restant borné.
                    stream.set_nonblocking(false)?;
                    let observation = observe(&stream, &mut child.0)?;
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "management observation timeout",
                        ));
                    }
                    return operation(&mut stream, &mut child.0, observation, deadline);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        }
    })();
    drop(listener);
    child.stop()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsRawSocket;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetHandleInformation(handle: *mut std::ffi::c_void, flags: *mut u32) -> i32;
    }
    #[test]
    fn native_listener_handle_is_not_inheritable() {
        let listener = ExclusiveLabListener::bind().unwrap();
        let mut flags = u32::MAX;
        assert_ne!(
            unsafe { GetHandleInformation(listener.0.as_raw_socket() as *mut _, &mut flags) },
            0
        );
        assert_eq!(flags & 1, 0);
    }
}
