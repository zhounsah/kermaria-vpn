//! Banc Windows LAB_ONLY : observation puis fermeture, sans commande management.
use crate::windows_tcp_observation::{observe, NativeObservation};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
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
    fn socket(family: i32, kind: i32, protocol: i32) -> usize;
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
pub struct ExclusiveLabListener(TcpListener);
impl ExclusiveLabListener {
    pub fn bind() -> io::Result<Self> {
        // L'initialisation Winsock de std est acquise avant les appels natifs.
        drop(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?);
        let raw = unsafe { socket(2, 1, 6) }; // AF_INET, SOCK_STREAM, TCP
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
                Ok((stream, _)) => return observe(&stream, &mut child.0),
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
