//! LAB_ONLY : port Ethernet TAP Linux éphémère, sans configuration réseau.

use std::io;

/// Vérifie le nom sans autoriser les modèles et les chemins interprétés par le noyau.
pub fn validate_name(name: &str) -> io::Result<()> {
    if !name.starts_with("kvplab")
        || name.len() > 15
        || !name.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "nom TAP invalide",
        ));
    }
    Ok(())
}

/// Le TAP omet le FCS et peut livrer des trames courtes, notamment ARP.
pub fn normalize_frame(frame: &mut Vec<u8>) -> io::Result<()> {
    if !(14..=1514).contains(&frame.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "taille Ethernet invalide",
        ));
    }
    frame.resize(frame.len().max(60), 0);
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::validate_name;
    use std::{
        fs::OpenOptions,
        io,
        os::fd::{AsRawFd, RawFd},
        os::unix::fs::OpenOptionsExt,
    };
    use tokio::io::unix::AsyncFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TAP: libc::c_short = 0x0002;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFF_TUN_EXCL: libc::c_short = 0x8000u16 as libc::c_short;

    /// Destruction automatique à la fermeture : aucun TAP persistant ni bridge.
    pub struct TapProvider(AsyncFd<std::fs::File>);

    impl TapProvider {
        pub fn create(name: &str) -> io::Result<Self> {
            validate_name(name)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open("/dev/net/tun")?;
            // ifreq est initialisée à zéro ; son union contient les flags TUNSETIFF.
            let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
            for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
                *dst = src as libc::c_char;
            }
            request.ifr_ifru.ifru_flags = IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL;
            // Le descripteur et le pointeur restent valides durant l'appel ioctl.
            if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut request) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // File détient le descripteur et reste immuable jusqu'à la destruction.
            Ok(Self(unsafe { AsyncFd::register(file) }?))
        }

        pub async fn read_frame(&self) -> io::Result<Vec<u8>> {
            let mut frame = vec![0u8; 65536];
            loop {
                let mut ready = self.0.readable().await?;
                match ready.try_io(|inner| read(inner.get_ref().as_raw_fd(), &mut frame)) {
                    Ok(Ok(n)) => {
                        frame.truncate(n);
                        return Ok(frame);
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => continue,
                }
            }
        }

        pub async fn write_frame(&self, frame: &[u8]) -> io::Result<()> {
            loop {
                let mut ready = self.0.writable().await?;
                match ready.try_io(|inner| write(inner.get_ref().as_raw_fd(), frame)) {
                    Ok(Ok(n)) if n == frame.len() => return Ok(()),
                    Ok(Ok(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "trame TAP tronquée",
                        ))
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => continue,
                }
            }
        }
    }

    fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
        // Le tampon est valide en écriture pour sa longueur entière.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
    fn write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
        // Le tampon demeure valide pendant l'appel système synchrone.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::TapProvider;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn noms_reserves_au_laboratoire() {
        assert!(validate_name("kvplab1").is_ok());
        for name in ["eth0", "kvplab%u", "kvplab/path", "kvplab1234567890"] {
            assert!(validate_name(name).is_err());
        }
    }
    #[test]
    fn trame_arp_completee_sans_changer_son_contenu() {
        let mut frame = vec![7; 42];
        normalize_frame(&mut frame).unwrap();
        assert_eq!(frame.len(), 60);
        assert!(frame[..42].iter().all(|b| *b == 7));
        assert!(frame[42..].iter().all(|b| *b == 0));
        assert!(normalize_frame(&mut vec![0; 13]).is_err());
        assert!(normalize_frame(&mut vec![0; 1515]).is_err());
    }
}
