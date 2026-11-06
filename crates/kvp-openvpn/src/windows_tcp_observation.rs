//! Observation native Windows, strictement consultative et sans admission.
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::process::Child;
use std::time::{Duration, Instant};

const AF_INET: u32 = 2;
const TCP_TABLE_OWNER_PID_CONNECTIONS: u32 = 4;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const MIB_TCP_STATE_ESTAB: u32 = 5;
const MAX_BYTES: usize = 4 + 65_536 * 24;
const MAX_ELAPSED: Duration = Duration::from_secs(1);

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(
        table: *mut std::ffi::c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
}

/// Constat borné dans le temps, non une preuve de possession actuelle du socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeObservation {
    child_pid: u32,
    collection_duration: Duration,
}
impl NativeObservation {
    pub fn child_pid(&self) -> u32 {
        self.child_pid
    }
    pub fn collection_duration(&self) -> Duration {
        self.collection_duration
    }
}

fn live(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "child is no longer running",
        ));
    }
    Ok(())
}

fn endpoints(stream: &TcpStream) -> io::Result<(SocketAddrV4, SocketAddrV4)> {
    match (stream.local_addr()?, stream.peer_addr()?) {
        (SocketAddr::V4(local), SocketAddr::V4(peer))
            if local.ip().is_loopback()
                && peer.ip().is_loopback()
                && local.port() != 0
                && peer.port() != 0
                && local != peer =>
        {
            Ok((local, peer))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IPv4 loopback connection required",
        )),
    }
}

fn check_table(
    table: &[u32],
    size: usize,
    server: SocketAddrV4,
    peer: SocketAddrV4,
    pid: u32,
) -> io::Result<()> {
    if size > table.len() * 4 || size < 4 || table.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP table length",
        ));
    }
    let count = table[0] as usize;
    if count > 65_536
        || 4usize
            .checked_add(count * 24)
            .is_none_or(|needed| needed > size)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP row count",
        ));
    }
    let mut owners = table[1..1 + count * 6]
        .as_chunks::<6>()
        .0
        .iter()
        .filter_map(|row| {
            let address = |value: u32| Ipv4Addr::from(value.to_ne_bytes());
            let port = |value: u32| u16::from_be(value as u16);
            let local = SocketAddrV4::new(address(row[1]), port(row[2]));
            let remote = SocketAddrV4::new(address(row[3]), port(row[4]));
            (row[0] == MIB_TCP_STATE_ESTAB && local == peer && remote == server).then_some(row[5])
        });
    let owner = owners
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "TCP peer row missing"))?;
    if owners.next().is_some() || owner != pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TCP peer owner mismatch or ambiguous",
        ));
    }
    Ok(())
}

/// Collecte uniquement la table de connexions IPv4 de l'OS. Le `Child` et la
/// socket doivent rester détenus par l'appelant pendant toute l'observation.
/// Un résultat positif ne doit pas autoriser le canal : PID de bind, partage de
/// handles, réutilisation du tuple, altération privilégiée et course subsistent.
pub fn observe(stream: &TcpStream, child: &mut Child) -> io::Result<NativeObservation> {
    observe_peer(stream, child.id(), || live(child))
}

/// Le lanceur privé conserve le handle processus créé suspendu dans son Job.
/// Ce constat OS est combiné au secret management ; seul, il reste consultatif.
pub(crate) fn observe_peer(
    stream: &TcpStream,
    pid: u32,
    mut live: impl FnMut() -> io::Result<()>,
) -> io::Result<NativeObservation> {
    let started = Instant::now();
    let (server, peer) = endpoints(stream)?;
    live()?;
    let mut size = 0u32;
    // NULL permet d'obtenir la taille. Les erreurs sont explicitement propagées.
    let status = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let mut table = Vec::<u32>::new();
    let mut completed = false;
    for _ in 0..3 {
        if size < 4 || size as usize > MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TCP table size out of bounds",
            ));
        }
        table.resize((size as usize).div_ceil(4), 0);
        let mut capacity = (table.len() * 4) as u32;
        let status = unsafe {
            GetExtendedTcpTable(
                table.as_mut_ptr().cast(),
                &mut capacity,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if status == 0 {
            size = capacity;
            completed = true;
            break;
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        size = capacity;
    }
    if !completed {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TCP table changed repeatedly",
        ));
    }
    check_table(&table, size as usize, server, peer, pid)?;
    live()?;
    if endpoints(stream)? != (server, peer) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "socket changed",
        ));
    }
    if started.elapsed() > MAX_ELAPSED {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP snapshot too slow",
        ));
    }
    Ok(NativeObservation {
        child_pid: pid,
        collection_duration: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_truncated_duplicate_missing_and_wrong_owner() {
        let server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1001);
        let peer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1002);
        let ip = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
        let row = [
            5,
            ip,
            u16::to_be(1002) as u32,
            ip,
            u16::to_be(1001) as u32,
            42,
        ];
        let mut table = vec![1];
        table.extend(row);
        assert!(check_table(&table, 28, server, peer, 42).is_ok());
        assert_eq!(
            check_table(&table, 27, server, peer, 42)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            check_table(&table, 28, server, peer, 43)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            check_table(&table, 28, peer, server, 42)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        table[0] = 2;
        table.extend(row);
        assert_eq!(
            check_table(&table, 52, server, peer, 42)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            check_table(&[], 0, server, peer, 42).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
