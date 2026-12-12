//! Authentication of an owned Windows Community management socket. This
//! module does not release HOLD or accept configuration directives.
use crate::{
    windows_community_password::Password,
    windows_community_process::{self, Process},
    windows_image::check_deadline,
    windows_tcp_observation::observe_peer,
};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "unexpected Community management frame",
    )
}

pub(crate) fn line(stream: &mut TcpStream, deadline: Instant) -> io::Result<String> {
    let mut bytes = Vec::new();
    loop {
        check_deadline(deadline)?;
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut byte = [0];
        match stream.read(&mut byte) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::ErrorKind::TimedOut.into())
            }
            Err(e) => return Err(e),
        }
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() == 1024 || !(byte[0] == b'\r' || (0x20..=0x7e).contains(&byte[0])) {
            return Err(invalid());
        }
        bytes.push(byte[0]);
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    String::from_utf8(bytes).map_err(|_| invalid())
}

pub(crate) fn held(text: &str) -> bool {
    text.strip_prefix(">HOLD:Waiting for hold release")
        .is_some_and(|suffix| {
            suffix.is_empty()
                || suffix.strip_prefix(':').is_some_and(|n| {
                    !n.is_empty()
                        && n.len() <= 10
                        && n.bytes().all(|b| b.is_ascii_digit())
                        && n.parse::<u32>().is_ok()
                })
        })
}

pub(crate) fn prompt(stream: &mut TcpStream, deadline: Instant) -> io::Result<()> {
    // Le prompt Community est volontairement sans CRLF (manage.c/man_prompt).
    // Lire sa taille exacte ÃƒÂ©vite d'attendre un dÃƒÂ©limiteur qui ne viendra pas.
    for expected in b"ENTER PASSWORD:" {
        check_deadline(deadline)?;
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        if byte[0] != *expected {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(crate) fn authenticate_held(
    stream: &mut TcpStream,
    child: &Process,
    image: &Path,
    libraries: &[(&str, &str)],
    secret: &mut Password,
    deadline: Instant,
) -> io::Result<()> {
    let system = windows_community_process::system_directory()?;
    child.modules(image, &system, libraries)?;
    observe_peer(stream, child.pid(), || child.identity(image))?;
    prompt(stream, deadline)?;
    check_deadline(deadline)?;
    stream.set_write_timeout(Some(
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1)),
    ))?;
    stream.write_all(secret.bytes())?;
    let response = line(stream, deadline)?;
    secret.remove()?;
    if response != "SUCCESS: password is correct" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Community management authentication failed",
        ));
    }
    for _ in 0..16 {
        let frame = line(stream, deadline)?;
        if held(&frame) {
            child.modules(image, &system, libraries)?;
            observe_peer(stream, child.pid(), || child.identity(image))?;
            stream.write_all(b"pid\n")?;
            if line(stream, deadline)? != format!("SUCCESS: pid={}", child.pid()) {
                return Err(invalid());
            }
            stream.write_all(b"hold\n")?;
            if line(stream, deadline)? != "SUCCESS: hold=1" {
                return Err(invalid());
            }
            return observe_peer(stream, child.pid(), || child.identity(image)).map(|_| ());
        }
        if !frame.starts_with(">INFO:OpenVPN Management Interface Version ") {
            return Err(invalid());
        }
    }
    Err(invalid())
}
