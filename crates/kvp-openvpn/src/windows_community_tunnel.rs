//! Extension positive LAB_ONLY ; aucune entrée produit ni commande management libre.
use super::*;
use crate::windows_tunnel_grant::{self as authority, Grant};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs::OpenOptions, path::PathBuf, sync::mpsc};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetComputerNameW(buffer: *mut u16, size: *mut u32) -> i32;
}

fn guest(role: u8) -> io::Result<()> {
    if !(1..=2).contains(&role) {
        return Err(authority::denied());
    }
    let mut buffer = [0u16; 256];
    let mut n = 256;
    if unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut n) } == 0
        || String::from_utf16_lossy(&buffer[..n as usize]) != Grant::guest(role)
    {
        return Err(authority::denied());
    }
    Ok(())
}

fn read(path: &Path, max: usize, deadline: Instant) -> io::Result<(PinnedFile, Vec<u8>)> {
    let mut file = PinnedFile::open(path, max as u64, deadline)?;
    let bytes = read_bounded(&mut file, max, deadline)?;
    Ok((file, bytes))
}

fn cert_hash(bytes: &[u8]) -> io::Result<String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid())?
        .replace("\r\n", "\n");
    let body = text
        .strip_prefix("-----BEGIN CERTIFICATE-----\n")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----\n"))
        .ok_or_else(invalid)?;
    let der = STANDARD
        .decode(body.replace('\n', ""))
        .map_err(|_| invalid())?;
    if der.is_empty() {
        return Err(invalid());
    }
    Ok(authority::hash(&der))
}

fn lease(grant: &Grant, deadline: Instant) -> io::Result<()> {
    if authority::now()? >= grant.expires || Instant::now() >= deadline {
        eprintln!("LAB_ONLY signed_lease_expired=true");
        return Err(io::ErrorKind::TimedOut.into());
    }
    check_deadline(deadline)?;
    grant.validate(authority::now()?)
}

// Toutes les réponses sont bornées par une même échéance. Seuls des booléens sortent.
// Les journaux Windows peuvent contenir des diagnostics localisés en UTF-8 ou ACP.
// Ils ne portent aucune commande/identité : décodage avec remplacement, jamais exporté.
// Les réponses de contrôle continuent à passer par le décodeur ASCII strict `line`.
fn log_line(stream: &mut TcpStream, deadline: Instant) -> io::Result<String> {
    let mut bytes = Vec::new();
    loop {
        check_deadline(deadline)?;
        stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() == 4096 || (byte[0] < 0x20 && byte[0] != b'\r') || byte[0] == 0x7f {
            return Err(invalid());
        }
        bytes.push(byte[0]);
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn poll(
    stream: &mut TcpStream,
    child: &Process,
    role: u8,
    deadline: Instant,
) -> io::Result<(bool, bool, bool)> {
    observe_peer(stream, child.pid(), || child.identity(Path::new(IMAGE)))?;
    stream.set_write_timeout(Some(
        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1)),
    ))?;
    stream.write_all(b"log 100\n")?;
    let mut tls = false;
    let mut aes = false;
    let mut end = false;
    for _ in 0..128 {
        let frame = log_line(stream, deadline)?;
        if frame == "END" {
            end = true;
            break;
        }
        if frame.starts_with('>')
            || frame.contains("TLS Error")
            || frame.contains("VERIFY ERROR")
            || frame.contains("certificate hash verification failed")
            || frame.contains("Exiting due to fatal error")
        {
            return Err(invalid());
        }
        tls |= frame.contains("Control Channel: TLSv1.3");
        aes |= frame.contains("Data Channel:") && frame.contains("AES-256-GCM");
    }
    if !end {
        return Err(invalid());
    }
    stream.write_all(b"state\n")?;
    let state = line(stream, deadline)?;
    let ready = state_ready(&state, role)?;
    if line(stream, deadline)? != "END" {
        return Err(invalid());
    }
    child.identity(Path::new(IMAGE))?;
    Ok((ready, tls, aes))
}

fn state_ready(state: &str, role: u8) -> io::Result<bool> {
    let fields: Vec<_> = state.split(',').collect();
    if !(3..=9).contains(&fields.len())
        || fields[0].parse::<u64>().ok().is_none_or(|n| n == 0)
        || matches!(fields[1], "RECONNECTING" | "EXITING")
    {
        return Err(invalid());
    }
    // Certains états p2p ne renseignent pas l'adresse locale management. Aucun
    // renseignement absent n'est remplacé par une preuve OS : celle-ci est au banc.
    if fields
        .get(3)
        .is_some_and(|ip| !ip.is_empty() && *ip != format!("10.253.125.{role}"))
    {
        return Err(invalid());
    }
    Ok(fields[1] == "CONNECTED" && fields[2] == "SUCCESS")
}

fn stop_request(bytes: &[u8]) -> bool {
    bytes.is_empty() || bytes == b"stop\n" || bytes == b"stop\r\n"
}

/// Binaire de banc bloquant : conserve le Job, surveille le bail et arrête sur EOF.
/// Le contrôleur opérateur fournit le prévol Hyper-V/OS et vérifie le teardown TAP.
pub fn run(lab_only: &str, root: &Path, anchor_path: &Path) -> io::Result<()> {
    if lab_only != "LAB_ONLY" {
        return Err(authority::denied());
    }
    let startup = Instant::now() + Duration::from_secs(10);
    let (_doc_pin, doc) = read(&root.join("grant.json"), 4096, startup)?;
    let (_sig_pin, sig) = read(&root.join("grant.sig"), 64, startup)?;
    let (_anchor_pin, anchor) = read(anchor_path, 32, startup)?;
    let grant = authority::authenticate(&doc, &sig, &anchor, authority::now()?)?;
    guest(grant.role)?;
    eprintln!("LAB_ONLY stage=tunnel_grant_verified");
    let remaining = (std::time::UNIX_EPOCH + Duration::from_secs(grant.expires))
        .duration_since(std::time::SystemTime::now())
        .map_err(|_| authority::denied())?;
    let deadline = Instant::now() + remaining;
    let startup = startup.min(deadline);
    let (_config_pin, config) = read(&root.join("lab.ovpn"), 16384, startup)?;
    let (_cert_pin, cert) = read(&root.join("leaf.pem"), 8192, startup)?;
    let _key_pin = PinnedFile::open(&root.join("leaf.key"), 8192, startup)?;
    let root_text = root.to_str().ok_or_else(invalid)?.replace('\\', "/");
    if authority::hash(&config) != grant.config_sha256
        || cert_hash(&cert)? != grant.own_cert_sha256
        || config
            != authority::configuration(grant.role, &root_text, &grant.peer_cert_sha256)?.as_bytes()
    {
        return Err(authority::denied());
    }
    // Journal de rejeu stable par compte DEV, jamais effacé par le contrôleur.
    // L'opérateur doit en vérifier les ACL ; aucun ancrage global produit implicite.
    let replay = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(invalid)?)
        .join("KvpOpenVpnRustTunnelUsed");
    let marker = replay.join(&grant.nonce);
    let mut used = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker)?;
    used.write_all(b"1")?;
    drop(used);
    let _used_pin = PinnedFile::open(&marker, 1, startup)?;
    eprintln!("LAB_ONLY stage=tunnel_payload_verified");
    // Le marqueur est conservé et create_new refuse tout rejeu, même après échec.
    let gate = prepare_community_held(&CommunityPreflightConfig {
        lab_only,
        executable: Path::new(IMAGE),
        executable_sha256: digest(IMAGE_HASH)?,
        timeout: startup.saturating_duration_since(Instant::now()),
    })?;
    let _dependencies = pin_dependencies(Path::new(IMAGE).parent().ok_or_else(invalid)?, startup)?;
    eprintln!("LAB_ONLY stage=tunnel_dependencies_verified");
    let (_image, listener, job) = gate.into_community_lab_resources()?;
    let mut secret = Password::create(startup)?;
    // root est passé à CreateProcessW après validation locale du nom ; pas de shell.
    if root_text.contains('"') || root_text.contains('\0') {
        return Err(invalid());
    }
    let command=format!("openvpn --config \"{root_text}/lab.ovpn\" --management-hold --management-client --management 127.0.0.1 {} \"{}\"",listener.port()?,secret.path.display());
    lease(&grant, deadline)?;
    let child = Process::spawn(
        job,
        Path::new(IMAGE),
        &command,
        &native::system_directory()?,
    )?;
    let mut authenticated_stop = None;
    let result = (|| {
        child.resume()?;
        let mut stream = loop {
            check_deadline(startup)?;
            child.identity(Path::new(IMAGE))?;
            match listener.accept() {
                Ok(s) => break s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_nonblocking(false)?;
        exchange(&mut stream, &child, &mut secret, Mode::Observe, startup)?;
        authenticated_stop = Some(stream.try_clone()?);
        // Dernière validation du même document et du processus avant admission LAB.
        lease(&grant, deadline)?;
        authority::authenticate(&doc, &sig, &anchor, authority::now()?)?;
        observe_peer(&stream, child.pid(), || child.identity(Path::new(IMAGE)))?;
        stream.write_all(b"hold release\n")?;
        if line(&mut stream, startup)? != "SUCCESS: hold release succeeded" {
            return Err(invalid());
        }
        println!(
            "LAB_ONLY held_released_by_rust=true child_pid={} product_connected=false",
            child.pid()
        );
        io::stdout().flush()?;
        let (send, receive) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            use std::io::BufRead;
            let mut bytes = Vec::new();
            let result = std::io::stdin()
                .lock()
                .take(6)
                .read_until(b'\n', &mut bytes);
            let _ = send.send(result.is_ok() && stop_request(&bytes));
        });
        let handshake = (Instant::now() + Duration::from_secs(30)).min(deadline);
        let mut ready = false;
        let mut tls_observed = false;
        let mut aes_observed = false;
        loop {
            lease(&grant, deadline)?;
            match receive.recv_timeout(Duration::from_millis(200)) {
                Ok(true) => break,
                Ok(false) | Err(mpsc::RecvTimeoutError::Disconnected) => return Err(invalid()),
                Err(mpsc::RecvTimeoutError::Timeout) => (),
            }
            let (observed, tls, aes) = poll(
                &mut stream,
                &child,
                grant.role,
                (Instant::now() + Duration::from_secs(2)).min(deadline),
            )?;
            // Le cache peut évincer le handshake avant la fin du DHCP Windows.
            // Preuves cumulées du même processus/canal ; toute reconnexion refuse.
            tls_observed |= tls;
            aes_observed |= aes;
            if ready && !observed {
                return Err(invalid());
            }
            if observed && tls_observed && aes_observed && !ready {
                child.modules(Path::new(IMAGE), &native::system_directory()?, LIBRARIES)?;
                ready = true;
                println!("LAB_ONLY tls13=true aes256gcm=true backend_state_observed=true product_connected=false");
                io::stdout().flush()?;
            }
            if !ready && Instant::now() >= handshake {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        // Fermeture gracieuse demandée au processus détenu, puis Job vérifié quoi qu'il arrive.
        stream.write_all(b"signal SIGTERM\n")?;
        let stop = Instant::now() + Duration::from_secs(3);
        while child.live().is_ok() && Instant::now() < stop {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = stream.shutdown(Shutdown::Both);
        Ok(())
    })();
    // Une erreur de collecte ou de bail demande aussi la fermeture native TAP.
    // Au plus trois secondes coopératives, puis destruction du Job sans repli.
    if let Some(mut stream) = authenticated_stop {
        if child.live().is_ok() {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = stream.write_all(b"signal SIGTERM\n");
            let stop = Instant::now() + Duration::from_secs(3);
            while child.live().is_ok() && Instant::now() < stop {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    child.stop()?;
    secret.remove()?;
    println!("LAB_ONLY stopped=true reaped=true product_connected=false");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opt_in_and_guest_identity_fail_closed() {
        assert_eq!(
            run("", Path::new("C:/unused"), Path::new("C:/unused"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(guest(0).is_err());
    }
    #[test]
    fn certificate_parser_rejects_extra_blocks_and_bad_base64() {
        assert!(cert_hash(b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n").is_err());
        assert!(cert_hash(b"private data").is_err());
    }
    #[test]
    fn localized_log_text_is_bounded_and_never_used_as_control_metadata() {
        fn receive(bytes: &[u8]) -> io::Result<String> {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let mut sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            sender.write_all(bytes).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            log_line(&mut stream, Instant::now() + Duration::from_secs(1))
        }
        assert!(
            receive(b"123,I,GetBestInterfaceEx: \xc9l\xe9ment introuvable\r\n")
                .unwrap()
                .contains("GetBestInterfaceEx")
        );
        assert!(receive("123,I,Élément introuvable\n".as_bytes()).is_ok());
        assert!(receive(b"123,I,invalid\x00control\n").is_err());
        assert!(receive(&[b'x'; 4097]).is_err());
        assert!(receive(b"truncated").is_err());
    }
    #[test]
    fn native_windows_control_accepts_only_stop_or_eof() {
        for bytes in [b"".as_slice(), b"stop\n", b"stop\r\n"] {
            assert!(stop_request(bytes));
        }
        for bytes in [b"start\n".as_slice(), b"stop", b"stop\r", b"stop\nX", b"\n"] {
            assert!(!stop_request(bytes));
        }
    }
    #[test]
    fn backend_state_does_not_invent_a_missing_os_address() {
        assert!(state_ready("1793962000,CONNECTED,SUCCESS,,198.18.20.4,31285", 1).unwrap());
        assert!(state_ready("1793962000,CONNECTED,SUCCESS,10.253.125.1", 1).unwrap());
        assert!(state_ready("1793962000,CONNECTED,SUCCESS,10.253.125.2", 1).is_err());
        assert!(state_ready("1793962000,RECONNECTING,SUCCESS,", 1).is_err());
        assert!(!state_ready("1793962000,WAIT,,,", 1).unwrap());
    }
}
