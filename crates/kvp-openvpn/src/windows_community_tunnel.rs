//! Extension positive LAB_ONLY ; aucune entrée produit ni commande management libre.
use super::*;
use crate::engine_binding::{self, Binding, Stage};
use crate::udp_receive_buffer::ReceiveBuffer;
use crate::windows_image::read_bounded;
use crate::windows_tunnel_grant::{self as authority, Grant};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs::OpenOptions, io::Read, path::PathBuf, sync::mpsc};

#[path = "windows_tunnel_observation.rs"]
mod observation;
use observation::{Channel, Command};
#[path = "windows_policy_admission.rs"]
mod policy;

struct Admission<'a> {
    policy: Option<policy::Admission>,
    engine: Option<Binding<'a>>,
}

impl Admission<'_> {
    fn stop_and_record(&mut self, child: &Process) -> io::Result<()> {
        child.stop()?;
        if let Some(engine) = self.engine.as_mut() {
            // Le moteur doit pouvoir enregistrer la fin d'une session révoquée.
            // Aucun retrait du témoin durable sans récolte du Job ET ACK corrélé.
            engine.complete(Instant::now() + Duration::from_secs(1))?;
            eprintln!("LAB_ONLY engine_binding_teardown_ack=true product_connected=false");
        }
        Ok(())
    }

    fn check(&mut self, deadline: Instant) -> io::Result<()> {
        if let Some(policy) = self.policy.as_mut() {
            policy.check(deadline)?;
            if let Some(engine) = self.engine.as_mut() {
                engine.policy(policy.binding.clone())?;
                engine.check(deadline)?;
            }
        } else if self.engine.is_some() {
            return Err(authority::denied());
        }
        Ok(())
    }

    fn advance(
        &mut self,
        stage: Stage,
        child: &Process,
        tls: Option<engine_binding::FirstTlsSession>,
        deadline: Instant,
    ) -> io::Result<()> {
        if let Some(engine) = self.engine.as_mut() {
            engine.advance(
                stage,
                child.binding_identity(Path::new(IMAGE))?,
                tls,
                deadline,
            )?;
        }
        Ok(())
    }
}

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
    Ok(authority::hash(&cert_der(bytes)?))
}

fn cert_der(bytes: &[u8]) -> io::Result<Vec<u8>> {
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
    Ok(der)
}

fn lease(grant: &Grant, deadline: Instant) -> io::Result<()> {
    let now = authority::now()?;
    if lease_elapsed(grant.expires, now, deadline, Instant::now()) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    check_deadline(deadline)?;
    grant.validate(now)
}

fn poll(
    channel: &mut Channel,
    child: &Process,
    grant: &Grant,
    lease_deadline: Instant,
    deadline: Instant,
    admission: &mut Admission<'_>,
) -> io::Result<bool> {
    observe_peer(channel.stream(), child.pid(), || {
        child.identity(Path::new(IMAGE))
    })?;
    channel.command(Command::State, deadline, || {
        lease(grant, lease_deadline)?;
        admission.check(deadline)?;
        authority::now()
    })?;
    lease(grant, lease_deadline)?;
    admission.check(deadline)?;
    child.identity(Path::new(IMAGE))?;
    Ok(channel.evidence.ready())
}

fn lease_elapsed(expires: u64, now: u64, deadline: Instant, instant: Instant) -> bool {
    now >= expires || instant >= deadline
}

fn report_expiration<T>(result: io::Result<T>, expired: bool) -> io::Result<T> {
    // Classer AVANT le délai coopératif de teardown : un timeout de collecte
    // antérieur ne devient pas une expiration parce que l'arrêt prend du temps.
    if expired
        && result
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
    {
        eprintln!("LAB_ONLY signed_lease_expired=true");
    }
    result
}

fn stop_request(bytes: &[u8]) -> bool {
    bytes.is_empty() || bytes == b"stop\n" || bytes == b"stop\r\n"
}

/// Binaire de banc bloquant : conserve le Job, surveille le bail et arrête sur EOF.
/// Le contrôleur opérateur fournit le prévol Hyper-V/OS et vérifie le teardown TAP.
pub fn run(lab_only: &str, root: &Path, anchor_path: &Path) -> io::Result<()> {
    run_selected(lab_only, root, anchor_path, false, None)
}

/// Même contrôleur natif, admission et révocation par VerifiedPolicy v2.
/// La session mTLS du plan de contrôle et l'autorité produit restent absentes.
pub fn run_policy(lab_only: &str, root: &Path, anchor_path: &Path) -> io::Result<()> {
    run_selected(lab_only, root, anchor_path, true, None)
}

/// Entrée réservée au futur service moteur de confiance. Aucun adaptateur de
/// service mTLS n'est installé : le binaire n'expose pas d'injection par fichier.
/// Les preuves OS globales restent externes, donc product_connected reste faux.
pub fn run_policy_with_engine(
    lab_only: &str,
    root: &Path,
    anchor_path: &Path,
    engine: &mut dyn engine_binding::Authority,
) -> io::Result<()> {
    run_selected(lab_only, root, anchor_path, true, Some(engine))
}

/// Entrée CLI fermée avant tout accès fichier, nonce, socket ou processus.
pub fn run_policy_mtls(_: &str, _: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "mTLS engine service unavailable",
    ))
}

fn run_selected(
    lab_only: &str,
    root: &Path,
    anchor_path: &Path,
    use_policy: bool,
    engine: Option<&mut dyn engine_binding::Authority>,
) -> io::Result<()> {
    if lab_only != "LAB_ONLY" {
        return Err(authority::denied());
    }
    let startup = Instant::now() + Duration::from_secs(10);
    let (_cert_pin, cert) = read(&root.join("leaf.pem"), 8192, startup)?;
    let mut fixture_pins = None;
    let (policy, grant) = if use_policy {
        let (admission, grant) =
            policy::Admission::open(root, anchor_path, cert_der(&cert)?, startup)?;
        eprintln!("LAB_ONLY admission=kermaria_policy_v2 control_session_verified=false product_connected=false");
        (Some(admission), grant)
    } else {
        let (doc_pin, doc) = read(&root.join("grant.json"), 4096, startup)?;
        let (sig_pin, sig) = read(&root.join("grant.sig"), 64, startup)?;
        let (anchor_pin, anchor) = read(anchor_path, 32, startup)?;
        let grant = authority::authenticate(&doc, &sig, &anchor, authority::now()?)?;
        fixture_pins = Some((doc_pin, sig_pin, anchor_pin));
        (None, grant)
    };
    let _fixture_pins = fixture_pins;
    guest(grant.role)?;
    eprintln!("LAB_ONLY stage=tunnel_grant_verified");
    let remaining = (std::time::UNIX_EPOCH + Duration::from_secs(grant.expires))
        .duration_since(std::time::SystemTime::now())
        .map_err(|_| authority::denied())?;
    let deadline = Instant::now() + remaining;
    let startup = startup.min(deadline);
    let binding = match engine {
        Some(engine) => Some(Binding::open(
            engine,
            policy
                .as_ref()
                .ok_or_else(authority::denied)?
                .binding
                .clone(),
            deadline,
        )?),
        None => None,
    };
    let mut admission = Admission {
        policy,
        engine: binding,
    };
    let (_config_pin, config) = read(&root.join("lab.ovpn"), 16384, startup)?;
    let _key_pin = PinnedFile::open(&root.join("leaf.key"), 8192, startup)?;
    let root_text = root.to_str().ok_or_else(invalid)?.replace('\\', "/");
    if authority::hash(&config) != grant.config_sha256
        || cert_hash(&cert)? != grant.own_cert_sha256
    {
        return Err(authority::denied());
    }
    let template = authority::configuration(grant.role, &root_text, &grant.peer_cert_sha256)?;
    let receive_buffer =
        ReceiveBuffer::match_signed_template(&template, &config).map_err(|_| authority::denied())?;
    if receive_buffer.is_some() && !use_policy {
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
    used.sync_all()?;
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
    admission.check(startup)?;
    if let Some(admission) = admission.policy.as_mut() {
        admission.arm()?;
    }
    let child = Process::spawn(
        job,
        Path::new(IMAGE),
        &command,
        &native::system_directory()?,
    )?;
    let mut authenticated_stop = None;
    let result = (|| {
        admission.advance(Stage::Suspended, &child, None, startup)?;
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
        admission.check(startup)?;
        observe_peer(&stream, child.pid(), || child.identity(Path::new(IMAGE)))?;
        admission.advance(Stage::Held, &child, None, startup)?;
        let mut channel = Channel::new(stream, grant.role)?;
        channel.evidence.set_receive_buffer(receive_buffer);
        // Aucun historique relu : le processus neuf est encore en HOLD. Les
        // notifications couvrent toute la première session et ses transitions.
        channel.command(Command::StateOn, startup, || {
            lease(&grant, deadline)?;
            admission.check(startup)?;
            authority::now()
        })?;
        channel.command(Command::LogOn, startup, || {
            lease(&grant, deadline)?;
            admission.check(startup)?;
            authority::now()
        })?;
        lease(&grant, deadline)?;
        admission.check(startup)?;
        let released = authority::now()?;
        channel.command(Command::Release, startup, || {
            lease(&grant, deadline)?;
            admission.check(startup)?;
            authority::now()
        })?;
        admission.advance(Stage::Released, &child, None, startup)?;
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
        let mut last_diagnostic = String::new();
        loop {
            lease(&grant, deadline)?;
            admission.check(deadline)?;
            match receive.recv_timeout(Duration::from_millis(200)) {
                Ok(true) => {
                    lease(&grant, deadline)?;
                    break;
                }
                Ok(false) | Err(mpsc::RecvTimeoutError::Disconnected) => return Err(invalid()),
                Err(mpsc::RecvTimeoutError::Timeout) => (),
            }
            let collected = poll(
                &mut channel,
                &child,
                &grant,
                deadline,
                (Instant::now() + Duration::from_secs(2))
                    .min(deadline)
                    .min(if ready { deadline } else { handshake }),
                &mut admission,
            );
            let diagnostic = channel.evidence.diagnostic();
            if diagnostic != last_diagnostic {
                eprintln!(
                    "LAB_ONLY observation=true {diagnostic} release_epoch={released} child_pid={}",
                    child.pid()
                );
                last_diagnostic = diagnostic;
            }
            let observed = collected.inspect_err(|error| {
                // Les erreurs de ce module portent seulement une catégorie fixe.
                eprintln!(
                    "LAB_ONLY observation_failed=true kind={:?} reason={}",
                    error.kind(),
                    observation::failure_reason(error)
                );
            })?;
            if ready && !observed {
                return Err(invalid());
            }
            if observed && !ready {
                child.modules(Path::new(IMAGE), &native::system_directory()?, LIBRARIES)?;
                lease(&grant, deadline)?;
                admission.check(deadline)?;
                admission.advance(
                    Stage::TlsObserved,
                    &child,
                    Some(channel.evidence.binding()?),
                    deadline,
                )?;
                ready = true;
                if let Some((request, observed)) = channel.evidence.receive_buffer() {
                    println!(
                        "LAB_ONLY udp_receive_buffer_requested={} udp_receive_buffer_previous={} udp_receive_buffer_effective={}",
                        request.bytes(), observed.previous_bytes, observed.effective_bytes
                    );
                }
                println!("LAB_ONLY tls13=true aes256gcm=true backend_state_observed=true product_connected=false");
                io::stdout().flush()?;
            }
            if !ready && Instant::now() >= handshake {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        // Fermeture gracieuse demandée au processus détenu, puis Job vérifié quoi qu'il arrive.
        channel
            .stream()
            .set_write_timeout(Some(Duration::from_millis(200)))?;
        let mut stop_stream = channel.stream();
        stop_stream.write_all(b"signal SIGTERM\n")?;
        let stop = Instant::now() + Duration::from_secs(3);
        while child.live().is_ok() && Instant::now() < stop {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = channel.stream().shutdown(Shutdown::Both);
        Ok(())
    })();
    let expired = Instant::now() >= deadline
        || authority::now()
            .is_ok_and(|now| lease_elapsed(grant.expires, now, deadline, Instant::now()));
    let result = report_expiration(result, expired).inspect_err(|error| {
        eprintln!(
            "LAB_ONLY tunnel_failed=true kind={:?} reason={}",
            error.kind(),
            observation::failure_reason(error)
        );
    });
    // Une erreur de collecte ou de bail demande aussi la fermeture native TAP.
    // Au plus trois secondes coopératives, puis destruction du Job sans repli.
    if let Some(mut stream) = authenticated_stop {
        // Loss of engine authority must not give the data plane a grace period.
        if (result.is_ok() || admission.engine.is_none()) && child.live().is_ok() {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            let _ = stream.write_all(b"signal SIGTERM\n");
            let stop = Instant::now() + Duration::from_secs(3);
            while child.live().is_ok() && Instant::now() < stop {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    admission.stop_and_record(&child)?;
    secret.remove()?;
    if let Some(admission) = admission.policy.as_mut() {
        admission.complete()?;
    }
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
        assert_eq!(
            run_policy_mtls("LAB_ONLY", Path::new("C:/unused"), Path::new("C:/unused"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotConnected
        );
    }
    #[test]
    fn certificate_parser_rejects_extra_blocks_and_bad_base64() {
        assert!(cert_hash(b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n").is_err());
        assert!(cert_hash(b"private data").is_err());
    }
    #[test]
    fn signed_expiration_classification_uses_both_clocks_at_the_boundary() {
        let instant = Instant::now();
        let deadline = instant + Duration::from_secs(5);
        assert!(!lease_elapsed(105, 104, deadline, instant));
        assert!(lease_elapsed(105, 105, deadline, instant));
        assert!(lease_elapsed(105, 100, deadline, deadline));
        assert_eq!(
            report_expiration::<()>(Err(io::ErrorKind::TimedOut.into()), true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        // Une erreur de protocole reste une erreur de protocole à l'échéance.
        assert_eq!(
            report_expiration::<()>(Err(io::ErrorKind::InvalidData.into()), true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert!(report_expiration(Ok(()), true).is_ok());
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
}
