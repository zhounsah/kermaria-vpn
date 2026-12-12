//! Private, bounded stdio controller for the existing native gateway host.
//! No public listener or service. The owning host supplies signed-stage inputs
//! and checks the actual interface/WFP bootstrap before acknowledging a peer.
use crate::{
    client_auth::StageCredentialField,
    single_peer_admission::SinglePeerAdmission,
    windows_community_client::{HeldWindowsCommunityClient, WindowsCommunityClientProfile},
    windows_community_package::{CommunityPackagePins, VerifiedCommunityPackage},
    windows_community_server::{
        HeldWindowsCommunityServer, OpenVpnPublicFile, WindowsCommunityPeerSample,
        WindowsCommunityServerProfile,
    },
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

use subtle::ConstantTimeEq;

const MAX_FRAME: usize = 32 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PublicFile {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Package {
    executable: PathBuf,
    image_sha256: String,
    openssl_crypto_sha256: String,
    openssl_tls_sha256: String,
    pkcs11_sha256: String,
    vc_runtime_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Stage {
    lease_id: String,
    stage_secret_sha256: String,
    peer_certificate_sha256: String,
    assigned_ip: Ipv4Addr,
    lifetime_ms: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Open {
    stage: Stage,
    package: Package,
    profile_file: PathBuf,
    listen: SocketAddrV4,
    gateway: Ipv4Addr,
    prefix_length: u8,
    tap_guid: String,
    local_certificate_thumbprint: String,
    client_ca: PublicFile,
    client_crl: PublicFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ServerProfileInput {
    listen: SocketAddrV4,
    gateway: Ipv4Addr,
    prefix_length: u8,
    tap_guid: String,
    local_certificate_thumbprint: String,
    client_ca: PublicFile,
    client_crl: PublicFile,
}

/// Produce reviewed configuration bytes for a selected owner. This command
/// neither opens a socket nor launches Community or handles a private key.
pub fn render_server_profile_stdio() -> io::Result<()> {
    let open: ServerProfileInput = read_frame(&mut io::stdin().lock())?.ok_or_else(refused)?;
    let profile = WindowsCommunityServerProfile {
        listen: open.listen,
        gateway: open.gateway,
        prefix_length: open.prefix_length,
        tap_guid: open.tap_guid,
        local_certificate_thumbprint: unhex(&open.local_certificate_thumbprint)?,
        client_ca: OpenVpnPublicFile {
            path: open.client_ca.path,
            sha256: unhex(&open.client_ca.sha256)?,
        },
        client_crl: OpenVpnPublicFile {
            path: open.client_crl.path,
            sha256: unhex(&open.client_crl.sha256)?,
        },
    };
    io::stdout()
        .lock()
        .write_all(profile.configuration()?.as_bytes())
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum Command {
    Admit,
    Bootstrap {
        challenge: String,
        #[serde(rename = "leaseId")]
        lease_id: String,
        #[serde(rename = "interfaceGuid")]
        interface_guid: String,
        #[serde(rename = "interfaceLuid")]
        interface_luid: u64,
    },
    Renew {
        #[serde(rename = "leaseId")]
        lease_id: String,
        #[serde(rename = "lifetimeMs")]
        lifetime_ms: u32,
    },
    Observe,
    Stop,
}

#[derive(Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
enum Reply<'a> {
    Held,
    Released,
    Renewed,
    Candidate {
        challenge: &'a str,
        #[serde(rename = "clientId")]
        client_id: u32,
        #[serde(rename = "keyId")]
        key_id: u32,
        #[serde(rename = "peerCertificateSha256")]
        peer_certificate_sha256: String,
        #[serde(rename = "assignedIp")]
        assigned_ip: Ipv4Addr,
        #[serde(rename = "processId")]
        process_id: u32,
        #[serde(rename = "processCreationFiletime")]
        process_creation_filetime: u64,
    },
    Peer {
        #[serde(rename = "clientId")]
        client_id: u32,
        #[serde(rename = "keyId")]
        key_id: u32,
        #[serde(rename = "peerCertificateSha256")]
        peer_certificate_sha256: String,
        #[serde(rename = "assignedIp")]
        assigned_ip: Ipv4Addr,
        #[serde(rename = "processId")]
        process_id: u32,
        #[serde(rename = "processCreationFiletime")]
        process_creation_filetime: u64,
        #[serde(rename = "receivedBytes")]
        received_bytes: u64,
        #[serde(rename = "sentBytes")]
        sent_bytes: u64,
    },
    Stopped,
}

enum Input {
    Open(Open),
    Command(Command),
    Error(io::Error),
}

pub fn run_stdio() -> io::Result<()> {
    // All reads are from the inherited private pipe. The controller still
    // enforces a deadline if its parent is alive but no longer answering.
    let (send, input) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let initial = match read_frame::<Open>(&mut stdin) {
            Ok(Some(open)) => Input::Open(open),
            Ok(None) => return,
            Err(error) => Input::Error(error),
        };
        if send.send(initial).is_err() {
            return;
        }
        loop {
            let item = match read_frame::<Command>(&mut stdin) {
                Ok(Some(command)) => Input::Command(command),
                Ok(None) => break,
                Err(error) => {
                    let _ = send.send(Input::Error(error));
                    break;
                }
            };
            if send.send(item).is_err() {
                break;
            }
        }
    });
    let open = match receive(&input, Instant::now() + Duration::from_secs(8))? {
        Some(Input::Open(open)) => open,
        _ => return Err(refused()),
    };
    run(input, open, &mut io::stdout().lock())
}

fn receive(input: &Receiver<Input>, deadline: Instant) -> io::Result<Option<Input>> {
    check_deadline(deadline)?;
    match input.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Input::Error(error)) => Err(error),
        Ok(item) => Ok(Some(item)),
        Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
    }
}

fn run(input: Receiver<Input>, open: Open, output: &mut impl Write) -> io::Result<()> {
    // The existing broker stage expires within 115 seconds.
    if !(1..=115_000).contains(&open.stage.lifetime_ms) || !valid_id(&open.stage.lease_id) {
        return Err(refused());
    }
    let mut deadline = Instant::now() + Duration::from_millis(u64::from(open.stage.lifetime_ms));
    let expected_peer = unhex::<32>(&open.stage.peer_certificate_sha256)?;
    let stage_digest = unhex::<32>(&open.stage.stage_secret_sha256)?;
    let mut admission = SinglePeerAdmission::new(
        expected_peer,
        open.stage.assigned_ip,
        open.prefix_length,
        deadline,
    )?;
    let package = open_package(&open.package)?;
    let profile = WindowsCommunityServerProfile {
        listen: open.listen,
        gateway: open.gateway,
        prefix_length: open.prefix_length,
        tap_guid: open.tap_guid.clone(),
        local_certificate_thumbprint: unhex(&open.local_certificate_thumbprint)?,
        client_ca: OpenVpnPublicFile {
            path: open.client_ca.path,
            sha256: unhex(&open.client_ca.sha256)?,
        },
        client_crl: OpenVpnPublicFile {
            path: open.client_crl.path,
            sha256: unhex(&open.client_crl.sha256)?,
        },
    };
    // This command is launched by the owning host only after its baseline
    // check. No candidate can be released without its separate bootstrap ack.
    let mut backend =
        HeldWindowsCommunityServer::start(package, &open.profile_file, &profile, deadline, || {
            check_deadline(deadline)
        })?;
    write_frame(output, &Reply::Held)?;
    while let Some(item) = receive(&input, deadline)? {
        let Input::Command(command) = item else {
            return Err(refused());
        };
        match command {
            Command::Stop => {
                backend.stop()?;
                return write_frame(output, &Reply::Stopped);
            }
            Command::Admit => {
                check_deadline(deadline)?;
                let peer = backend.admit_one_peer(
                    &mut admission,
                    deadline,
                    |field, observed| match field {
                        StageCredentialField::LeaseName => observed == open.stage.lease_id,
                        StageCredentialField::StageSecret => {
                            observed.len() == 43
                                && bool::from(
                                    digest::digest(&digest::SHA256, observed.as_bytes())
                                        .as_ref()
                                        .ct_eq(&stage_digest),
                                )
                        }
                    },
                    |pending, assigned_ip, process_id, process_creation_filetime| {
                        let mut challenge = [0; 16];
                        SystemRandom::new()
                            .fill(&mut challenge)
                            .map_err(|_| refused())?;
                        let challenge = hex(&challenge);
                        write_frame(
                            output,
                            &Reply::Candidate {
                                challenge: &challenge,
                                client_id: pending.client_id,
                                key_id: pending.key_id,
                                peer_certificate_sha256: hex(pending.peer_certificate_sha256()),
                                assigned_ip,
                                process_id,
                                process_creation_filetime,
                            },
                        )?;
                        match receive(&input, deadline)? {
                            Some(Input::Command(Command::Bootstrap {
                                challenge: observed,
                                lease_id,
                                interface_guid,
                                interface_luid,
                            })) if challenge == observed
                                && lease_id == open.stage.lease_id
                                && interface_guid.eq_ignore_ascii_case(&open.tap_guid)
                                && interface_luid != 0 =>
                            {
                                check_deadline(deadline)
                            }
                            _ => Err(refused()),
                        }
                    },
                )?;
                write_peer(output, peer)?;
            }
            Command::Renew {
                lease_id,
                lifetime_ms,
            } => {
                let renewed =
                    renewal_deadline(&lease_id, &open.stage.lease_id, lifetime_ms, deadline)?;
                let peer = backend.observe_peer(deadline)?;
                check_deadline(renewed)?;
                deadline = renewed;
                write_peer(output, peer)?;
            }
            Command::Observe => {
                check_deadline(deadline)?;
                let peer = backend.observe_peer(deadline)?;
                write_peer(output, peer)?;
            }
            Command::Bootstrap { .. } => return Err(refused()),
        }
    }
    backend.stop()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ClientOpen {
    package: Package,
    profile_file: PathBuf,
    endpoint: SocketAddrV4,
    assigned_ip: Ipv4Addr,
    tap_guid: String,
    local_certificate_thumbprint: String,
    server_certificate_sha256: String,
    server_ca: PublicFile,
    server_crl: PublicFile,
    stage_credentials_file: PathBuf,
    stage_secret_sha256: String,
    lease_id: String,
    lifetime_ms: u32,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "kebab-case", deny_unknown_fields)]
enum ClientCommand {
    Release,
    Renew {
        #[serde(rename = "leaseId")]
        lease_id: String,
        #[serde(rename = "lifetimeMs")]
        lifetime_ms: u32,
    },
    Observe,
    Stop,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientObservation {
    state: &'static str,
    process_id: u32,
    process_creation_filetime: u64,
}

enum ClientInput {
    Open(ClientOpen),
    Command(ClientCommand),
    Error(io::Error),
}

pub fn run_client_stdio() -> io::Result<()> {
    let (send, input) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        let initial = match read_frame::<ClientOpen>(&mut stdin) {
            Ok(Some(open)) => ClientInput::Open(open),
            Ok(None) => return,
            Err(error) => ClientInput::Error(error),
        };
        if send.send(initial).is_err() {
            return;
        }
        loop {
            let item = match read_frame::<ClientCommand>(&mut stdin) {
                Ok(Some(command)) => ClientInput::Command(command),
                Ok(None) => break,
                Err(error) => {
                    let _ = send.send(ClientInput::Error(error));
                    break;
                }
            };
            if send.send(item).is_err() {
                break;
            }
        }
    });
    let ClientInput::Open(open) = input
        .recv_timeout(Duration::from_secs(8))
        .map_err(|_| refused())?
    else {
        return Err(refused());
    };
    if !(1..=115_000).contains(&open.lifetime_ms) || !valid_id(&open.lease_id) {
        return Err(refused());
    }
    let mut deadline = Instant::now() + Duration::from_millis(u64::from(open.lifetime_ms));
    let package = open_package(&open.package)?;
    let profile = WindowsCommunityClientProfile {
        endpoint: open.endpoint,
        assigned_ip: open.assigned_ip,
        tap_guid: open.tap_guid,
        local_certificate_thumbprint: unhex(&open.local_certificate_thumbprint)?,
        server_certificate_sha256: unhex(&open.server_certificate_sha256)?,
        server_ca: OpenVpnPublicFile {
            path: open.server_ca.path,
            sha256: unhex(&open.server_ca.sha256)?,
        },
        server_crl: OpenVpnPublicFile {
            path: open.server_crl.path,
            sha256: unhex(&open.server_crl.sha256)?,
        },
        stage_credentials_file: open.stage_credentials_file,
        stage_secret_sha256: unhex(&open.stage_secret_sha256)?,
        lease_id: open.lease_id,
    };
    let mut backend =
        HeldWindowsCommunityClient::start(package, &open.profile_file, &profile, deadline, || {
            check_deadline(deadline)
        })?;
    let mut output = io::stdout().lock();
    write_frame(&mut output, &Reply::Held)?;
    loop {
        check_deadline(deadline)?;
        let command = match input.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(ClientInput::Command(command)) => command,
            Ok(ClientInput::Error(error)) => return Err(error),
            Err(mpsc::RecvTimeoutError::Disconnected) => return backend.stop(),
            _ => return Err(refused()),
        };
        match command {
            ClientCommand::Release => {
                backend.release(deadline)?;
                write_frame(&mut output, &Reply::Released)?;
            }
            ClientCommand::Renew {
                lease_id,
                lifetime_ms,
            } => {
                let renewed =
                    renewal_deadline(&lease_id, &profile.lease_id, lifetime_ms, deadline)?;
                backend.renew(renewed)?;
                deadline = renewed;
                write_frame(&mut output, &Reply::Renewed)?;
            }
            ClientCommand::Observe => {
                let observation = backend.observe(deadline)?;
                write_frame(
                    &mut output,
                    &ClientObservation {
                        state: if observation.initialized {
                            "observed"
                        } else {
                            "waiting"
                        },
                        process_id: observation.process_id,
                        process_creation_filetime: observation.process_creation_filetime,
                    },
                )?;
            }
            ClientCommand::Stop => {
                backend.stop()?;
                return write_frame(&mut output, &Reply::Stopped);
            }
        }
    }
}

fn open_package(package: &Package) -> io::Result<VerifiedCommunityPackage> {
    VerifiedCommunityPackage::open(
        &package.executable,
        &CommunityPackagePins {
            executable: unhex(&package.image_sha256)?,
            openssl_crypto: unhex(&package.openssl_crypto_sha256)?,
            openssl_tls: unhex(&package.openssl_tls_sha256)?,
            pkcs11: unhex(&package.pkcs11_sha256)?,
            vc_runtime: unhex(&package.vc_runtime_sha256)?,
        },
        Duration::from_secs(8),
    )
}

fn write_peer(output: &mut impl Write, peer: WindowsCommunityPeerSample) -> io::Result<()> {
    write_frame(
        output,
        &Reply::Peer {
            client_id: peer.client_id,
            key_id: peer.key_id,
            peer_certificate_sha256: hex(&peer.peer_certificate_sha256),
            assigned_ip: peer.assigned_ip,
            process_id: peer.process_id,
            process_creation_filetime: peer.process_creation_filetime,
            received_bytes: peer.received_bytes,
            sent_bytes: peer.sent_bytes,
        },
    )
}

fn read_frame<T: serde::de::DeserializeOwned>(input: &mut impl Read) -> io::Result<Option<T>> {
    let mut length = [0u8; 4];
    if input.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    input.read_exact(&mut length[1..])?;
    let count = u32::from_le_bytes(length) as usize;
    if !(1..=MAX_FRAME).contains(&count) {
        return Err(refused());
    }
    let mut bytes = vec![0; count];
    input.read_exact(&mut bytes)?;
    let result = serde_json::from_slice(&bytes).map_err(|_| refused());
    bytes.fill(0);
    std::hint::black_box(&bytes);
    result.map(Some)
}

fn write_frame(output: &mut impl Write, reply: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(reply).map_err(|_| refused())?;
    if bytes.len() > MAX_FRAME {
        return Err(refused());
    }
    output.write_all(&(bytes.len() as u32).to_le_bytes())?;
    output.write_all(&bytes)?;
    output.flush()
}

fn valid_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
        && id != "00000000-0000-0000-0000-000000000000"
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> io::Result<[u8; N]> {
    if text.len() != 2 * N || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refused());
    }
    let mut bytes = [0; N];
    for (i, out) in bytes.iter_mut().enumerate() {
        *out = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| refused())?;
    }
    Ok(bytes)
}

fn renewal_deadline(
    lease_id: &str,
    expected: &str,
    lifetime_ms: u32,
    current: Instant,
) -> io::Result<Instant> {
    check_deadline(current)?;
    // The existing broker's active grant is at most 60 seconds. Keep the
    // worker bounded to it, including when confirmation shortens its stage.
    if lease_id != expected || !(1..=60_000).contains(&lifetime_ms) {
        return Err(refused());
    }
    Ok(Instant::now() + Duration::from_millis(u64::from(lifetime_ms)))
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Community native worker refused",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(json: &[u8]) -> Cursor<Vec<u8>> {
        let mut bytes = (json.len() as u32).to_le_bytes().to_vec();
        bytes.extend_from_slice(json);
        Cursor::new(bytes)
    }

    #[test]
    fn only_a_complete_bounded_command_is_decoded() {
        assert!(matches!(
            read_frame::<Command>(&mut frame(br#"{"operation":"admit"}"#)).unwrap(),
            Some(Command::Admit)
        ));
        assert!(
            read_frame::<Command>(&mut frame(br#"{"operation":"admit","operation":"stop"}"#))
                .is_err()
        );
        assert!(
            read_frame::<Command>(&mut frame(br#"{"operation":"bootstrap","challenge":"x"}"#))
                .is_err()
        );
        assert!(read_frame::<Command>(&mut Cursor::new([1u8, 128, 0, 0])).is_err());
        assert!(read_frame::<Command>(&mut Cursor::new([0u8, 0, 0, 0])).is_err());
        assert!(read_frame::<Command>(&mut Cursor::new([10u8, 0, 0, 0, b'{'])).is_err());
    }

    #[test]
    fn renewal_cannot_replace_the_lease_or_exceed_the_active_grant() {
        let now = Instant::now();
        let current = now + Duration::from_secs(30);
        assert!(renewal_deadline("current", "current", 60_000, current).is_ok());
        assert!(renewal_deadline("other", "current", 30_000, current).is_err());
        assert!(renewal_deadline("current", "current", 60_001, current).is_err());
        assert!(renewal_deadline("current", "current", 0, current).is_err());
        assert!(renewal_deadline("current", "current", 30_000, now).is_err());
    }

    #[test]
    fn an_unanswered_private_pipe_expires() {
        let (_sender, pending) = mpsc::sync_channel(1);
        assert!(
            matches!(receive(&pending, Instant::now()+Duration::from_millis(5)), Err(error) if error.kind()==io::ErrorKind::TimedOut)
        );
    }
}
