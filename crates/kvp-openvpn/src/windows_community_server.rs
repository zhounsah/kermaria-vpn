//! Windows Community server process held behind the authenticated management channel.
//! The caller (the native gateway) still owns the verified stage, interface and WFP.
use crate::{
    client_auth::{PendingPeer, StageCredentialField},
    single_peer_admission::{read_live_peer, EstablishedPeer, SinglePeerAdmission},
    windows_community_management::{authenticate_held, line},
    windows_community_package::{VerifiedCommunityPackage, IMAGE_DEPENDENCIES},
    windows_community_password::Password,
    windows_community_process::{self, Process},
    windows_image::{check_deadline, read_bounded, PinnedFile},
    windows_job::KillJob,
    windows_lab::ExclusiveLoopbackListener,
    windows_preflight::sha256,
    windows_tcp_observation::observe_peer,
};
use std::{
    io::{self, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_CERTIFICATE_FILE: u64 = 4 * 1024 * 1024;
const MAX_PROFILE: u64 = 16 * 1024;

pub struct OpenVpnPublicFile {
    pub path: PathBuf,
    pub sha256: [u8; 32],
}

/// All values are explicit provisioned inputs. The certificate thumbprint
/// selects the local key in Windows. It never authenticates the remote peer.
pub struct WindowsCommunityServerProfile {
    pub listen: SocketAddrV4,
    pub gateway: Ipv4Addr,
    pub prefix_length: u8,
    pub tap_guid: String,
    pub local_certificate_thumbprint: [u8; 20],
    pub client_ca: OpenVpnPublicFile,
    pub client_crl: OpenVpnPublicFile,
}

impl WindowsCommunityServerProfile {
    pub fn configuration(&self) -> io::Result<String> {
        if self.listen.port() == 0
            || !self.listen.ip().is_private()
            || !self.gateway.is_private()
            || self.listen.ip() == &self.gateway
            || !(1..=30).contains(&self.prefix_length)
            || !valid_guid(&self.tap_guid)
            || self.local_certificate_thumbprint == [0; 20]
            || self.client_ca.path == self.client_crl.path
        {
            return Err(refused());
        }
        let prefix_mask = u32::MAX << (32 - self.prefix_length);
        let host = u32::from(self.gateway) & !prefix_mask;
        if host == 0
            || host == !prefix_mask
            || u32::from(*self.listen.ip()) & prefix_mask == u32::from(self.gateway) & prefix_mask
        {
            return Err(refused());
        }
        let mask = Ipv4Addr::from(prefix_mask);
        let local = self.listen.ip();
        let port = self.listen.port();
        let gateway = self.gateway;
        let tap = &self.tap_guid;
        let cert: String = self
            .local_certificate_thumbprint
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let ca = config_path(&self.client_ca.path)?;
        let crl = config_path(&self.client_crl.path)?;
        Ok(format!(
            "mode server\ntls-server\ndh none\ndev tun\ndev-node '{{{tap}}}'\n\
             windows-driver tap-windows6\ndisable-dco\ntopology subnet\nproto udp4\n\
             local {local}\nport {port}\nifconfig {gateway} {mask}\nmax-clients 1\n\
             cryptoapicert \"THUMB:{cert}\"\nca '{ca}'\ncrl-verify '{crl}'\n\
             remote-cert-tls client\nverify-client-cert require\ntls-version-min 1.3\ntls-version-max 1.3\n\
             data-ciphers AES-256-GCM\nallow-compression no\nroute-noexec\nscript-security 1\nverb 3\n"
        ))
    }
}

pub(crate) fn valid_guid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        && value != "00000000-0000-0000-0000-000000000000"
}

pub(crate) fn config_path(path: &Path) -> io::Result<String> {
    let path = path.to_str().ok_or_else(refused)?.replace('\\', "/");
    if path.len() < 4
        || path.len() > 1024
        || !path.as_bytes()[0].is_ascii_alphabetic()
        || &path.as_bytes()[1..3] != b":/"
        || path
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b) || matches!(b, b'\'' | b'"'))
    {
        return Err(refused());
    }
    Ok(path)
}

pub(crate) fn pinned_public_file(
    file: &OpenVpnPublicFile,
    deadline: Instant,
) -> io::Result<PinnedFile> {
    let mut pinned = PinnedFile::open(&file.path, MAX_CERTIFICATE_FILE, deadline)?;
    if sha256(&read_bounded(
        &mut pinned,
        MAX_CERTIFICATE_FILE as usize,
        deadline,
    )?)? != file.sha256
    {
        return Err(refused());
    }
    Ok(pinned)
}

/// Owns the suspended-at-creation, job-contained server and an authenticated
/// loopback management channel. Dropping this value closes the server job.
pub struct HeldWindowsCommunityServer {
    child: Process,
    package: VerifiedCommunityPackage,
    _profile: PinnedFile,
    _ca: PinnedFile,
    _crl: PinnedFile,
    stream: TcpStream,
    released: bool,
    gateway: Ipv4Addr,
    prefix: u8,
    peer: Option<EstablishedPeer>,
}

/// Sample produced by the owned OpenVPN process. The gateway must still
/// check its actual native interface and its signed data permission.
pub struct WindowsCommunityPeerSample {
    pub client_id: u32,
    pub key_id: u32,
    pub assigned_ip: Ipv4Addr,
    pub peer_certificate_sha256: [u8; 32],
    pub process_id: u32,
    pub process_creation_filetime: u64,
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

impl HeldWindowsCommunityServer {
    /// The caller must own the pre-provisioned TAP resource and check the
    /// existing deny-by-default baseline before starting this operation.
    /// No profile is generated or accepted unless its bytes exactly match the
    /// typed settings. None of the management commands are supplied by callers.
    pub fn start(
        package: VerifiedCommunityPackage,
        profile_file: &Path,
        expected: &WindowsCommunityServerProfile,
        deadline: Instant,
        check_baseline: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Self> {
        check_deadline(deadline)?;
        let deadline = deadline.min(Instant::now() + Duration::from_secs(10));
        let mut profile = PinnedFile::open(profile_file, MAX_PROFILE, deadline)?;
        let bytes = read_bounded(&mut profile, MAX_PROFILE as usize, deadline)?;
        if bytes != expected.configuration()?.as_bytes() {
            return Err(refused());
        }
        let ca = pinned_public_file(&expected.client_ca, deadline)?;
        let crl = pinned_public_file(&expected.client_crl, deadline)?;
        let (child, stream) =
            start_configured(&package, profile_file, deadline, true, check_baseline)?;
        Ok(Self {
            child,
            package,
            _profile: profile,
            _ca: ca,
            _crl: crl,
            stream,
            released: false,
            gateway: expected.gateway,
            prefix: expected.prefix_length,
            peer: None,
        })
    }

    /// Starts certificate negotiation and answers the first Community request.
    /// The caller supplies the same live signed stage and actual bootstrap
    /// check. Success observes the Community client and address, without granting data-plane access.
    pub fn admit_one_peer(
        &mut self,
        admission: &mut SinglePeerAdmission,
        deadline: Instant,
        stage_credentials: impl FnMut(StageCredentialField, &str) -> bool,
        check_current_stage: impl FnOnce(&PendingPeer, Ipv4Addr, u32, u64) -> io::Result<()>,
    ) -> io::Result<WindowsCommunityPeerSample> {
        let assigned = admission.assigned_ip();
        let mask = u32::MAX << (32 - self.prefix);
        if self.released
            || assigned == self.gateway
            || u32::from(assigned) & mask != u32::from(self.gateway) & mask
            || admission.netmask() != Ipv4Addr::from(mask)
        {
            self.child.stop()?;
            return Err(refused());
        }
        self.released = true;
        match self.admit_one_peer_inner(admission, deadline, stage_credentials, check_current_stage)
        {
            Ok(peer) => {
                self.peer = Some(peer);
                self.observe_peer(deadline)
            }
            Err(error) => {
                self.child.stop()?;
                Err(error)
            }
        }
    }

    fn admit_one_peer_inner(
        &mut self,
        admission: &mut SinglePeerAdmission,
        deadline: Instant,
        stage_credentials: impl FnMut(StageCredentialField, &str) -> bool,
        check_current_stage: impl FnOnce(&PendingPeer, Ipv4Addr, u32, u64) -> io::Result<()>,
    ) -> io::Result<EstablishedPeer> {
        check_deadline(deadline)?;
        observe_peer(&self.stream, self.child.pid(), || {
            self.child.identity(self.package.path())
        })?;
        self.stream.set_write_timeout(Some(
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))?;
        self.stream.write_all(b"hold release\n")?;
        if line(&mut self.stream, deadline)? != "SUCCESS: hold release succeeded" {
            return Err(refused());
        }
        let header = line(&mut self.stream, deadline)?;
        if !header.starts_with(">CLIENT:CONNECT,") {
            return Err(refused());
        }
        // Keep reads of the complete atomic block under a single absolute deadline.
        let mut reader = BufReader::with_capacity(
            1,
            TimedStream {
                stream: &self.stream,
                deadline,
            },
        );
        let peer = PendingPeer::read(&header, &mut reader, stage_credentials)?;
        observe_peer(&self.stream, self.child.pid(), || {
            self.child.identity(self.package.path())
        })?;
        let assigned = admission.assigned_ip();
        let pid = self.child.pid();
        let creation = self.child.observed_creation_time(self.package.path())?;
        if !admission.respond(peer, &mut self.stream, |pending, assigned| {
            check_current_stage(pending, assigned, pid, creation)
        })? {
            return Err(refused());
        }
        let mut reader = BufReader::with_capacity(
            1,
            TimedStream {
                stream: &self.stream,
                deadline,
            },
        );
        let observed = EstablishedPeer::observe(&mut reader, peer, assigned)?;
        observe_peer(&self.stream, self.child.pid(), || {
            self.child.identity(self.package.path())
        })?;
        Ok(observed)
    }

    /// Revalidate the exact selected client and address on the same socket.
    /// A disconnect or changed snapshot closes this owned backend.
    pub fn observe_peer(&mut self, deadline: Instant) -> io::Result<WindowsCommunityPeerSample> {
        let result = self.read_peer(deadline);
        if result.is_err() {
            self.peer = None;
            self.child.stop()?;
        }
        result
    }

    fn read_peer(&mut self, deadline: Instant) -> io::Result<WindowsCommunityPeerSample> {
        let peer = self.peer.as_ref().ok_or_else(refused)?;
        check_deadline(deadline)?;
        observe_peer(&self.stream, self.child.pid(), || {
            self.child.identity(self.package.path())
        })?;
        let mut writer = self.stream.try_clone()?;
        writer.set_write_timeout(Some(
            deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))?;
        let mut reader = BufReader::with_capacity(
            1,
            TimedStream {
                stream: &self.stream,
                deadline,
            },
        );
        let counts = read_live_peer(&mut reader, &mut writer, peer)?;
        observe_peer(&self.stream, self.child.pid(), || {
            self.child.identity(self.package.path())
        })?;
        Ok(WindowsCommunityPeerSample {
            client_id: peer.client_id(),
            key_id: peer.key_id(),
            assigned_ip: peer.assigned_ip(),
            peer_certificate_sha256: *peer.peer_certificate_sha256(),
            process_id: self.child.pid(),
            process_creation_filetime: self.child.observed_creation_time(self.package.path())?,
            received_bytes: counts.received_bytes,
            sent_bytes: counts.sent_bytes,
        })
    }

    pub fn stop(self) -> io::Result<()> {
        self.child.stop()
    }
}

pub(crate) fn start_configured(
    package: &VerifiedCommunityPackage,
    profile_file: &Path,
    deadline: Instant,
    server: bool,
    check_baseline: impl FnOnce() -> io::Result<()>,
) -> io::Result<(Process, TcpStream)> {
    let listener = ExclusiveLoopbackListener::bind()?;
    let job = KillJob::new()?;
    let mut secret = Password::create(deadline)?;
    let mode = if server {
        " --management-client-auth"
    } else {
        ""
    };
    let command = format!(
            "openvpn --config \"{}\" --management 127.0.0.1 {} \"{}\" --management-client --management-hold{mode}",
            config_path(profile_file)?, listener.port()?, config_path(&secret.path)?,
        );
    let system = windows_community_process::system_directory()?;
    check_baseline()?;
    check_deadline(deadline)?;
    let child = Process::spawn(job, package.path(), &command, &system)?;
    child.resume()?;
    let mut stream = loop {
        check_deadline(deadline)?;
        child.identity(package.path())?;
        match listener.accept() {
            Ok(stream) => break stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => return Err(error),
        }
    };
    stream.set_nonblocking(false)?;
    // Module names are already pinned by VerifiedCommunityPackage.
    let libraries = IMAGE_DEPENDENCIES.map(|name| (name, ""));
    authenticate_held(
        &mut stream,
        &child,
        package.path(),
        &libraries,
        &mut secret,
        deadline,
    )?;
    Ok((child, stream))
}

struct TimedStream<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}
impl Read for TimedStream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        check_deadline(self.deadline)?;
        self.stream.set_read_timeout(Some(
            self.deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1)),
        ))?;
        self.stream.read(bytes)
    }
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Windows Community profile or stage refused",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> WindowsCommunityServerProfile {
        WindowsCommunityServerProfile {
            listen: "192.168.10.4:11940".parse().unwrap(),
            gateway: "10.40.2.1".parse().unwrap(),
            prefix_length: 24,
            tap_guid: "d9914350-79be-4013-a81f-284422f607bd".into(),
            local_certificate_thumbprint: [1; 20],
            client_ca: OpenVpnPublicFile {
                path: "C:/fixture/authority.pem".into(),
                sha256: [2; 32],
            },
            client_crl: OpenVpnPublicFile {
                path: "C:/fixture/revoked.pem".into(),
                sha256: [3; 32],
            },
        }
    }

    #[test]
    fn exact_windows_server_profile_has_no_dynamic_address_pool() {
        let config = profile().configuration().unwrap();
        for required in [
            "local 192.168.10.4",
            "port 11940",
            "ifconfig 10.40.2.1 255.255.255.0",
            "verify-client-cert require",
            "remote-cert-tls client",
            "crl-verify 'C:/fixture/revoked.pem'",
            "tls-version-min 1.3",
            "route-noexec",
            "max-clients 1",
        ] {
            assert!(config.lines().any(|line| line == required), "{required}");
        }
        assert!(!config.contains("ifconfig-pool"));
        assert!(!config.contains("client-connect"));
        assert!(!config.contains("LAB_ONLY"));
    }

    #[test]
    fn ambiguous_bind_and_configuration_tokens_are_refused() {
        let mut p = profile();
        p.listen = "10.40.2.2:11940".parse().unwrap();
        assert!(p.configuration().is_err());
        let mut p = profile();
        p.gateway = "10.40.2.0".parse().unwrap();
        assert!(p.configuration().is_err());
        let mut p = profile();
        p.client_ca.path = "C:/fixture/other.pem'\nup anything".into();
        assert!(p.configuration().is_err());
        let mut p = profile();
        p.tap_guid = "device name".into();
        assert!(p.configuration().is_err());
    }
}
