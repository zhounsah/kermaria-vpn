//! Windows Community client with an owned, authenticated management channel.
//! The Agent separately owns the interface, the endpoint route and the grant.
use crate::{
    windows_community_observation::{Channel, Command},
    windows_community_package::VerifiedCommunityPackage,
    windows_community_process::Process,
    windows_community_server::{
        config_path, pinned_public_file, start_configured, valid_guid, OpenVpnPublicFile,
    },
    windows_image::{check_deadline, read_bounded, PinnedFile},
    windows_preflight::sha256,
    windows_tcp_observation::observe_peer,
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub struct WindowsCommunityClientProfile {
    pub endpoint: SocketAddrV4,
    pub assigned_ip: Ipv4Addr,
    pub tap_guid: String,
    pub local_certificate_thumbprint: [u8; 20],
    pub server_certificate_sha256: [u8; 32],
    pub server_ca: OpenVpnPublicFile,
    pub server_crl: OpenVpnPublicFile,
    pub stage_credentials_file: PathBuf,
    pub lease_id: String,
    pub stage_secret_sha256: [u8; 32],
}

impl WindowsCommunityClientProfile {
    pub fn configuration(&self) -> io::Result<String> {
        if self.endpoint.port() == 0
            || !self.endpoint.ip().is_private()
            || !self.assigned_ip.is_private()
            || !valid_guid(&self.tap_guid)
            || !valid_guid(&self.lease_id)
            || self.local_certificate_thumbprint == [0; 20]
            || self.server_certificate_sha256 == [0; 32]
            || self.stage_secret_sha256 == [0; 32]
            || self.server_ca.path == self.server_crl.path
            || self.stage_credentials_file == self.server_ca.path
            || self.stage_credentials_file == self.server_crl.path
        {
            return Err(refused());
        }
        let ca = config_path(&self.server_ca.path)?;
        let crl = config_path(&self.server_crl.path)?;
        let credentials = config_path(&self.stage_credentials_file)?;
        let tap = self.tap_guid.to_ascii_uppercase();
        let server_pin = self
            .server_certificate_sha256
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let local = self
            .local_certificate_thumbprint
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>();
        let endpoint = self.endpoint.ip();
        let port = self.endpoint.port();
        Ok(format!(
            "client\ndev tun\nwindows-driver tap-windows6\ndisable-dco\ntopology subnet\n\
             dev-node '{{{tap}}}'\nproto udp4\nnobind\nremote {endpoint} {port}\n\
             tls-version-min 1.3\ntls-version-max 1.3\nremote-cert-tls server\n\
             ca '{ca}'\ncrl-verify '{crl}'\npeer-fingerprint {server_pin}\n\
             cryptoapicert \"THUMB:{local}\"\nauth-user-pass '{credentials}'\nauth-nocache\nauth-retry none\n\
             data-ciphers AES-256-GCM\nallow-compression no\nroute-nopull\npull-filter reject \"ifconfig-ipv6\"\nscript-security 1\n"
        ))
    }
}

pub struct HeldWindowsCommunityClient {
    child: Process,
    package: VerifiedCommunityPackage,
    channel: Channel,
    deadline: Instant,
    released: bool,
    _profile: PinnedFile,
    _ca: PinnedFile,
    _crl: PinnedFile,
    _credentials: PinnedFile,
}

pub struct WindowsCommunityClientObservation {
    pub initialized: bool,
    pub process_id: u32,
    pub process_creation_filetime: u64,
}

impl HeldWindowsCommunityClient {
    /// The caller verifies the signed stage, the selected TAP and the protected
    /// underlay before starting. The client cannot push application routes.
    pub fn start(
        package: VerifiedCommunityPackage,
        profile_file: &Path,
        expected: &WindowsCommunityClientProfile,
        deadline: Instant,
        check_underlay: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Self> {
        check_deadline(deadline)?;
        let startup = deadline.min(Instant::now() + Duration::from_secs(10));
        let mut profile = PinnedFile::open(profile_file, 16 * 1024, startup)?;
        if read_bounded(&mut profile, 16 * 1024, startup)? != expected.configuration()?.as_bytes() {
            return Err(refused());
        }
        let ca = pinned_public_file(&expected.server_ca, startup)?;
        let crl = pinned_public_file(&expected.server_crl, startup)?;
        let mut credentials = PinnedFile::open(&expected.stage_credentials_file, 128, startup)?;
        let mut bytes = read_bounded(&mut credentials, 128, startup)?;
        let result = check_credentials(&bytes, expected);
        bytes.fill(0);
        std::hint::black_box(&bytes);
        result?;
        let (child, stream) =
            start_configured(&package, profile_file, startup, false, check_underlay)?;
        Ok(Self {
            child,
            package,
            channel: Channel::for_client(stream, expected.assigned_ip),
            deadline,
            released: false,
            _profile: profile,
            _ca: ca,
            _crl: crl,
            _credentials: credentials,
        })
    }

    pub fn release(&mut self, deadline: Instant) -> io::Result<()> {
        let until = self.deadline.min(deadline);
        let result = (|| {
            if self.released {
                return Err(refused());
            }
            self.released = true;
            self.check_process()?;
            self.channel.command(Command::StateOn, until, unix_now)?;
            self.channel.command(Command::LogOn, until, unix_now)?;
            self.channel.command(Command::Release, until, unix_now)?;
            self.check_process()
        })();
        if result.is_err() {
            self.child.stop()?;
        }
        result
    }

    /// Requires observed TLS 1.3, the negotiated cipher and the exact signed
    /// IPv4 from the same Community process. The caller still checks the
    /// actual adapter and completes mTLS broker confirmation over it.
    pub fn observe(&mut self, deadline: Instant) -> io::Result<WindowsCommunityClientObservation> {
        let until = deadline.min(self.deadline);
        let result = (|| {
            self.check_process()?;
            self.channel.command(Command::State, until, unix_now)?;
            self.check_process()?;
            Ok(WindowsCommunityClientObservation {
                initialized: self.channel.evidence.ready(),
                process_id: self.child.pid(),
                process_creation_filetime: self
                    .child
                    .observed_creation_time(self.package.path())?,
            })
        })();
        if result.is_err() {
            self.child.stop()?;
        }
        result
    }

    pub(crate) fn renew(&mut self, deadline: Instant) -> io::Result<()> {
        let until = self.deadline.min(deadline);
        let observation = self.observe(until)?;
        check_deadline(deadline)?;
        if !observation.initialized {
            self.child.stop()?;
            return Err(refused());
        }
        self.deadline = deadline;
        Ok(())
    }

    fn check_process(&self) -> io::Result<()> {
        check_deadline(self.deadline)?;
        observe_peer(self.channel.stream(), self.child.pid(), || {
            self.child.identity(self.package.path())
        })
        .map(|_| ())
    }

    pub fn stop(self) -> io::Result<()> {
        self.child.stop()
    }
}

fn check_credentials(bytes: &[u8], expected: &WindowsCommunityClientProfile) -> io::Result<()> {
    let candidate = bytes.strip_suffix(b"\n").ok_or_else(refused)?;
    let (login, secret) = candidate.split_at(36.min(candidate.len()));
    let secret = secret.strip_prefix(b"\n").ok_or_else(refused)?;
    if login != expected.lease_id.as_bytes()
        || secret.len() != 43
        || sha256(secret)? != expected.stage_secret_sha256
    {
        return Err(refused());
    }
    Ok(())
}

fn unix_now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| refused())
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Windows Community client profile or stage refused",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> WindowsCommunityClientProfile {
        WindowsCommunityClientProfile {
            endpoint: "192.168.10.4:11940".parse().unwrap(),
            assigned_ip: "10.40.2.17".parse().unwrap(),
            tap_guid: "d9914350-79be-4013-a81f-284422f607bd".into(),
            local_certificate_thumbprint: [0xcc; 20],
            server_certificate_sha256: [0xee; 32],
            server_ca: OpenVpnPublicFile {
                path: "C:/fixture/authority.pem".into(),
                sha256: [2; 32],
            },
            server_crl: OpenVpnPublicFile {
                path: "C:/fixture/revoked.pem".into(),
                sha256: [3; 32],
            },
            stage_credentials_file: "C:/fixture/stage".into(),
            lease_id: "d9914350-79be-4013-a81f-284422f607be".into(),
            stage_secret_sha256: sha256(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        }
    }

    #[test]
    fn exact_profile_keeps_peer_pin_and_local_certificate_separate() {
        let config = profile().configuration().unwrap();
        assert!(config.contains("peer-fingerprint EE:EE:EE"));
        assert!(config.contains("cryptoapicert \"THUMB:CCCCCCCC"));
        assert!(config.contains("route-nopull\n") && config.contains("remote-cert-tls server\n"));
        assert!(!config.contains("LAB_ONLY"));
    }

    #[test]
    fn credentials_must_match_exactly_the_lease_and_stage_hash() {
        let p = profile();
        let credential = format!("{}\n{}\n", p.lease_id, "A".repeat(43));
        assert!(check_credentials(credential.as_bytes(), &p).is_ok());
        assert!(check_credentials(credential.replace('A', "B").as_bytes(), &p).is_err());
        assert!(
            check_credentials(credential.replace("d9914350", "b9914350").as_bytes(), &p).is_err()
        );
        assert!(check_credentials(format!("{credential}\n").as_bytes(), &p).is_err());
    }
}
