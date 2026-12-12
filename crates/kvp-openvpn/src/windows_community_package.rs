//! Windows validation for an administrator-selected external Community package.
//! The caller supplies the approved hashes. Package validation and the version
//! probe do not grant any authority to launch a tunnel.
use crate::{
    windows_image::{
        cached_authenticode, check_deadline, read_bounded, require_amd64_executable, PinnedFile,
    },
    windows_preflight::sha256,
    windows_probe::{self, ProbeConfig},
};
use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const EXECUTABLE_LIMIT: u64 = 128 * 1024 * 1024;
const DEPENDENCY_LIMIT: u64 = 16 * 1024 * 1024;
pub(crate) const IMAGE_DEPENDENCIES: [&str; 4] = [
    "libcrypto-3-x64.dll",
    "libssl-3-x64.dll",
    "libpkcs11-helper-1.dll",
    "vcruntime140.dll",
];

pub struct CommunityPackagePins {
    pub executable: [u8; 32],
    pub openssl_crypto: [u8; 32],
    pub openssl_tls: [u8; 32],
    pub pkcs11: [u8; 32],
    pub vc_runtime: [u8; 32],
}

/// Files and ancestors are pinned until this value is released. It cannot
/// supervise sessions, attest a driver, or authenticate to a gateway.
pub struct VerifiedCommunityPackage {
    path: PathBuf,
    _image: PinnedFile,
    _dependencies: Vec<PinnedFile>,
}

impl VerifiedCommunityPackage {
    #[cfg(feature = "community-runtime")]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub fn open(
        executable: &Path,
        pins: &CommunityPackagePins,
        timeout: Duration,
    ) -> io::Result<Self> {
        if timeout.is_zero() || timeout > Duration::from_secs(10) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let deadline = Instant::now() + timeout;
        let image = pin_executable(executable, pins.executable, deadline)?;
        let dependency_pins = [
            pins.openssl_crypto,
            pins.openssl_tls,
            pins.pkcs11,
            pins.vc_runtime,
        ];
        let directory = executable.parent().ok_or_else(refused)?;
        let dependencies = pin_dependencies(directory, dependency_pins, deadline)?;
        Ok(Self {
            path: executable.to_owned(),
            _image: image,
            _dependencies: dependencies,
        })
    }

    /// Run the exact pinned image with only --version. The reported events
    /// contain no file path, configuration or unauthenticated backend text.
    pub fn probe_version(
        &self,
        timeout: Duration,
        audit: impl FnMut(windows_probe::Event),
    ) -> io::Result<()> {
        windows_probe::probe_isolated(
            &ProbeConfig {
                executable: &self.path,
                timeout,
            },
            audit,
        )
    }
}

pub(crate) fn pin_executable(
    executable: &Path,
    pin: [u8; 32],
    deadline: Instant,
) -> io::Result<PinnedFile> {
    if !executable
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("openvpn.exe"))
    {
        return Err(refused());
    }
    let mut image = PinnedFile::open(executable, EXECUTABLE_LIMIT, deadline)?;
    let bytes = read_bounded(&mut image, EXECUTABLE_LIMIT as usize, deadline)?;
    if sha256(&bytes)? != pin {
        return Err(refused());
    }
    require_amd64_executable(&bytes)?;
    drop(bytes);
    if cached_authenticode(&image, executable, deadline)? != 0 {
        return Err(refused());
    }
    Ok(image)
}

pub(crate) fn pin_dependencies(
    directory: &Path,
    pins: [[u8; 32]; 4],
    deadline: Instant,
) -> io::Result<Vec<PinnedFile>> {
    for (index, entry) in std::fs::read_dir(directory)?.enumerate() {
        check_deadline(deadline)?;
        if index >= 128 {
            return Err(refused());
        }
        let name = entry?
            .file_name()
            .to_str()
            .ok_or_else(refused)?
            .to_ascii_lowercase();
        if name.ends_with(".local")
            || name.ends_with(".manifest")
            || (name.ends_with(".dll")
                && !IMAGE_DEPENDENCIES.contains(&name.as_str())
                && !["libopenvpn_plap.dll", "openvpnservmsg.dll"].contains(&name.as_str()))
        {
            return Err(refused());
        }
    }

    let mut pinned = Vec::with_capacity(IMAGE_DEPENDENCIES.len());
    for (name, pin) in IMAGE_DEPENDENCIES.into_iter().zip(pins) {
        let path = directory.join(name);
        let mut file = PinnedFile::open(&path, DEPENDENCY_LIMIT, deadline)?;
        if sha256(&read_bounded(
            &mut file,
            DEPENDENCY_LIMIT as usize,
            deadline,
        )?)? != pin
            || cached_authenticode(&file, &path, deadline)? != 0
        {
            return Err(refused());
        }
        pinned.push(file);
    }
    Ok(pinned)
}

fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Community package verification failed",
    )
}
