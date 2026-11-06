//! Prévol Windows LAB_ONLY borné. Aucun processus n'est lancé, aucun octet
//! management n'est échangé ; même un prévol réussi reste Unsupported.
use crate::windows_job::KillJob;
use crate::windows_lab::ExclusiveLabListener;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, Prefix};
use std::time::{Duration, Instant};

/// Gabarit inerte strict : pas d'inclusion, remote, script, plugin ou secret.
/// Il n'est pas qualifié comme configuration OpenVPN exécutable. Le futur
/// lanceur devrait ajouter son canal management et une ancre TLS publique.
pub const HOLD_CONFIG: &str = "# LAB_ONLY Kermaria VPN HOLD preflight\ndev null\ntls-client\npull\nauth-user-pass\nbind\nroute-noexec\nifconfig-noexec\nmanagement-hold\nmanagement-query-passwords\n";

pub(crate) const BLOCKED_REASON: &str = "Windows OpenVPN launch blocked: unqualified executable/dependencies, management authentication and atomic job launch; windows_preflight::prepare provides bounded diagnostics only";

pub struct PreflightConfig<'a> {
    pub lab_only: &'a str,
    pub executable: &'a Path,
    /// Empreinte attendue fournie par l'opérateur, pas une ancre de confiance.
    pub executable_sha256: [u8; 32],
    pub configuration: &'a Path,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchBlocker {
    /// Une empreinte de l'EXE n'atteste pas sa maintenance ni ses DLL/imports.
    ExecutableAndDependencyTrustUnavailable,
    /// Loopback exclusif + PID de bind ne sont pas une authentification mutuelle.
    AuthenticatedManagementUnavailable,
    /// Pas de création atomiquement attachée au job, qualifiée pour OpenVPN.
    AtomicContainedLaunchUnqualified,
}

/// Ressources réservées jusqu'à abandon/consommation : fichiers ouverts sans
/// partage écriture/suppression, listener exclusif, job kill-on-close vide.
/// Aucun constructeur public ne permet de contourner les contrôles.
pub struct BlockedPreflight {
    _executable: File,
    _configuration: File,
    listener: ExclusiveLabListener,
    _job: KillJob,
}

impl BlockedPreflight {
    pub fn reserved_port(&self) -> io::Result<u16> {
        self.listener.port()
    }

    pub fn blockers(&self) -> [LaunchBlocker; 3] {
        [
            LaunchBlocker::ExecutableAndDependencyTrustUnavailable,
            LaunchBlocker::AuthenticatedManagementUnavailable,
            LaunchBlocker::AtomicContainedLaunchUnqualified,
        ]
    }

    /// Consomme et ferme les réservations. Ne lance jamais OpenVPN, même avec
    /// la feature test-backend. Aucun booléen d'opérateur ne lève ce refus.
    pub fn supervise(self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, BLOCKED_REASON))
    }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "LAB_ONLY preflight timeout",
        ))
    } else {
        Ok(())
    }
}

fn open_pinned(path: &Path, max: u64) -> io::Result<File> {
    // Refus des chemins relatifs, UNC, device/verbatim, ADS et traversées.
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
        || parts.next() != Some(Component::RootDir)
        || parts.any(|c| !matches!(c, Component::Normal(n) if !n.to_string_lossy().contains(':')))
    {
        return Err(denied("conventional absolute local path required"));
    }
    // Ces relevés ne sont pas atomiques avec open : ce prévol ne peut donc pas
    // attester les ancêtres face à un attaquant local. Il n'autorise pas spawn.
    for ancestor in path.ancestors() {
        if std::fs::symlink_metadata(ancestor)?.file_attributes() & 0x400 != 0 {
            return Err(denied("reparse path refused"));
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ seulement : ni écriture ni suppression
        .custom_flags(0x0020_0000) // FILE_FLAG_OPEN_REPARSE_POINT
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() == 0 || meta.len() > max
    {
        return Err(denied("invalid preflight file type or size"));
    }
    Ok(file)
}

fn read_bounded(file: &mut File, max: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 16 * 1024];
    loop {
        check_deadline(deadline)?;
        // Un octet au-delà de la limite permet de détecter tout dépassement.
        let remaining = (max + 1 - bytes.len()).min(chunk.len());
        let n = file.read(&mut chunk[..remaining])?;
        if n == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.len() > max {
            return Err(denied("preflight file grew beyond size limit"));
        }
    }
}

/// Contrôles et réservations locaux, sans signature Authenticode, exécution ni
/// réseau distant. Délai coopératif : les appels fichiers/CNG/OS synchrones ne
/// sont pas annulables ; ce n'est pas une échéance temps réel stricte.
pub fn prepare(config: &PreflightConfig<'_>) -> io::Result<BlockedPreflight> {
    if config.lab_only != "LAB_ONLY"
        || config.timeout.is_zero()
        || config.timeout > Duration::from_secs(10)
        || !config
            .executable
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid LAB_ONLY preflight configuration",
        ));
    }
    let deadline = Instant::now() + config.timeout;
    let mut executable = open_pinned(config.executable, 128 * 1024 * 1024)?;
    check_deadline(deadline)?;
    // Allocation et lectures bornées, y compris si le fichier change hors de
    // notre modèle (autre handle déjà ouvert, mapping ou accès privilégié).
    let bytes = read_bounded(&mut executable, 128 * 1024 * 1024, deadline)?;
    check_deadline(deadline)?;
    if sha256(&bytes)? != config.executable_sha256 {
        return Err(denied("executable digest mismatch"));
    }
    drop(bytes);
    let mut configuration = open_pinned(config.configuration, 1024)?;
    let bytes = read_bounded(&mut configuration, 1024, deadline)?;
    if bytes != HOLD_CONFIG.as_bytes() {
        return Err(denied("only exact inert LAB_ONLY HOLD template accepted"));
    }
    check_deadline(deadline)?;
    let job = KillJob::new()?;
    let listener = ExclusiveLabListener::bind()?;
    check_deadline(deadline)?;
    Ok(BlockedPreflight {
        _executable: executable,
        _configuration: configuration,
        listener,
        _job: job,
    })
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        handle: *mut *mut std::ffi::c_void,
        name: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptHash(
        algorithm: *mut std::ffi::c_void,
        secret: *const u8,
        secret_len: u32,
        input: *const u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(handle: *mut std::ffi::c_void, flags: u32) -> i32;
}

/// SHA-256 fourni par Windows CNG ; aucune primitive cryptographique locale.
fn sha256(bytes: &[u8]) -> io::Result<[u8; 32]> {
    struct Algorithm(*mut std::ffi::c_void);
    impl Drop for Algorithm {
        fn drop(&mut self) {
            unsafe {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
    let length = u32::try_from(bytes.len()).map_err(|_| denied("hash input too large"))?;
    let mut raw = std::ptr::null_mut();
    let name = [
        b'S' as u16,
        b'H' as u16,
        b'A' as u16,
        b'2' as u16,
        b'5' as u16,
        b'6' as u16,
        0,
    ];
    if unsafe { BCryptOpenAlgorithmProvider(&mut raw, name.as_ptr(), std::ptr::null(), 0) } < 0 {
        return Err(io::Error::other("CNG SHA256 provider unavailable"));
    }
    let algorithm = Algorithm(raw);
    let mut digest = [0; 32];
    if unsafe {
        BCryptHash(
            algorithm.0,
            std::ptr::null(),
            0,
            bytes.as_ptr(),
            length,
            digest.as_mut_ptr(),
            32,
        )
    } < 0
    {
        return Err(io::Error::other("CNG SHA256 failed"));
    }
    Ok(digest)
}
