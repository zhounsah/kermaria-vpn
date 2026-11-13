//! Prévol Windows LAB_ONLY borné. Aucun processus n'est lancé, aucun octet
//! management n'est échangé ; même un prévol réussi reste Unsupported.
use crate::windows_image::{
    cached_authenticode, check_deadline, read_bounded, require_amd64_executable, PinnedFile,
};
use crate::windows_job::KillJob;
use crate::windows_lab::ExclusiveLabListener;
use std::io;
use std::path::Path;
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

/// Entrée du diagnostic de la vraie image Community. Aucun profil ni argument
/// OpenVPN libre, aucune socket management acceptée, aucun lancement possible.
pub struct CommunityPreflightConfig<'a> {
    pub lab_only: &'a str,
    pub executable: &'a Path,
    /// Pin externe de l'opérateur : ce n'est pas une autorité produit.
    pub executable_sha256: [u8; 32],
    pub timeout: Duration,
}

/// Observations locales conservées tant que les handles restent détenus.
/// Ne qualifie ni l'éditeur attendu, ni les DLL, ni un processus OpenVPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageObservation {
    PinnedAmd64WithMatchingDigestAndCachedAuthenticode,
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
    _executable: PinnedFile,
    _configuration: Option<PinnedFile>,
    listener: ExclusiveLabListener,
    _job: KillJob,
    image_observation: Option<ImageObservation>,
}

impl BlockedPreflight {
    #[cfg(feature = "lab-probe")]
    pub(crate) fn into_community_lab_resources(
        self,
    ) -> io::Result<(PinnedFile, ExclusiveLabListener, KillJob)> {
        if self.image_observation.is_none() || self._configuration.is_some() {
            return Err(denied("Community image observation required"));
        }
        Ok((self._executable, self.listener, self._job))
    }

    pub fn image_observation(&self) -> Option<ImageObservation> {
        self.image_observation
    }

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
    let mut executable = PinnedFile::open(config.executable, 128 * 1024 * 1024, deadline)?;
    check_deadline(deadline)?;
    // Allocation et lectures bornées, y compris si le fichier change hors de
    // notre modèle (autre handle déjà ouvert, mapping ou accès privilégié).
    let bytes = read_bounded(&mut executable, 128 * 1024 * 1024, deadline)?;
    check_deadline(deadline)?;
    if sha256(&bytes)? != config.executable_sha256 {
        return Err(denied("executable digest mismatch"));
    }
    drop(bytes);
    let mut configuration = PinnedFile::open(config.configuration, 1024, deadline)?;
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
        _configuration: Some(configuration),
        listener,
        _job: job,
        image_observation: None,
    })
}

/// Prépare la frontière de lancement du vrai Community Windows, puis s'arrête
/// avant création de processus. Même signature acceptée + hash attendu ne
/// lèvent aucun des trois blocages. Délai absolu coopératif, jamais renouvelé.
/// Aucun accès réseau de vérification Authenticode n'est demandé au fournisseur.
pub fn prepare_community_held(
    config: &CommunityPreflightConfig<'_>,
) -> io::Result<BlockedPreflight> {
    if config.lab_only != "LAB_ONLY"
        || config.timeout.is_zero()
        || config.timeout > Duration::from_secs(10)
        || !config
            .executable
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("openvpn.exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Community LAB_ONLY preflight configuration",
        ));
    }
    let deadline = Instant::now() + config.timeout;
    let mut executable = PinnedFile::open(config.executable, 128 * 1024 * 1024, deadline)?;
    let bytes = read_bounded(&mut executable, 128 * 1024 * 1024, deadline)?;
    check_deadline(deadline)?;
    if sha256(&bytes)? != config.executable_sha256 {
        return Err(denied("executable digest mismatch"));
    }
    require_amd64_executable(&bytes)?;
    drop(bytes);
    if cached_authenticode(&executable, config.executable, deadline)? != 0 {
        return Err(denied(
            "cached Authenticode policy did not accept pinned image",
        ));
    }
    let job = KillJob::new()?;
    let listener = ExclusiveLabListener::bind()?;
    check_deadline(deadline)?;
    Ok(BlockedPreflight {
        _executable: executable,
        _configuration: None,
        listener,
        _job: job,
        image_observation: Some(
            ImageObservation::PinnedAmd64WithMatchingDigestAndCachedAuthenticode,
        ),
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
pub(crate) fn sha256(bytes: &[u8]) -> io::Result<[u8; 32]> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "opt-in signed non-Community fixture; read/copy only, never executed"]
    fn native_signed_noncommunity_image_remains_launch_blocked() {
        assert_eq!(
            std::env::var("KVP_OPENVPN_IMAGE_LAB").as_deref(),
            Ok("LAB_ONLY")
        );
        let source = std::path::PathBuf::from(
            std::env::var_os("KVP_OPENVPN_SIGNED_IMAGE").expect("existing signed image required"),
        );
        assert!(!source
            .file_name()
            .unwrap()
            .eq_ignore_ascii_case("openvpn.exe"));
        // Copie locale d'un EXE signé distinct, volontairement renommé : ce
        // test prouve aussi que nom/pin/signature ne sont pas une admission.
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("signed-image-diagnostic-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(self.0.join("openvpn.exe"));
                let _ = std::fs::remove_dir(&self.0);
            }
        }
        let fixture = Fixture(directory);
        let path = fixture.0.join("openvpn.exe");
        std::fs::copy(source, &path).unwrap();
        let digest = sha256(&std::fs::read(&path).unwrap()).unwrap();
        let config = CommunityPreflightConfig {
            lab_only: "LAB_ONLY",
            executable: &path,
            executable_sha256: digest,
            timeout: Duration::from_secs(10),
        };
        let gate = prepare_community_held(&config).unwrap();
        assert_eq!(
            gate.image_observation(),
            Some(ImageObservation::PinnedAmd64WithMatchingDigestAndCachedAuthenticode)
        );
        assert_eq!(gate.blockers().len(), 3);
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
        assert_eq!(
            gate.supervise().unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(std::fs::OpenOptions::new().write(true).open(&path).is_ok());
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&fixture.0).unwrap();
        println!("LAB_ONLY signed_fixture=non_community image_diagnostic=observed launch=blocked process_launched=false hold=unobserved");
    }
}
