//! Adaptateur natif Linux opt-in du cycle HOLD moteur vers le backend existant.
//! Aucun tunnel, script, profil libre ou libération HOLD. Le mTLS Kermaria reste
//! celui du moteur QUIC ; cette tranche n'atteste pas un mTLS OpenVPN produit.
#[cfg(target_os = "linux")]
mod network_baseline;
#[cfg(target_os = "linux")]
mod linux {
    use super::network_baseline::NetworkBaseline;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use kvp_openvpn::supervisor::{HeldBackend, LabConfig};
    use kvp_server::provider_runtime::HeldBackend as Backend;
    use std::{
        fs::{self, OpenOptions},
        io::{self, Read, Write},
        os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
        path::Path,
        time::Duration,
    };

    /// Matériel de banc explicite ; jamais journalisé. Sa présence permet au
    /// backend de valider ses options avant HOLD, pas une authentification TLS.
    pub struct HoldIdentity<'a> {
        pub certificate_der: &'a [u8],
        pub private_key_pkcs8_der: &'a [u8],
    }

    fn pem(tag: &str, bytes: &[u8]) -> String {
        let encoded = STANDARD.encode(bytes);
        let lines = encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).expect("base64 ASCII"))
            .collect::<Vec<_>>()
            .join("\n");
        format!("-----BEGIN {tag}-----\n{lines}\n-----END {tag}-----\n")
    }

    pub struct NativeHeld {
        backend: Option<HeldBackend>,
        pid: u32,
        baseline: NetworkBaseline,
        cleanup_uncertain: bool,
        // Drop order: backend before directory, including failed construction.
        _private: tempfile::TempDir,
    }
    fn denied() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "prévol natif HOLD refusé")
    }

    impl NativeHeld {
        /// Image officielle préalablement qualifiée, digest fourni par une voie
        /// opérateur distincte. Copie privée épinglée avant le premier exec.
        /// /tmp du namespace doit être tmpfs ; réseau frais avec seulement lo.
        pub fn launch(
            image: &Path,
            expected_sha256: &str,
            private_parent: &Path,
            identity: HoldIdentity<'_>,
        ) -> io::Result<Self> {
            let mut stage = "opt_in";
            let result = (|| {
                if std::env::var("KVPN_SERVER_NATIVE_HOLD").as_deref() != Ok("LAB_ONLY")
                    || identity.certificate_der.is_empty()
                    || identity.certificate_der.len() > 16384
                    || identity.private_key_pkcs8_der.is_empty()
                    || identity.private_key_pkcs8_der.len() > 16384
                    || unsafe { libc::geteuid() } != 0
                    || !image.is_absolute()
                    || !private_parent.is_absolute()
                    || expected_sha256.len() != 64
                    || !expected_sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(denied());
                }
                stage = "namespace";
                let baseline = NetworkBaseline::capture()?;
                stage = "private_storage";
                let parent = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                    .open(private_parent)?;
                let meta = parent.metadata()?;
                if meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                    return Err(denied());
                }
                let mut storage = std::mem::MaybeUninit::<libc::statfs>::uninit();
                if unsafe { libc::fstatfs(parent.as_raw_fd(), storage.as_mut_ptr()) } != 0
                    || unsafe { storage.assume_init() }.f_type != libc::TMPFS_MAGIC
                {
                    return Err(denied());
                }
                stage = "image_source";
                let source = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(image)?;
                let meta = source.metadata()?;
                if !meta.is_file()
                    || meta.mode() & 0o022 != 0
                    || meta.len() == 0
                    || meta.len() > 64 * 1024 * 1024
                {
                    return Err(denied());
                }
                stage = "image_copy";
                let directory = tempfile::Builder::new()
                    .prefix("kvp-held-runtime-")
                    .tempdir_in(private_parent)?;
                let executable = directory.path().join("openvpn");
                let mut target = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o500)
                    .open(&executable)?;
                let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
                let mut input = source.take(64 * 1024 * 1024 + 1);
                let mut chunk = [0; 16384];
                loop {
                    let n = input.read(&mut chunk)?;
                    if n == 0 {
                        break;
                    }
                    digest.update(&chunk[..n]);
                    target.write_all(&chunk[..n])?;
                }
                if target.metadata()?.len() != meta.len() {
                    return Err(denied());
                }
                stage = "image_digest";
                let actual: String = digest
                    .finish()
                    .as_ref()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                if actual != expected_sha256 {
                    return Err(denied());
                }
                target.sync_all()?;
                drop(target);
                // Fixed inert profile and explicit ephemeral fixture identity.
                // OpenVPN requires client authentication options even before HOLD.
                stage = "config";
                let config = directory.path().join("held.conf");
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&config)?;
                file.write_all(b"dev null\nproto udp4\nremote 127.0.0.1 9\nnobind\ntls-client\npeer-fingerprint 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00\nremote-cert-tls server\ntls-version-min 1.3\ntls-version-max 1.3\nscript-security 1\nallow-compression no\nverb 3\n")?;
                write!(
                    file,
                    "<cert>\n{}</cert>\n<key>\n{}</key>\n",
                    pem("CERTIFICATE", identity.certificate_der),
                    pem("PRIVATE KEY", identity.private_key_pkcs8_der)
                )?;
                file.sync_all()?;
                drop(file);
                fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
                stage = "backend_launch";
                baseline.verify()?;
                let backend = HeldBackend::launch(&LabConfig {
                    executable: &executable,
                    config_file: &config,
                    socket_parent: directory.path(),
                    startup_timeout: Duration::from_secs(2),
                    idle_timeout: Duration::from_secs(5),
                })?;
                let pid = backend.pid().ok_or_else(denied)?;
                let mut held = Self {
                    backend: Some(backend),
                    pid,
                    baseline,
                    cleanup_uncertain: false,
                    _private: directory,
                };
                // Une construction refusée conserve l'arrêt ciblé via Drop.
                held.observe_held()?;
                Ok(held)
            })();
            result.inspect_err(|error: &io::Error| {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "event":"native_held_refused", "mode":"LAB_ONLY", "stage":stage,
                        "error_kind":format!("{:?}", error.kind())
                    })
                )
            })
        }
    }
    impl Backend for NativeHeld {
        fn observe_held(&mut self) -> io::Result<u32> {
            let result = (|| {
                if self.cleanup_uncertain {
                    return Err(denied());
                }
                self.baseline.verify()?;
                let backend = self.backend.as_mut().ok_or_else(denied)?;
                backend.observe()?;
                if backend.pid() != Some(self.pid) {
                    return Err(denied());
                }
                self.baseline.verify()?;
                Ok(self.pid)
            })();
            if result.is_err() {
                self.cleanup_uncertain = true;
            }
            result
        }
        fn stop(&mut self) -> io::Result<()> {
            // Même après dérive/erreur, toujours tenter de récolter notre enfant.
            // Aucun objet réseau tiers n'est supprimé pour restaurer le baseline.
            self.cleanup_uncertain |= self.baseline.verify().is_err();
            if let Some(backend) = self.backend.take() {
                self.cleanup_uncertain |= backend.stop().is_err();
            }
            self.cleanup_uncertain |= Path::new(&format!("/proc/{}", self.pid)).exists();
            self.cleanup_uncertain |= self.baseline.verify().is_err();
            if self.cleanup_uncertain {
                return Err(denied());
            }
            Ok(())
        }
    }
    impl Drop for NativeHeld {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::{HoldIdentity, NativeHeld};
