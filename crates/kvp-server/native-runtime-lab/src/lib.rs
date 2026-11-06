//! Adaptateur natif Linux opt-in du cycle HOLD moteur vers le backend existant.
//! Aucun tunnel, script, profil libre ou libération HOLD. Le mTLS Kermaria reste
//! celui du moteur QUIC ; cette tranche n'atteste pas un mTLS OpenVPN produit.
#[cfg(target_os = "linux")]
mod linux {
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
                let own = fs::metadata("/proc/self/ns/net")?;
                let host = fs::metadata("/proc/1/ns/net")?;
                if (own.dev(), own.ino()) == (host.dev(), host.ino()) {
                    return Err(denied());
                }
                // No shell, network, package install or host mutation.
                stage = "links";
                let links = std::process::Command::new("/usr/sbin/ip")
                    .args(["-j", "link", "show"])
                    .env_clear()
                    .env("LC_ALL", "C")
                    .output()?;
                let links: serde_json::Value =
                    serde_json::from_slice(&links.stdout).map_err(|_| denied())?;
                if !links
                    .as_array()
                    .is_some_and(|links| links.len() == 1 && links[0]["ifname"] == "lo")
                {
                    return Err(denied());
                }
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
                let backend = HeldBackend::launch(&LabConfig {
                    executable: &executable,
                    config_file: &config,
                    socket_parent: directory.path(),
                    startup_timeout: Duration::from_secs(2),
                    idle_timeout: Duration::from_secs(5),
                })?;
                Ok(Self {
                    backend: Some(backend),
                    _private: directory,
                })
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
            let backend = self.backend.as_mut().ok_or_else(denied)?;
            backend.observe()?;
            backend.pid().ok_or_else(denied)
        }
        fn stop(&mut self) -> io::Result<()> {
            if let Some(backend) = self.backend.take() {
                let pid = backend.pid().ok_or_else(denied)?;
                backend.stop()?;
                if Path::new(&format!("/proc/{pid}")).exists() {
                    return Err(denied());
                }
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
