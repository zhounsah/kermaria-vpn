//! Diagnostic de cycle de vie Windows LAB_ONLY, sans canal management ni tunnel.
use std::io;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Le chemin doit désigner un binaire de confiance ; son authenticité et sa
/// signature ne sont pas vérifiées ici. Aucun argument libre n'est accepté.
pub struct ProbeConfig<'a> {
    pub executable: &'a Path,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Started { pid: u32 },
    TimedOut,
    Stopped { success: bool },
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Exécute exclusivement `--version`. Le code zéro observe une sortie normale,
/// pas la version ni l'identité du binaire. Un délai ou un code non nul est une
/// erreur. Aucun secret, fichier de configuration ou port n'est fourni à l'enfant.
pub fn probe(config: &ProbeConfig<'_>, audit: impl FnMut(Event)) -> io::Result<()> {
    run_version(config, None, audit)
}
pub(crate) fn probe_isolated(config: &ProbeConfig<'_>, audit: impl FnMut(Event)) -> io::Result<()> {
    let system = crate::windows_image::system_directory()?;
    run_version(config, Some(&system), audit)
}

fn run_version(
    config: &ProbeConfig<'_>,
    system: Option<&Path>,
    mut audit: impl FnMut(Event),
) -> io::Result<()> {
    if !config.executable.is_absolute()
        || config.timeout.is_zero()
        || config.timeout > Duration::from_secs(60)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid LAB_ONLY probe configuration",
        ));
    }
    let mut command = Command::new(config.executable);
    command
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(system) = system {
        let root = system
            .parent()
            .ok_or_else(|| io::Error::other("system directory required"))?;
        command
            .env_clear()
            .env("SystemRoot", root)
            .env("PATH", system)
            .current_dir(system);
    }
    let child = command.spawn()?;
    let mut child = OwnedChild(child);
    audit(Event::Started { pid: child.0.id() });
    let deadline = Instant::now() + config.timeout;
    loop {
        if let Some(status) = child.0.try_wait()? {
            audit(Event::Stopped {
                success: status.success(),
            });
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other("backend probe exited with error"))
            };
        }
        if Instant::now() >= deadline {
            audit(Event::TimedOut);
            // Si l'enfant se termine entre try_wait et kill, wait confirme aussi
            // sa sortie ; une autre erreur de kill n'est jamais masquée.
            if let Err(error) = child.0.kill() {
                if child.0.try_wait()?.is_none() {
                    return Err(error);
                }
            }
            let status = child.0.wait()?;
            audit(Event::Stopped {
                success: status.success(),
            });
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "backend probe timed out",
            ));
        }
        std::thread::sleep(
            Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

/// Gate explicite tant qu'un canal management authentifié n'est pas disponible.
/// Aucun processus ni socket n'est créé par cet appel.
pub fn supervise_backend() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        crate::windows_preflight::BLOCKED_REASON,
    ))
}
