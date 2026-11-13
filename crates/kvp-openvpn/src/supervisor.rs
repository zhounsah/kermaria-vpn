//! Supervision Linux LAB_ONLY. Le chemin ordinaire conserve management-hold.
mod lifecycle;

#[cfg(feature = "lab-probe")]
pub mod active_lab;

use crate::{run, state_probe, version_probe, Event};
use lifecycle::ManagedBackend;
use std::io::{self, BufRead, Read};
use std::path::Path;
use std::time::Duration;

/// Entrées de confiance du laboratoire, jamais une autorité d'admission.
/// Binaire et configuration doivent être approuvés par l'appelant : aucun
/// script/plugin, daemon, sous-processus, changement d'UID ou de management.
/// Le contenu est copié dans un memfd scellé ; cela ne valide pas sa sémantique.
pub struct LabConfig<'a> {
    pub executable: &'a Path,
    pub config_file: &'a Path,
    /// Répertoire préexistant privé, sous des parents de confiance.
    pub socket_parent: &'a Path,
    pub startup_timeout: Duration,
    /// Budget absolu du canal, non renouvelé par le trafic ou les requêtes.
    pub idle_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorEvent {
    ProcessStarted {
        pid: u32,
    },
    ManagementPeerVerified,
    Management(Event),
    /// Enfant récolté ET socket/répertoire propres supprimés.
    Stopped,
}

/// Observation déclarative sur le canal vérifié, sans identité Kermaria.
/// `state` reste INITIAL ou CONNECTING (état 2.7.8 avant libération de HOLD) ;
/// ni chaînes management, ni secrets ne sortent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldObservation {
    pub management_version: u32,
    pub state: state_probe::StateObservation,
    pub datapath: HeldDatapathObservation,
}

/// Photographie /proc du seul enfant détenu, jamais une autorité de droits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldDatapathObservation {
    NoTunOrInetSocketObserved,
}

/// Enfant direct, image et namespace épinglés, canal privé et durée bornée.
/// Aucun accès au flux brut ni commande arbitraire, aucune capacité de libérer
/// HOLD. Toute erreur de requête détruit la session et arrête l'enfant.
/// Drop tente le nettoyage ; `stop` est requis pour en obtenir la preuve.
pub struct HeldBackend {
    backend: Option<ManagedBackend>,
}

impl HeldBackend {
    pub fn launch(config: &LabConfig<'_>) -> io::Result<Self> {
        let mut backend = ManagedBackend::launch(config, &mut |_| {})?;
        if let Err(error) = wait_for_hold(&mut backend) {
            backend.stop()?;
            return Err(error);
        }
        if let Err(error) = backend.verify_no_datapath() {
            backend.stop()?;
            return Err(error);
        }
        Ok(Self {
            backend: Some(backend),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.backend.as_ref().map(ManagedBackend::pid)
    }

    /// Réutilise les décodeurs Rust `version_probe` et `state_probe` sur le même
    /// BufReader. L'identité native est recontrôlée avant et après l'échange.
    pub fn observe(&mut self) -> io::Result<HeldObservation> {
        let mut backend = self
            .backend
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "held backend is closed"))?;
        let result = (|| {
            backend.verify_identity()?;
            backend.verify_no_datapath()?;
            let version = version_probe::query(&mut backend.input, &mut backend.output)?;
            if !version.description.starts_with("OpenVPN 2.7.8 ") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected backend version",
                ));
            }
            let state = state_probe::query(&mut backend.input, &mut backend.output)?;
            if !matches!(
                state.state,
                state_probe::BackendState::Initial | state_probe::BackendState::Connecting
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "backend is not held",
                ));
            }
            backend.verify_identity()?;
            backend.verify_no_datapath()?;
            Ok(HeldObservation {
                management_version: version.management_version,
                state,
                datapath: HeldDatapathObservation::NoTunOrInetSocketObserved,
            })
        })();
        match result {
            Ok(observation) => {
                self.backend = Some(backend);
                Ok(observation)
            }
            Err(error) => {
                backend.stop()?;
                Err(error)
            }
        }
    }

    pub fn stop(mut self) -> io::Result<()> {
        if let Some(mut backend) = self.backend.take() {
            backend.stop()?;
        }
        Ok(())
    }
}

fn wait_for_hold(backend: &mut ManagedBackend) -> io::Result<()> {
    backend.verify_identity()?;
    for _ in 0..16 {
        let mut line = Vec::new();
        let n = Read::take(&mut backend.input, 1025).read_until(b'\n', &mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "management disconnected before hold",
            ));
        }
        if n > 1024 || line.pop() != Some(b'\n') {
            return Err(crate::invalid());
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(crate::invalid());
        }
        let line = std::str::from_utf8(&line).map_err(|_| crate::invalid())?;
        if let Some(body) = line.strip_prefix(">HOLD:") {
            crate::validate_hold(body)?;
            return backend.verify_identity();
        }
        if !line.starts_with(">INFO:") {
            return Err(crate::invalid());
        }
    }
    Err(crate::invalid())
}

/// Chemin de refus existant : mêmes primitives de lancement/provenance/délai/
/// nettoyage que HeldBackend. Aucune commande `hold release` ou positive.
pub fn supervise(config: &LabConfig<'_>, mut audit: impl FnMut(SupervisorEvent)) -> io::Result<()> {
    let mut backend = ManagedBackend::launch(config, &mut audit)?;
    let result = run(&mut backend.input, &mut backend.output, |event| {
        audit(SupervisorEvent::Management(event))
    });
    backend.stop()?;
    audit(SupervisorEvent::Stopped);
    result
}
