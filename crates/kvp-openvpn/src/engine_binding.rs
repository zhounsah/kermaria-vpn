//! Frontière de service mTLS. Aucun transport, émetteur ou identité de secours.
//!
//! Seul un adaptateur de confiance du moteur peut implémenter Authority : il doit
//! lire sa session admise et sa révocation sous la même sérialisation que l'arrêt.
//! Un fichier JSON, une empreinte management ou une fixture ne sont pas cet adaptateur.
use kvp_policy::openvpn::OpenVpnTunnelGrant;
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use std::{
    io,
    time::{Duration, Instant},
};

use crate::windows_tunnel_grant::{hash, now};

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PolicyBinding {
    pub organization: String,
    pub revision: u64,
    /// SHA-256 des octets exacts vérifiés par VerifiedPolicy, pas d'une resérialisation.
    pub document_sha256: String,
    pub grant: OpenVpnTunnelGrant,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    /// FILETIME obtenu sur le handle détenu ; un PID seul est insuffisant.
    pub creation_time: u64,
}

/// Métadonnées de la première négociation après l'unique barrière/ACK HOLD.
/// Aucune de ces epochs n'est un identifiant cryptographique TLS ni une UTC Rust.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FirstTlsSession {
    pub barrier: u64,
    pub tls: u64,
    pub aes: u64,
    pub connected: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Stage {
    BeforeSpawn,
    Suspended,
    Held,
    Released,
    TlsObserved,
    Teardown,
}

/// Requête locale construite par le contrôleur à partir de ses handles/épingles.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Request {
    pub domain: &'static str,
    pub challenge: [u8; 32],
    pub policy: PolicyBinding,
    pub stage: Stage,
    pub process: Option<ProcessIdentity>,
    pub tls: Option<FirstTlsSession>,
    pub session: Option<SessionIdentity>,
}

impl Request {
    /// L'adaptateur doit accuser réception du contexte entier et du challenge frais.
    pub fn digest(&self) -> io::Result<String> {
        Ok(hash(&serde_json::to_vec(self).map_err(|_| refused())?))
    }
}

/// Valeurs provenant exclusivement de la session mTLS admise par le moteur.
/// Pas de Deserialize : aucune entrée CLI/fichier n'est acceptée comme attestation.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SessionIdentity {
    pub organization: String,
    pub principal: String,
    pub session: String,
    pub generation: [u8; 16],
    pub certificate_sha256: String,
    pub hub: String,
    pub port: u32,
}

pub struct Attestation {
    pub request_sha256: String,
    pub identity: SessionIdentity,
}

/// Ok signifie : requête exacte acceptée, session encore admise et non révoquée,
/// génération/certificat/principal indépendamment vérifiés, politique courante.
/// L'adaptateur doit authentifier son service et borner ses appels à deadline.
/// Le contrôleur vérifie aussi le délai au retour ; aucun cache positif n'est permis.
/// BeforeSpawn est une lecture sans réservation durable : tout refus ultérieur
/// peut terminer sans processus. Refuser les sessions absentes ou ambiguës.
/// Chaque décision sensible et sa révocation doivent être auditées par le service,
/// sans certificat, clé ni texte libre de backend dans les journaux.
/// Aucun adaptateur produit n'est livré dans ce crate.
pub trait Authority {
    fn attest(&mut self, request: &Request, deadline: Instant) -> io::Result<Attestation>;
    /// Accusé corrélé au même contexte, seulement après récolte native du Job.
    /// L'adaptateur doit persister la fin de cette liaison avant de répondre.
    fn record_teardown(
        &mut self,
        request: &Request,
        identity: &SessionIdentity,
        deadline: Instant,
    ) -> io::Result<String>;
}

pub struct UnavailableAuthority;
impl Authority for UnavailableAuthority {
    fn attest(&mut self, _: &Request, _: Instant) -> io::Result<Attestation> {
        Err(unavailable())
    }
    fn record_teardown(
        &mut self,
        _: &Request,
        _: &SessionIdentity,
        _: Instant,
    ) -> io::Result<String> {
        Err(unavailable())
    }
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "mTLS engine service unavailable",
    )
}
fn refused() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "engine session binding refused",
    )
}
fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Non clonable, durée monotone initiale conservée, échec irréversible.
pub(crate) struct Binding<'a> {
    authority: &'a mut dyn Authority,
    request: Request,
    deadline: Instant,
    last_time: u64,
    failed: bool,
}

impl<'a> Binding<'a> {
    pub(crate) fn open(
        authority: &'a mut dyn Authority,
        policy: PolicyBinding,
        deadline: Instant,
    ) -> io::Result<Self> {
        if policy.organization != "LAB_ONLY"
            || policy.revision == 0
            || !digest(&policy.document_sha256)
        {
            return Err(refused());
        }
        let mut binding = Self {
            authority,
            request: Request {
                domain: "KERMARIA_OPENVPN_MTLS_BINDING_V1",
                challenge: [0; 32],
                policy,
                stage: Stage::BeforeSpawn,
                process: None,
                tls: None,
                session: None,
            },
            deadline,
            last_time: now()?,
            failed: false,
        };
        binding.check(deadline)?;
        Ok(binding)
    }

    pub(crate) fn policy(&mut self, policy: PolicyBinding) -> io::Result<()> {
        if self.failed
            || self.request.stage == Stage::Teardown
            || policy.organization != self.request.policy.organization
            || policy.grant != self.request.policy.grant
            || policy.revision < self.request.policy.revision
            || !digest(&policy.document_sha256)
            || (policy.revision == self.request.policy.revision
                && policy.document_sha256 != self.request.policy.document_sha256)
        {
            self.failed = true;
            return Err(refused());
        }
        self.request.policy = policy;
        Ok(())
    }

    pub(crate) fn advance(
        &mut self,
        stage: Stage,
        process: ProcessIdentity,
        tls: Option<FirstTlsSession>,
        deadline: Instant,
    ) -> io::Result<()> {
        let allowed = matches!(
            (self.request.stage, stage),
            (Stage::BeforeSpawn, Stage::Suspended)
                | (Stage::Suspended, Stage::Held)
                | (Stage::Held, Stage::Released)
                | (Stage::Released, Stage::TlsObserved)
        );
        if self.failed
            || !allowed
            || process.pid == 0
            || process.creation_time == 0
            || self.request.process.is_some_and(|old| old != process)
            || (stage == Stage::TlsObserved) != tls.is_some()
            || tls.is_some_and(|t| {
                t.barrier == 0 || t.tls < t.barrier || t.aes < t.barrier || t.connected < t.tls
            })
        {
            self.failed = true;
            return Err(refused());
        }
        self.request.stage = stage;
        self.request.process = Some(process);
        self.request.tls = tls;
        self.check(deadline)
    }

    pub(crate) fn check(&mut self, deadline: Instant) -> io::Result<()> {
        let result = self.check_inner(deadline);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn fresh(&mut self, deadline: Instant) -> io::Result<Instant> {
        let time = now()?;
        if self.failed
            || self.request.stage == Stage::Teardown
            || time < self.last_time
            || Instant::now() >= self.deadline
            || Instant::now() >= deadline
            || time < self.request.policy.grant.issued_at
            || time >= self.request.policy.grant.expires_at
        {
            return Err(refused());
        }
        self.last_time = time;
        SystemRandom::new()
            .fill(&mut self.request.challenge)
            .map_err(|_| refused())?;
        Ok(deadline
            .min(self.deadline)
            .min(Instant::now() + Duration::from_millis(250)))
    }

    fn check_inner(&mut self, deadline: Instant) -> io::Result<()> {
        let until = self.fresh(deadline)?;
        let attestation = self.authority.attest(&self.request, until)?;
        let identity = &attestation.identity;
        let policy = &self.request.policy;
        let observed_time = now()?;
        if Instant::now() >= until
            || observed_time < self.last_time
            || observed_time >= policy.grant.expires_at
            || attestation.request_sha256 != self.request.digest()?
            || identity.organization != policy.organization
            || !id(&identity.principal)
            || !id(&identity.session)
            || identity.generation == [0; 16]
            || identity.certificate_sha256 != policy.grant.certificate_sha256
            || identity.hub != policy.grant.hub_id
            || identity.port != policy.grant.port_id
            || self
                .request
                .session
                .as_ref()
                .is_some_and(|old| old != identity)
        {
            return Err(refused());
        }
        self.last_time = observed_time;
        self.request.session = Some(attestation.identity);
        Ok(())
    }

    /// Appelé uniquement après Process::stop réussi, même après révocation/expiration.
    /// L'échec précédent n'est jamais blanchi ; seul le constat de fin est autorisé.
    pub(crate) fn complete(&mut self, deadline: Instant) -> io::Result<()> {
        if self.request.stage == Stage::Teardown
            || self.request.process.is_none()
            || Instant::now() >= deadline
        {
            self.failed = true;
            return Err(refused());
        }
        self.failed = true;
        self.request.stage = Stage::Teardown;
        SystemRandom::new()
            .fill(&mut self.request.challenge)
            .map_err(|_| refused())?;
        let until = deadline.min(Instant::now() + Duration::from_millis(250));
        let ack = self.authority.record_teardown(
            &self.request,
            self.request.session.as_ref().ok_or_else(refused)?,
            until,
        )?;
        if Instant::now() >= until || ack != self.request.digest()? {
            return Err(refused());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "engine_binding_tests.rs"]
pub(crate) mod tests;
