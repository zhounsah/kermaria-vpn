//! Précontrôle LAB_ONLY consultatif. Ne produit jamais une autorisation OpenVPN.
use kvp_policy::{fingerprint, VerifiedPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    InvalidDigest,
    DuplicateDigest,
    MissingDigest,
    InvalidBinding,
    ScopeMismatch,
    PolicyTime,
    RevisionMismatch,
    Revoked,
    CertificateMismatch,
    RouteMissing,
}

/// Extrait l'empreinte feuille de variables management supposées complètes.
/// Le résultat est non attesté ; ni origine ni validation TLS ne sont prouvées.
/// Aucune autre variable, notamment un mot de passe, n'est conservée.
pub fn leaf_digest<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<String, Denial> {
    let mut digest = None;
    let mut count = 0;
    for line in lines {
        count += 1;
        if count > 128 || line.len() > 4096 || line.contains(['\r', '\n', '\0']) {
            return Err(Denial::InvalidDigest);
        }
        if let Some(value) = line.strip_prefix("tls_digest_sha256_0=") {
            if digest.is_some() {
                return Err(Denial::DuplicateDigest);
            }
            let bytes = value.as_bytes();
            if bytes.len() != 95
                || bytes.iter().enumerate().any(|(i, b)| {
                    if i % 3 == 2 {
                        *b != b':'
                    } else {
                        !b.is_ascii_hexdigit()
                    }
                })
            {
                return Err(Denial::InvalidDigest);
            }
            digest = Some(
                value
                    .chars()
                    .filter(|&c| c != ':')
                    .flat_map(char::to_lowercase)
                    .collect(),
            );
        }
    }
    digest.ok_or(Denial::MissingDigest)
}

/// Observation fournie par l'appelant, non une preuve d'identité TLS.
pub struct Observation<'a> {
    pub client_id: u32,
    pub key_id: u32,
    pub certificate_sha256: &'a str,
    pub observed_at: u64,
}

/// Association indépendante de l'observation, fournie par l'appelant.
pub struct Binding<'a> {
    pub organization_id: &'a str,
    pub session_id: &'a str,
    pub client_id: u32,
    pub key_id: u32,
    pub hub_id: &'a str,
    pub port_id: u32,
    pub route_prefix: &'a str,
    pub certificate_der: &'a [u8],
}

/// Succès strictement descriptif : ne permet ni admission ni état connecté.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Candidate { policy_revision: u64 },
    Denied(Denial),
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

/// Compare la politique préalablement vérifiée, l'observation et l'association.
/// L'appelant doit établir indépendamment la politique courante, l'horloge,
/// l'origine et fraîcheur du flux, l'unicité CID/KID, la PKI et les ACL.
/// `expected_revision` est une entrée déclarative, pas une preuve d'actualité.
pub fn check(
    policy: &VerifiedPolicy,
    observation: &Observation<'_>,
    binding: &Binding<'_>,
    now: u64,
    max_age: u64,
    expected_revision: u64,
) -> Check {
    let p = policy.policy();
    if !identifier(binding.organization_id)
        || !identifier(binding.session_id)
        || !identifier(binding.hub_id)
        || binding.port_id == 0
        || binding.certificate_der.is_empty()
        || binding.certificate_der.len() > 8192
        || binding.route_prefix.is_empty()
        || binding.route_prefix.len() > 18
    {
        return Check::Denied(Denial::InvalidBinding);
    }
    if now < p.issued_at
        || now >= p.expires_at
        || max_age == 0
        || max_age > 300
        || observation.observed_at > now
        || now - observation.observed_at > max_age
    {
        return Check::Denied(Denial::PolicyTime);
    }
    if expected_revision == 0 || expected_revision != p.revision {
        return Check::Denied(Denial::RevisionMismatch);
    }
    if p.organization_id != binding.organization_id
        || observation.client_id != binding.client_id
        || observation.key_id != binding.key_id
    {
        return Check::Denied(Denial::ScopeMismatch);
    }
    let certificate_hash = fingerprint(binding.certificate_der);
    if p.revoked_subjects.contains(&certificate_hash) {
        return Check::Denied(Denial::Revoked);
    }
    if observation.certificate_sha256 != certificate_hash
        || policy
            .authorize(
                binding.organization_id,
                binding.hub_id,
                binding.certificate_der,
                now,
            )
            .is_err()
        || !p.bindings.iter().any(|b| {
            b.organization_id == binding.organization_id
                && b.hub_id == binding.hub_id
                && b.port_id == binding.port_id
                && b.certificate_der == binding.certificate_der
        })
    {
        return Check::Denied(Denial::CertificateMismatch);
    }
    if !p.router.as_ref().is_some_and(|router| {
        router.client_networks.iter().any(|g| {
            g.hub_id == binding.hub_id
                && g.port_id == binding.port_id
                && g.certificate_sha256 == certificate_hash
                && g.routes.iter().any(|r| r.prefix == binding.route_prefix)
        })
    }) {
        return Check::Denied(Denial::RouteMissing);
    }
    Check::Candidate {
        policy_revision: p.revision,
    }
}
