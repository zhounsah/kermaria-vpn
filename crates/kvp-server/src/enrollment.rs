//! Intention d'enrôlement LAB_ONLY. Aucune clé privée n'est acceptée.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollmentRequest {
    pub organization: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub client_id: String,
    pub mac: String,
    pub certificate_thumbprint: String,
    pub certificate_der_base64: String,
    pub acl: Vec<AclRule>,
    pub idempotency_key: String,
    pub reason_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AclRule {
    pub from_port: u32,
    pub to_port: u32,
}

/// Intention administrative liée à une version précise de la politique.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortChangeRequest {
    pub organization: String,
    pub hub_id: String,
    pub port_id: u32,
    pub certificate_thumbprint: String,
    pub base_revision: u64,
    pub base_sha256: String,
    pub idempotency_key: String,
    pub reason_hash: String,
    pub change: PortChange,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortChange {
    RevokeCertificate,
    Edit { mac: String, acl: Vec<AclRule> },
}

impl PortChangeRequest {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !super::valid_id(&self.organization)
            || !super::valid_id(&self.hub_id)
            || self.port_id == 0
            || !super::control::hex_hash(&self.certificate_thumbprint)
            || self.base_revision == 0
            || !super::control::hex_hash(&self.base_sha256)
            || !super::control::valid_key(&self.idempotency_key)
            || !super::control::hex_hash(&self.reason_hash)
        {
            return Err("invalid");
        }
        if let PortChange::Edit { mac, acl } = &self.change {
            let parts: Vec<_> = mac.split(':').collect();
            if parts.len() != 6
                || parts.iter().any(|s| {
                    s.len() != 2
                        || !s
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                || mac == "00:00:00:00:00:00"
                || u8::from_str_radix(parts[0], 16).map_err(|_| "mac")? & 1 != 0
                || acl.len() > 256
            {
                return Err("invalid");
            }
            let mut pairs = std::collections::BTreeSet::new();
            if acl.iter().any(|r| {
                r.from_port == 0
                    || r.to_port == 0
                    || r.from_port == r.to_port
                    || (r.from_port != self.port_id && r.to_port != self.port_id)
                    || !pairs.insert((r.from_port, r.to_port))
            }) {
                return Err("invalid");
            }
        }
        Ok(())
    }

    /// Ne signe rien : l'autorité doit signer et publier la proposition.
    pub fn propose(
        &self,
        current: &kvp_policy::VerifiedPolicy,
        now: u64,
        expires_at: u64,
    ) -> Result<kvp_policy::Policy, kvp_policy::Error> {
        self.validate().map_err(|_| kvp_policy::Error::Invalid)?;
        let acl;
        let change = match &self.change {
            PortChange::RevokeCertificate => kvp_policy::PortChange::RevokeCertificate,
            PortChange::Edit { mac, acl: rules } => {
                let mut bytes = [0u8; 6];
                for (out, part) in bytes.iter_mut().zip(mac.split(':')) {
                    *out = u8::from_str_radix(part, 16).map_err(|_| kvp_policy::Error::Invalid)?;
                }
                acl = rules
                    .iter()
                    .map(|r| (r.from_port, r.to_port))
                    .collect::<Vec<_>>();
                kvp_policy::PortChange::Edit {
                    mac: bytes,
                    acl: &acl,
                }
            }
        };
        kvp_policy::propose_port_change(
            current,
            &self.organization,
            &self.hub_id,
            self.port_id,
            &self.certificate_thumbprint,
            self.base_revision,
            &self.base_sha256,
            change,
            now,
            expires_at,
        )
    }

    /// Contrôle le contenu de la politique déjà vérifiée et chargée. La barrière
    /// de fermeture TX/RX est une précondition supplémentaire du serveur.
    pub fn matches_applied(&self, current: &kvp_policy::VerifiedPolicy) -> bool {
        if self.validate().is_err() {
            return false;
        }
        let policy = current.policy();
        if policy.organization_id != self.organization || policy.revision <= self.base_revision {
            return false;
        }
        let Some(binding) = policy.bindings.iter().find(|b| {
            b.hub_id == self.hub_id
                && b.port_id == self.port_id
                && kvp_policy::fingerprint(&b.certificate_der) == self.certificate_thumbprint
        }) else {
            return false;
        };
        match &self.change {
            PortChange::RevokeCertificate => policy
                .revoked_subjects
                .contains(&self.certificate_thumbprint),
            PortChange::Edit { mac, acl } => {
                if policy
                    .revoked_subjects
                    .contains(&self.certificate_thumbprint)
                {
                    return false;
                }
                let actual_mac = binding
                    .source_mac
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
                let expected = acl
                    .iter()
                    .map(|r| (r.from_port, r.to_port))
                    .collect::<std::collections::BTreeSet<_>>();
                let actual = policy
                    .rules
                    .iter()
                    .filter(|r| {
                        r.hub_id == self.hub_id
                            && (r.from_port == self.port_id || r.to_port == self.port_id)
                    })
                    .map(|r| (r.from_port, r.to_port))
                    .collect::<std::collections::BTreeSet<_>>();
                actual_mac == *mac && actual == expected
            }
        }
    }
}

impl EnrollmentRequest {
    pub fn certificate_and_mac(&self) -> Result<(Vec<u8>, [u8; 6]), &'static str> {
        if !super::valid_id(&self.organization)
            || !super::valid_id(&self.hub_id)
            || !super::valid_id(&self.client_id)
            || self.port_id == 0
            || !(1..=4094).contains(&self.vlan_id)
            || !super::control::valid_key(&self.idempotency_key)
            || !super::control::hex_hash(&self.reason_hash)
            || !super::control::hex_hash(&self.certificate_thumbprint)
            || self.certificate_der_base64.len() > 10924
            || self.acl.len() > 256
        {
            return Err("invalid");
        }
        let bytes = STANDARD
            .decode(&self.certificate_der_base64)
            .map_err(|_| "certificate")?;
        if bytes.is_empty()
            || bytes.len() > 8192
            || STANDARD.encode(&bytes) != self.certificate_der_base64
            || kvp_policy::fingerprint(&bytes) != self.certificate_thumbprint
            || webpki::EndEntityCert::try_from(&rustls::pki_types::CertificateDer::from(
                bytes.as_slice(),
            ))
            .is_err()
        {
            return Err("certificate");
        }
        let parts: Vec<_> = self.mac.split(':').collect();
        if parts.len() != 6
            || parts.iter().any(|s| {
                s.len() != 2
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err("mac");
        }
        let mut mac = [0u8; 6];
        for (out, part) in mac.iter_mut().zip(parts) {
            *out = u8::from_str_radix(part, 16).map_err(|_| "mac")?;
        }
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err("mac");
        }
        Ok((bytes, mac))
    }
}
