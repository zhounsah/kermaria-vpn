//! Contrats de configuration v1. Leur présence ne vaut ni authentification ni autorisation.
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod v2;

pub const CONTRACT_VERSION: u16 = 1;
pub const MAX_IDENTIFIER_LENGTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContractError {
    #[error("version de contrat incompatible : {0}")]
    UnsupportedVersion(u16),
    #[error("identifiant invalide : {0}")]
    InvalidIdentifier(&'static str),
    #[error("valeur hors limites : {0}")]
    OutOfRange(&'static str),
}

/// Identifiant stable non vide, sans séparateur de chemin ni caractères de contrôle.
pub fn validate_identifier(value: &str, field: &'static str) -> Result<(), ContractError> {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_LENGTH
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ContractError::InvalidIdentifier(field));
    }
    Ok(())
}

pub trait Validate {
    fn validate(&self) -> Result<(), ContractError>;
}

/// Vérifier explicitement `validate` après désérialisation et avant toute utilisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<T> {
    pub version: u16,
    pub data: T,
}

impl<T: Validate> Validate for Envelope<T> {
    fn validate(&self) -> Result<(), ContractError> {
        if self.version != CONTRACT_VERSION {
            return Err(ContractError::UnsupportedVersion(self.version));
        }
        self.data.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HubMode {
    L2,
    L3,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PortKind {
    Client,
    Bridge,
    Router,
    Cascade,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionState {
    Pending,
    Active,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hub {
    pub id: String,
    pub name: String,
    pub tenant_id: String,
    pub mode: HubMode,
    pub enabled: bool,
    pub policy_version: u64,
}
impl Validate for Hub {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.id, "id")?;
        validate_identifier(&self.tenant_id, "tenant_id")?;
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(ContractError::OutOfRange("name"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    pub id: String,
    pub hub_id: String,
    pub kind: PortKind,
    pub enabled: bool,
}
impl Validate for Port {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.id, "id")?;
        validate_identifier(&self.hub_id, "hub_id")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: String,
    pub principal_id: String,
    pub device_id: String,
    pub hub_id: String,
    pub node_id: String,
    pub state: SessionState,
}
impl Validate for Session {
    fn validate(&self) -> Result<(), ContractError> {
        for (v, n) in [
            (&self.id, "id"),
            (&self.principal_id, "principal_id"),
            (&self.device_id, "device_id"),
            (&self.hub_id, "hub_id"),
            (&self.node_id, "node_id"),
        ] {
            validate_identifier(v, n)?;
        }
        Ok(())
    }
}

/// Description, sans création de carte ni manipulation d'interface Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    pub id: String,
    pub name: String,
    pub profile_id: String,
    pub mtu: u16,
    pub enabled: bool,
}
impl Validate for Adapter {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.id, "id")?;
        validate_identifier(&self.profile_id, "profile_id")?;
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err(ContractError::OutOfRange("name"));
        }
        if !(576..=1500).contains(&self.mtu) {
            return Err(ContractError::OutOfRange("mtu"));
        }
        Ok(())
    }
}

/// Objet de politique descriptif : signature, expiration et révocation restent à implémenter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: String,
    pub policy_version: u64,
    pub role: String,
    pub scope: String,
    pub action: String,
    pub decision: Decision,
}
impl Validate for Policy {
    fn validate(&self) -> Result<(), ContractError> {
        for (v, n) in [
            (&self.id, "id"),
            (&self.role, "role"),
            (&self.scope, "scope"),
            (&self.action, "action"),
        ] {
            validate_identifier(v, n)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_v1_and_reject_future_version() {
        let item = Envelope {
            version: 1,
            data: Hub {
                id: "hub-1".into(),
                name: "Labo".into(),
                tenant_id: "lab".into(),
                mode: HubMode::L2,
                enabled: true,
                policy_version: 0,
            },
        };
        let encoded = serde_json::to_string(&item).unwrap();
        let decoded: Envelope<Hub> = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, item);
        assert_eq!(decoded.validate(), Ok(()));
        let future = Envelope {
            version: 2,
            ..decoded
        };
        assert_eq!(future.validate(), Err(ContractError::UnsupportedVersion(2)));
    }

    #[test]
    fn reject_unknown_and_invalid_values() {
        let extra = r#"{"version":1,"data":{"id":"hub","name":"x","tenant_id":"lab","mode":"L2","enabled":true,"policy_version":0,"untrusted":true}}"#;
        assert!(serde_json::from_str::<Envelope<Hub>>(extra).is_err());
        assert!(validate_identifier("../x", "id").is_err());
        assert!(validate_identifier("", "id").is_err());
        assert!(Adapter {
            id: "a".into(),
            name: "carte".into(),
            profile_id: "p".into(),
            mtu: 1,
            enabled: false
        }
        .validate()
        .is_err());
    }
}
