//! Contrats multiorganisations v2 : les identifiants doivent être contrôlés côté serveur.
use crate::{
    validate_identifier, ContractError, Decision, HubMode, PortKind, SessionState, Validate,
};
use serde::{Deserialize, Serialize};

pub const CONTRACT_VERSION: u16 = 2;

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

fn valid_name(value: &str) -> Result<(), ContractError> {
    if value.trim().is_empty() || value.len() > 128 {
        return Err(ContractError::OutOfRange("name"));
    }
    Ok(())
}
fn valid_org(value: &str) -> Result<(), ContractError> {
    validate_identifier(value, "organization_id")
}

/// Périmètre commercial ou administratif générique, sans configuration secrète.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}
impl Validate for Organization {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.id, "id")?;
        valid_name(&self.name)
    }
}

/// Permet de comparer des objets chargés d'une source serveur de confiance.
pub trait OrganizationScoped {
    fn organization_id(&self) -> &str;
}

macro_rules! scoped {
    ($type:ty) => {
        impl OrganizationScoped for $type {
            fn organization_id(&self) -> &str {
                &self.organization_id
            }
        }
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hub {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub mode: HubMode,
    pub enabled: bool,
    pub policy_version: u64,
}
scoped!(Hub);
impl Validate for Hub {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.id, "id")?;
        valid_org(&self.organization_id)?;
        valid_name(&self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    pub id: String,
    pub organization_id: String,
    pub hub_id: String,
    pub kind: PortKind,
    pub enabled: bool,
}
scoped!(Port);
impl Validate for Port {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.id, "id")?;
        valid_org(&self.organization_id)?;
        validate_identifier(&self.hub_id, "hub_id")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub device_id: String,
    pub hub_id: String,
    pub node_id: String,
    pub state: SessionState,
    /// Absent pour les anciens objets v2. Une admission Sprint 12 exige ce champ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<SessionAccess>,
}
scoped!(Session);
impl Validate for Session {
    fn validate(&self) -> Result<(), ContractError> {
        valid_org(&self.organization_id)?;
        for (v, n) in [
            (&self.id, "id"),
            (&self.principal_id, "principal_id"),
            (&self.device_id, "device_id"),
            (&self.hub_id, "hub_id"),
            (&self.node_id, "node_id"),
        ] {
            validate_identifier(v, n)?;
        }
        if let Some(access) = &self.access {
            access.validate()?;
        }
        Ok(())
    }
}

/// Une passerelle déclarée n'est ni un listener actif ni une preuve de VPN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub id: String,
    pub organization_id: String,
    pub node_id: String,
    pub protocol: AccessProtocol,
    pub enabled: bool,
}
scoped!(Gateway);
impl Validate for Gateway {
    fn validate(&self) -> Result<(), ContractError> {
        valid_org(&self.organization_id)?;
        validate_identifier(&self.id, "id")?;
        validate_identifier(&self.node_id, "node_id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccessProtocol {
    Quic,
    TlsTcp,
    Ikev2,
    #[serde(rename = "OPENVPN")]
    OpenVpn,
    Sstp,
    Wireguard,
}
impl AccessProtocol {
    /// Kermaria's native transports can carry Ethernet frames.
    pub fn supports_ethernet_port(self) -> bool {
        matches!(self, Self::Quic | Self::TlsTcp)
    }
}

/// Les transports natifs peuvent être liés à un port Ethernet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AccessBinding {
    Port(String),
    Route(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAccess {
    pub gateway_id: String,
    pub protocol: AccessProtocol,
    pub binding: AccessBinding,
    pub policy_id: String,
}
impl Validate for SessionAccess {
    fn validate(&self) -> Result<(), ContractError> {
        validate_identifier(&self.gateway_id, "gateway_id")?;
        validate_identifier(&self.policy_id, "policy_id")?;
        match &self.binding {
            AccessBinding::Port(id) => {
                validate_identifier(id, "port_id")?;
                let route_required = match self.protocol {
                    AccessProtocol::Quic | AccessProtocol::TlsTcp => None,
                    AccessProtocol::Ikev2 => Some("ikev2_requires_route"),
                    AccessProtocol::OpenVpn => Some("openvpn_requires_route"),
                    AccessProtocol::Sstp => Some("sstp_requires_route"),
                    AccessProtocol::Wireguard => Some("wireguard_requires_route"),
                };
                if let Some(reason) = route_required {
                    return Err(ContractError::OutOfRange(reason));
                }
            }
            AccessBinding::Route(id) => validate_identifier(id, "route_id")?,
        }
        Ok(())
    }
}

/// Observation descriptive ; UNKNOWN ne doit jamais être présenté comme Connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservedAccessState {
    Unavailable,
    Authenticated,
    TrafficVerified,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessObservation {
    pub session_id: String,
    pub organization_id: String,
    pub protocol: AccessProtocol,
    pub state: ObservedAccessState,
    pub observed_at_unix_ms: u64,
}
scoped!(AccessObservation);
impl Validate for AccessObservation {
    fn validate(&self) -> Result<(), ContractError> {
        valid_org(&self.organization_id)?;
        validate_identifier(&self.session_id, "session_id")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    pub id: String,
    pub organization_id: String,
    pub name: String,
    pub profile_id: String,
    pub mtu: u16,
    pub enabled: bool,
}
scoped!(Adapter);
impl Validate for Adapter {
    fn validate(&self) -> Result<(), ContractError> {
        valid_org(&self.organization_id)?;
        validate_identifier(&self.id, "id")?;
        validate_identifier(&self.profile_id, "profile_id")?;
        valid_name(&self.name)?;
        if !(576..=1500).contains(&self.mtu) {
            return Err(ContractError::OutOfRange("mtu"));
        }
        Ok(())
    }
}

/// Déclaration descriptive, sa signature et sa validité ne sont pas vérifiées ici.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: String,
    pub organization_id: String,
    pub policy_version: u64,
    pub role: String,
    pub scope: String,
    pub action: String,
    pub decision: Decision,
}
scoped!(Policy);
impl Validate for Policy {
    fn validate(&self) -> Result<(), ContractError> {
        valid_org(&self.organization_id)?;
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
    fn v2_roundtrip_and_validate_organization() {
        let hub = Envelope {
            version: 2,
            data: Hub {
                id: "hub".into(),
                organization_id: "org-1".into(),
                name: "Lab".into(),
                mode: HubMode::L2,
                enabled: true,
                policy_version: 1,
            },
        };
        let json = serde_json::to_string(&hub).unwrap();
        let result: Envelope<Hub> = serde_json::from_str(&json).unwrap();
        assert_eq!(result, hub);
        assert_eq!(result.validate(), Ok(()));
        assert!(Envelope {
            version: 1,
            ..result
        }
        .validate()
        .is_err());
    }
    #[test]
    fn missing_or_invalid_org_is_rejected() {
        let missing = r#"{"version":2,"data":{"id":"hub","name":"lab","mode":"L2","enabled":true,"policy_version":1}}"#;
        assert!(serde_json::from_str::<Envelope<Hub>>(missing).is_err());
        let invalid = Hub {
            id: "hub".into(),
            organization_id: "../other".into(),
            name: "lab".into(),
            mode: HubMode::L2,
            enabled: true,
            policy_version: 1,
        };
        assert!(invalid.validate().is_err());
    }
    #[test]
    fn openvpn_tun_has_only_route_binding() {
        assert_eq!(
            serde_json::to_string(&AccessProtocol::OpenVpn).unwrap(),
            "\"OPENVPN\""
        );
        assert_eq!(
            serde_json::from_str::<AccessProtocol>("\"OPENVPN\"").unwrap(),
            AccessProtocol::OpenVpn
        );
        assert!(!AccessProtocol::OpenVpn.supports_ethernet_port());
        assert!(AccessProtocol::Quic.supports_ethernet_port());
        let mut access = SessionAccess {
            gateway_id: "gw-openvpn".into(),
            protocol: AccessProtocol::OpenVpn,
            binding: AccessBinding::Port("hub-port".into()),
            policy_id: "signed-policy".into(),
        };
        assert_eq!(
            access.validate(),
            Err(ContractError::OutOfRange("openvpn_requires_route"))
        );
        access.binding = AccessBinding::Route("route-1".into());
        assert_eq!(access.validate(), Ok(()));
        assert!(serde_json::from_str::<AccessProtocol>("\"OPEN_VPN\"").is_err());
    }
    #[test]
    fn access_protocol_is_closed_and_ikev2_requires_route() {
        assert!(serde_json::from_str::<AccessProtocol>("\"PPTP\"").is_err());
        let access = SessionAccess {
            gateway_id: "gw".into(),
            protocol: AccessProtocol::Ikev2,
            binding: AccessBinding::Port("port".into()),
            policy_id: "policy".into(),
        };
        assert_eq!(
            access.validate(),
            Err(ContractError::OutOfRange("ikev2_requires_route"))
        );
        let encoded = serde_json::to_string(&access).unwrap();
        assert!(encoded.contains("IKEV2"));
        let mut routed = access;
        routed.binding = AccessBinding::Route("route".into());
        assert_eq!(routed.validate(), Ok(()));
    }

    #[test]
    fn sstp_and_wireguard_are_strict_l3_contracts() {
        for (protocol, wire, reason) in [
            (AccessProtocol::Sstp, "SSTP", "sstp_requires_route"),
            (
                AccessProtocol::Wireguard,
                "WIREGUARD",
                "wireguard_requires_route",
            ),
        ] {
            assert_eq!(
                serde_json::to_string(&protocol).unwrap(),
                format!("\"{wire}\"")
            );
            assert_eq!(
                serde_json::from_str::<AccessProtocol>(&format!("\"{wire}\"")).unwrap(),
                protocol
            );
            assert!(!protocol.supports_ethernet_port());
            let mut access = SessionAccess {
                gateway_id: "gw".into(),
                protocol,
                binding: AccessBinding::Port("port".into()),
                policy_id: "policy".into(),
            };
            assert_eq!(access.validate(), Err(ContractError::OutOfRange(reason)));
            access.binding = AccessBinding::Route("route".into());
            assert_eq!(access.validate(), Ok(()));
        }
        for name in ["WIRE_GUARD", "WireGuard", "sstp", "PPTP"] {
            assert!(serde_json::from_str::<AccessProtocol>(&format!("\"{name}\"")).is_err());
        }
    }

    #[test]
    fn legacy_v2_sessions_and_protocols_still_decode() {
        let old = r#"{"version":2,"data":{"id":"session","organization_id":"org-a","principal_id":"user","device_id":"device","hub_id":"hub","node_id":"node","state":"PENDING"}}"#;
        let session: Envelope<Session> = serde_json::from_str(old).unwrap();
        assert_eq!(session.validate(), Ok(()));
        assert!(session.data.access.is_none());
        for (name, protocol) in [
            ("QUIC", AccessProtocol::Quic),
            ("IKEV2", AccessProtocol::Ikev2),
            ("OPENVPN", AccessProtocol::OpenVpn),
        ] {
            assert_eq!(
                serde_json::from_str::<AccessProtocol>(&format!("\"{name}\"")).unwrap(),
                protocol
            );
        }
    }
}
