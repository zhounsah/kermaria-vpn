//! Interfaces de contrôle. Aucune décision positive sans moteur d'autorisation vérifié.
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Deny,
}

pub trait Authorization {
    fn authorize(&self, principal: &str, action: &str, resource: &str) -> AuthorizationDecision;
}

/// Stratégie de démarrage, applicable tant qu'aucune politique signée n'est validée.
#[derive(Debug, Default)]
pub struct DenyAll;
impl Authorization for DenyAll {
    fn authorize(&self, _principal: &str, _action: &str, _resource: &str) -> AuthorizationDecision {
        AuthorizationDecision::Deny
    }
}

/// Vérifie seulement la concordance de périmètre ; ne valide ni identité, ni signature.
/// L'organisation du principal doit provenir d'une identité authentifiée côté serveur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    InvalidOrganization,
    OrganizationMismatch,
    HubMismatch,
}

pub fn check_organization_scope(
    authenticated_organization: &str,
    object: &impl kvp_protocol::v2::OrganizationScoped,
) -> Result<(), ScopeError> {
    kvp_protocol::validate_identifier(authenticated_organization, "organization_id")
        .map_err(|_| ScopeError::InvalidOrganization)?;
    kvp_protocol::validate_identifier(object.organization_id(), "organization_id")
        .map_err(|_| ScopeError::InvalidOrganization)?;
    if authenticated_organization != object.organization_id() {
        return Err(ScopeError::OrganizationMismatch);
    }
    Ok(())
}

/// Contrôle d'association du port et du hub avant toute configuration en mémoire.
pub fn check_port_hub_binding(
    authenticated_organization: &str,
    port: &kvp_protocol::v2::Port,
    hub: &kvp_protocol::v2::Hub,
) -> Result<(), ScopeError> {
    check_organization_scope(authenticated_organization, port)?;
    check_organization_scope(authenticated_organization, hub)?;
    if port.hub_id != hub.id {
        return Err(ScopeError::HubMismatch);
    }
    Ok(())
}

/// Événement structuré borné à des métadonnées ; aucun contenu de trame ou secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEvent<'a> {
    pub event: &'a str,
    pub result: &'a str,
    pub correlation_id: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_policy_denies_every_request() {
        assert_eq!(
            DenyAll.authorize("admin", "connect", "hub"),
            AuthorizationDecision::Deny
        );
        assert_eq!(DenyAll.authorize("", "", ""), AuthorizationDecision::Deny);
    }

    #[test]
    fn organization_and_hub_boundaries_are_checked() {
        use kvp_protocol::v2::{Hub, Port};
        use kvp_protocol::{HubMode, PortKind};
        let hub = Hub {
            id: "shared-id".into(),
            organization_id: "org-a".into(),
            name: "Hub".into(),
            mode: HubMode::L2,
            enabled: true,
            policy_version: 1,
        };
        let mut port = Port {
            id: "port".into(),
            organization_id: "org-a".into(),
            hub_id: "shared-id".into(),
            kind: PortKind::Client,
            enabled: true,
        };
        assert_eq!(check_port_hub_binding("org-a", &port, &hub), Ok(()));
        port.organization_id = "org-b".into();
        assert_eq!(
            check_port_hub_binding("org-a", &port, &hub),
            Err(ScopeError::OrganizationMismatch)
        );
        port.organization_id = "org-a".into();
        assert_eq!(
            check_port_hub_binding("org-b", &port, &hub),
            Err(ScopeError::OrganizationMismatch)
        );
        port.hub_id = "another".into();
        assert_eq!(
            check_port_hub_binding("org-a", &port, &hub),
            Err(ScopeError::HubMismatch)
        );
        assert_eq!(
            check_port_hub_binding("", &port, &hub),
            Err(ScopeError::InvalidOrganization)
        );
        assert_eq!(
            DenyAll.authorize("principal", "connect", "shared-id"),
            AuthorizationDecision::Deny
        );
    }
}
