//! Interfaces de contrôle. Aucune décision positive sans moteur d'autorisation vérifié.
use serde::Serialize;

pub mod provider_selection;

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

/// Contrôle structurel préalable. Un succès ne signe pas la politique, n'authentifie
/// pas le pair et n'autorise pas l'activation du datapath.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessScopeError {
    InvalidContract,
    OrganizationMismatch,
    GatewayMismatch,
    PolicyMismatch,
    NodeMismatch,
    GatewayDisabled,
    MissingAccess,
    PortMismatch,
    RouteRequired,
    ObservationMismatch,
}

pub fn check_access_contract(
    authenticated_organization: &str,
    session: &kvp_protocol::v2::Session,
    gateway: &kvp_protocol::v2::Gateway,
    policy: &kvp_protocol::v2::Policy,
    port: Option<&kvp_protocol::v2::Port>,
) -> Result<(), AccessScopeError> {
    use kvp_protocol::v2::AccessBinding;
    use kvp_protocol::Validate;
    kvp_protocol::validate_identifier(authenticated_organization, "organization_id")
        .map_err(|_| AccessScopeError::InvalidContract)?;
    session
        .validate()
        .map_err(|_| AccessScopeError::InvalidContract)?;
    gateway
        .validate()
        .map_err(|_| AccessScopeError::InvalidContract)?;
    policy
        .validate()
        .map_err(|_| AccessScopeError::InvalidContract)?;
    if session.organization_id != authenticated_organization
        || gateway.organization_id != authenticated_organization
        || policy.organization_id != authenticated_organization
    {
        return Err(AccessScopeError::OrganizationMismatch);
    }
    let access = session
        .access
        .as_ref()
        .ok_or(AccessScopeError::MissingAccess)?;
    if !gateway.enabled {
        return Err(AccessScopeError::GatewayDisabled);
    }
    if gateway.id != access.gateway_id || gateway.protocol != access.protocol {
        return Err(AccessScopeError::GatewayMismatch);
    }
    if session.node_id != gateway.node_id {
        return Err(AccessScopeError::NodeMismatch);
    }
    if access.policy_id != policy.id
        || policy.decision != kvp_protocol::Decision::Allow
        || policy.action != "connect"
    {
        return Err(AccessScopeError::PolicyMismatch);
    }
    match &access.binding {
        AccessBinding::Port(id) => {
            if policy.scope != *id {
                return Err(AccessScopeError::PolicyMismatch);
            }
            if !access.protocol.supports_ethernet_port() {
                return Err(AccessScopeError::RouteRequired);
            }
            let port = port.ok_or(AccessScopeError::PortMismatch)?;
            port.validate()
                .map_err(|_| AccessScopeError::InvalidContract)?;
            if !port.enabled
                || port.organization_id != authenticated_organization
                || port.id != *id
                || port.hub_id != session.hub_id
            {
                return Err(AccessScopeError::PortMismatch);
            }
        }
        AccessBinding::Route(id) => {
            if policy.scope != *id {
                return Err(AccessScopeError::PolicyMismatch);
            }
            if port.is_some() {
                return Err(AccessScopeError::PortMismatch);
            }
        }
    }
    Ok(())
}

/// Corrèle une observation à la session décrite ; ne vérifie pas la provenance
/// de la télémétrie et ne déduit aucun état Connected.
pub fn check_access_observation(
    session: &kvp_protocol::v2::Session,
    observation: &kvp_protocol::v2::AccessObservation,
) -> Result<(), AccessScopeError> {
    use kvp_protocol::Validate;
    session
        .validate()
        .map_err(|_| AccessScopeError::InvalidContract)?;
    observation
        .validate()
        .map_err(|_| AccessScopeError::InvalidContract)?;
    let access = session
        .access
        .as_ref()
        .ok_or(AccessScopeError::MissingAccess)?;
    if observation.session_id != session.id
        || observation.organization_id != session.organization_id
        || observation.protocol != access.protocol
        || (observation.state == kvp_protocol::v2::ObservedAccessState::TrafficVerified
            && session.state != kvp_protocol::SessionState::Active)
        || (session.state == kvp_protocol::SessionState::Closed
            && matches!(
                observation.state,
                kvp_protocol::v2::ObservedAccessState::Authenticated
                    | kvp_protocol::v2::ObservedAccessState::TrafficVerified
            ))
    {
        return Err(AccessScopeError::ObservationMismatch);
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

    #[test]
    fn gateway_contract_rejects_cross_org_l2_ikev2_and_unavailable_gateway() {
        use kvp_protocol::v2::{
            AccessBinding, AccessObservation, AccessProtocol, Gateway, ObservedAccessState, Policy,
            Session, SessionAccess,
        };
        use kvp_protocol::{Decision, SessionState};
        let gateway = Gateway {
            id: "gw".into(),
            organization_id: "org-a".into(),
            node_id: "node".into(),
            protocol: AccessProtocol::Ikev2,
            enabled: true,
        };
        let policy = Policy {
            id: "policy".into(),
            organization_id: "org-a".into(),
            policy_version: 3,
            role: "client".into(),
            scope: "route".into(),
            action: "connect".into(),
            decision: Decision::Allow,
        };
        let session = Session {
            id: "session".into(),
            organization_id: "org-a".into(),
            principal_id: "user".into(),
            device_id: "device".into(),
            hub_id: "hub".into(),
            node_id: "node".into(),
            state: SessionState::Pending,
            access: Some(SessionAccess {
                gateway_id: "gw".into(),
                protocol: AccessProtocol::Ikev2,
                binding: AccessBinding::Route("route".into()),
                policy_id: "policy".into(),
            }),
        };
        assert_eq!(
            check_access_contract("org-a", &session, &gateway, &policy, None),
            Ok(())
        );
        let mut observation = AccessObservation {
            session_id: "session".into(),
            organization_id: "org-a".into(),
            protocol: AccessProtocol::Ikev2,
            state: ObservedAccessState::Unavailable,
            observed_at_unix_ms: 1,
        };
        assert_eq!(check_access_observation(&session, &observation), Ok(()));
        observation.organization_id = "org-b".into();
        assert_eq!(
            check_access_observation(&session, &observation),
            Err(AccessScopeError::ObservationMismatch)
        );
        observation.organization_id = "org-a".into();
        observation.protocol = AccessProtocol::Quic;
        assert_eq!(
            check_access_observation(&session, &observation),
            Err(AccessScopeError::ObservationMismatch)
        );
        observation.protocol = AccessProtocol::Ikev2;
        observation.state = ObservedAccessState::TrafficVerified;
        assert_eq!(
            check_access_observation(&session, &observation),
            Err(AccessScopeError::ObservationMismatch)
        );
        assert_eq!(
            check_access_contract("org-b", &session, &gateway, &policy, None),
            Err(AccessScopeError::OrganizationMismatch)
        );
        let mut bad = session.clone();
        bad.access.as_mut().unwrap().binding = AccessBinding::Port("port".into());
        assert_eq!(
            check_access_contract("org-a", &bad, &gateway, &policy, None),
            Err(AccessScopeError::InvalidContract)
        );
        let mut disabled = gateway.clone();
        disabled.enabled = false;
        assert_eq!(
            check_access_contract("org-a", &session, &disabled, &policy, None),
            Err(AccessScopeError::GatewayDisabled)
        );
        let mut denied = policy.clone();
        denied.decision = Decision::Deny;
        assert_eq!(
            check_access_contract("org-a", &session, &gateway, &denied, None),
            Err(AccessScopeError::PolicyMismatch)
        );
        denied.decision = Decision::Allow;
        denied.scope = "other-route".into();
        assert_eq!(
            check_access_contract("org-a", &session, &gateway, &denied, None),
            Err(AccessScopeError::PolicyMismatch)
        );

        // OpenVPN TUN may only reference an exact route, never an Ethernet hub port.
        // A validated contract is still not proof of server authentication or admission.
        let mut openvpn_gateway = gateway.clone();
        openvpn_gateway.protocol = AccessProtocol::OpenVpn;
        let mut openvpn_session = session.clone();
        openvpn_session.access.as_mut().unwrap().protocol = AccessProtocol::OpenVpn;
        assert_eq!(
            check_access_contract("org-a", &openvpn_session, &openvpn_gateway, &policy, None),
            Ok(())
        );
        let mut bad_openvpn = openvpn_session.clone();
        bad_openvpn.access.as_mut().unwrap().binding = AccessBinding::Port("port".into());
        assert_eq!(
            check_access_contract("org-a", &bad_openvpn, &openvpn_gateway, &policy, None),
            Err(AccessScopeError::InvalidContract)
        );
        assert_eq!(
            check_access_contract("org-b", &openvpn_session, &openvpn_gateway, &policy, None),
            Err(AccessScopeError::OrganizationMismatch)
        );
        let openvpn_observation = AccessObservation {
            session_id: "session".into(),
            organization_id: "org-a".into(),
            protocol: AccessProtocol::OpenVpn,
            state: ObservedAccessState::Unavailable,
            observed_at_unix_ms: 10,
        };
        assert_eq!(
            check_access_observation(&openvpn_session, &openvpn_observation),
            Ok(())
        );

        for protocol in [AccessProtocol::Sstp, AccessProtocol::Wireguard] {
            let mut candidate_gateway = gateway.clone();
            candidate_gateway.protocol = protocol;
            let mut candidate_session = session.clone();
            candidate_session.access.as_mut().unwrap().protocol = protocol;
            assert_eq!(
                check_access_contract(
                    "org-a",
                    &candidate_session,
                    &candidate_gateway,
                    &policy,
                    None
                ),
                Ok(())
            );
            assert_eq!(
                check_access_contract(
                    "org-b",
                    &candidate_session,
                    &candidate_gateway,
                    &policy,
                    None
                ),
                Err(AccessScopeError::OrganizationMismatch)
            );
            let mut other_gateway = candidate_gateway.clone();
            other_gateway.organization_id = "org-b".into();
            assert_eq!(
                check_access_contract("org-a", &candidate_session, &other_gateway, &policy, None),
                Err(AccessScopeError::OrganizationMismatch)
            );
            let mut other_policy = policy.clone();
            other_policy.organization_id = "org-b".into();
            assert_eq!(
                check_access_contract(
                    "org-a",
                    &candidate_session,
                    &candidate_gateway,
                    &other_policy,
                    None
                ),
                Err(AccessScopeError::OrganizationMismatch)
            );
            let mut candidate_observation = openvpn_observation.clone();
            candidate_observation.protocol = protocol;
            assert_eq!(
                check_access_observation(&candidate_session, &candidate_observation),
                Ok(())
            );
            candidate_observation.organization_id = "org-b".into();
            assert_eq!(
                check_access_observation(&candidate_session, &candidate_observation),
                Err(AccessScopeError::ObservationMismatch)
            );
            candidate_observation.organization_id = "org-a".into();
            candidate_observation.protocol = AccessProtocol::Quic;
            assert_eq!(
                check_access_observation(&candidate_session, &candidate_observation),
                Err(AccessScopeError::ObservationMismatch)
            );
            other_gateway = candidate_gateway.clone();
            other_gateway.protocol = AccessProtocol::Quic;
            assert_eq!(
                check_access_contract("org-a", &candidate_session, &other_gateway, &policy, None),
                Err(AccessScopeError::GatewayMismatch)
            );
            candidate_session.access.as_mut().unwrap().binding = AccessBinding::Port("port".into());
            assert_eq!(
                check_access_contract(
                    "org-a",
                    &candidate_session,
                    &candidate_gateway,
                    &policy,
                    None
                ),
                Err(AccessScopeError::InvalidContract)
            );
        }
    }

    #[test]
    fn sstp_wireguard_selection_has_no_fallback_or_ethernet_binding() {
        use crate::provider_selection::{
            plan, Layer, Provider, ProviderState, ResourceClaims, ResourceSnapshot,
            ResourceSnapshotContext, SelectionError, SelectionPolicy, SelectionRequest,
        };
        use kvp_protocol::v2::AccessProtocol;
        let snapshot = ResourceSnapshot {
            provenance: "test-owner".into(),
            epoch_before: 1,
            epoch_after: 1,
            captured_at: 1,
            expires_at: 3,
            all_providers_and_organizations: true,
            routes_complete: true,
            dns_complete: true,
            claims: vec![
                ResourceClaims {
                    organization_id: "org-a".into(),
                    provider_id: "explicit".into(),
                    routes: vec![],
                    dns_suffixes: vec![],
                },
                ResourceClaims {
                    organization_id: "org-a".into(),
                    provider_id: "fallback".into(),
                    routes: vec![],
                    dns_suffixes: vec![],
                },
            ],
        };
        let current = ResourceSnapshotContext {
            provenance: "test-owner".into(),
            current_epoch: 1,
            now: 2,
        };
        for protocol in [AccessProtocol::Sstp, AccessProtocol::Wireguard] {
            let policy = SelectionPolicy {
                organization_id: "org-a".into(),
                provider_id: "explicit".into(),
                protocol,
                l2: true,
                l3: true,
            };
            let mut request = SelectionRequest {
                organization_id: "org-a".into(),
                provider_id: "explicit".into(),
                protocol,
                layer: Layer::L3,
                routes: vec![],
                dns_suffixes: vec![],
            };
            let mut providers = vec![
                Provider {
                    organization_id: "org-a".into(),
                    id: "explicit".into(),
                    protocol,
                    l2: true,
                    l3: true,
                    state: ProviderState::Unavailable,
                },
                Provider {
                    organization_id: "org-a".into(),
                    id: "fallback".into(),
                    protocol: AccessProtocol::Quic,
                    l2: true,
                    l3: true,
                    state: ProviderState::Ready,
                },
            ];
            assert_eq!(
                plan("org-a", &policy, &request, &providers, &snapshot, &current),
                Err(SelectionError::ProviderNotReady)
            );
            providers[0].state = ProviderState::Ready;
            assert!(plan("org-a", &policy, &request, &providers, &snapshot, &current).is_ok());
            request.layer = Layer::L2;
            assert_eq!(
                plan("org-a", &policy, &request, &providers, &snapshot, &current),
                Err(SelectionError::LayerUnsupported)
            );
            request.layer = Layer::L3;
            request.provider_id = "fallback".into();
            request.protocol = AccessProtocol::Quic;
            assert_eq!(
                plan("org-a", &policy, &request, &providers, &snapshot, &current),
                Err(SelectionError::PolicyMismatch)
            );
        }
    }
}
