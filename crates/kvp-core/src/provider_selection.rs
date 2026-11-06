//! Planification uniquement : aucun backend, aucune admission ni réservation OS.
//!
//! Le fournisseur de ces données doit authentifier l'identité et la provenance,
//! vérifier la politique et la fraîcheur de l'inventaire. Une réussite n'établit
//! aucune de ces garanties. Les capacités L2/L3 de SelectionPolicy ne prouvent
//! aucun droit sur une route ou un suffixe DNS : l'appelant doit vérifier chaque
//! ressource exacte auprès du validateur de politique signée effective. Les
//! ressources doivent être revalidées et réservées atomiquement par leur
//! propriétaire avant tout effet ; ce contrôle est local
//! à l'instantané fourni et ne protège pas contre les changements concurrents.

use kvp_protocol::{v2::AccessProtocol, validate_identifier};
use std::{collections::HashSet, net::Ipv4Addr};

const MAX_ITEMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    L2,
    L3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderState {
    Unsupported,
    Unconfigured,
    Unavailable,
    Ready,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

/// Tous les champs sont des observations externes : aucun état n'est inventé ici.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub organization_id: String,
    pub id: String,
    pub protocol: AccessProtocol,
    pub l2: bool,
    pub l3: bool,
    pub state: ProviderState,
}

/// Déclaration descriptive : l2/l3 n'accordent aucun droit sur les routes ou DNS.
/// L'appelant doit obtenir et vérifier les droits exacts de la politique signée effective.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionPolicy {
    pub organization_id: String,
    pub provider_id: String,
    pub protocol: AccessProtocol,
    pub l2: bool,
    pub l3: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionRequest {
    pub organization_id: String,
    pub provider_id: String,
    pub protocol: AccessProtocol,
    pub layer: Layer,
    pub routes: Vec<String>,
    pub dns_suffixes: Vec<String>,
}

/// Instantané des ressources déjà revendiquées sur la même machine, toutes
/// organisations comprises. Une liste partielle ne peut établir l'unicité.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceClaims {
    pub organization_id: String,
    pub provider_id: String,
    pub routes: Vec<String>,
    pub dns_suffixes: Vec<String>,
}

/// Attestation de collecte fournie par le propriétaire des ressources. Les deux
/// epochs doivent encadrer une lecture cohérente de tous les providers et de
/// toutes les organisations, routes et DNS compris. Une liste vide ne suffit
/// jamais ; chaque provider recensé figure même lorsqu'il ne détient rien.
/// Ce type ne prouve pas lui-même l'authenticité ni l'exhaustivité de la source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSnapshot {
    pub provenance: String,
    pub epoch_before: u64,
    pub epoch_after: u64,
    pub captured_at: u64,
    pub expires_at: u64,
    pub all_providers_and_organizations: bool,
    pub routes_complete: bool,
    pub dns_complete: bool,
    pub claims: Vec<ResourceClaims>,
}

/// Valeurs actuelles obtenues indépendamment de l'instantané auprès du même
/// propriétaire authentifié et d'une horloge fiable (secondes Unix).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSnapshotContext {
    pub provenance: String,
    pub current_epoch: u64,
    pub now: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePlan {
    pub resource_provenance: String,
    pub resource_epoch: u64,
    pub resource_expires_at: u64,
    pub organization_id: String,
    pub provider_id: String,
    pub protocol: AccessProtocol,
    pub layer: Layer,
    pub routes: Vec<String>,
    pub dns_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionError {
    InvalidInput,
    OrganizationMismatch,
    PolicyMismatch,
    ProviderMissing,
    DuplicateProvider,
    ProtocolMismatch,
    LayerUnsupported,
    ProviderNotReady,
    ResourceConflict,
    SnapshotUnavailable,
}

fn identifier(value: &str) -> Result<(), SelectionError> {
    validate_identifier(value, "id").map_err(|_| SelectionError::InvalidInput)
}

// Canonical RFC1918 IPv4 networks only, entirely within one private block.
// No default route and no host bits. IPv6 fails
// closed until overlap and ownership rules exist for it.
fn route(value: &str) -> Result<(u32, u8), SelectionError> {
    let (address, size) = value.split_once('/').ok_or(SelectionError::InvalidInput)?;
    let ip: Ipv4Addr = address.parse().map_err(|_| SelectionError::InvalidInput)?;
    let prefix: u8 = size.parse().map_err(|_| SelectionError::InvalidInput)?;
    if prefix == 0 || prefix > 32 || ip.to_string() != address || prefix.to_string() != size {
        return Err(SelectionError::InvalidInput);
    }
    let network = u32::from(ip);
    let mask = u32::MAX << (32 - prefix);
    if network & mask != network {
        return Err(SelectionError::InvalidInput);
    }
    let private = [
        (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8),
        (u32::from(Ipv4Addr::new(172, 16, 0, 0)), 12),
        (u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16),
    ];
    if !private
        .iter()
        .any(|(base, bits)| prefix >= *bits && network >> (32 - bits) == base >> (32 - bits))
    {
        return Err(SelectionError::InvalidInput);
    }
    Ok((network, prefix))
}

fn dns(value: &str) -> Result<String, SelectionError> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err(SelectionError::InvalidInput);
    }
    let canonical = name.to_ascii_lowercase();
    for label in canonical.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(SelectionError::InvalidInput);
        }
    }
    Ok(canonical)
}

fn routes_overlap(a: (u32, u8), b: (u32, u8)) -> bool {
    let mask = u32::MAX << (32 - a.1.min(b.1));
    a.0 & mask == b.0 & mask
}

fn dns_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.strip_suffix(b)
            .is_some_and(|prefix| prefix.ends_with('.'))
        || b.strip_suffix(a)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Choisit exactement le provider demandé, sans fallback ni classement implicite.
/// L'instantané doit être exhaustif pour tous les providers et organisations
/// partageant la machine. Sa provenance, son epoch actuel et l'horloge doivent
/// être obtenus indépendamment auprès de sources fiables par l'appelant.
/// Il faut revérifier l'epoch et réserver atomiquement avant tout effet.
/// Un plan n'accorde aucun droit de route ou DNS : l'appelant doit vérifier chaque
/// ressource exacte contre la politique signée effective avant tout effet.
pub fn plan(
    authenticated_organization: &str,
    policy: &SelectionPolicy,
    request: &SelectionRequest,
    providers: &[Provider],
    snapshot: &ResourceSnapshot,
    current: &ResourceSnapshotContext,
) -> Result<CandidatePlan, SelectionError> {
    identifier(&snapshot.provenance).map_err(|_| SelectionError::SnapshotUnavailable)?;
    identifier(&current.provenance).map_err(|_| SelectionError::SnapshotUnavailable)?;
    if snapshot.provenance != current.provenance
        || snapshot.epoch_before == 0
        || snapshot.epoch_before != snapshot.epoch_after
        || snapshot.epoch_after != current.current_epoch
        || snapshot.captured_at == 0
        || snapshot.captured_at > current.now
        || current.now >= snapshot.expires_at
        || !snapshot.all_providers_and_organizations
        || !snapshot.routes_complete
        || !snapshot.dns_complete
        || snapshot.claims.is_empty()
    {
        return Err(SelectionError::SnapshotUnavailable);
    }
    identifier(authenticated_organization)?;
    identifier(&policy.organization_id)?;
    identifier(&request.organization_id)?;
    identifier(&policy.provider_id)?;
    identifier(&request.provider_id)?;
    if policy.organization_id != authenticated_organization
        || request.organization_id != authenticated_organization
    {
        return Err(SelectionError::OrganizationMismatch);
    }
    if request.provider_id != policy.provider_id || request.protocol != policy.protocol {
        return Err(SelectionError::PolicyMismatch);
    }
    if providers.len() > MAX_ITEMS
        || snapshot.claims.len() > MAX_ITEMS
        || request.routes.len() > MAX_ITEMS
        || request.dns_suffixes.len() > MAX_ITEMS
    {
        return Err(SelectionError::InvalidInput);
    }
    let mut ids = HashSet::new();
    for provider in providers {
        identifier(&provider.organization_id)?;
        identifier(&provider.id)?;
        if provider.organization_id != authenticated_organization {
            return Err(SelectionError::OrganizationMismatch);
        }
        if !ids.insert(&provider.id) {
            return Err(SelectionError::DuplicateProvider);
        }
    }
    let selected = providers
        .iter()
        .find(|p| p.id == request.provider_id)
        .ok_or(SelectionError::ProviderMissing)?;
    if selected.protocol != request.protocol {
        return Err(SelectionError::ProtocolMismatch);
    }
    let allowed = match request.layer {
        Layer::L2 => policy.l2 && selected.l2 && request.protocol.supports_ethernet_port(),
        Layer::L3 => policy.l3 && selected.l3,
    };
    if !allowed {
        return Err(SelectionError::LayerUnsupported);
    }
    if selected.state != ProviderState::Ready {
        return Err(SelectionError::ProviderNotReady);
    }

    let mut owners = HashSet::new();
    for claim in &snapshot.claims {
        identifier(&claim.organization_id)?;
        identifier(&claim.provider_id)?;
        if !owners.insert((&claim.organization_id, &claim.provider_id)) {
            return Err(SelectionError::SnapshotUnavailable);
        }
    }
    if providers
        .iter()
        .any(|provider| !owners.contains(&(&provider.organization_id, &provider.id)))
    {
        return Err(SelectionError::SnapshotUnavailable);
    }
    let mut routes = Vec::new();
    let mut names = Vec::new();
    let mut add_claims =
        |route_values: &[String], dns_values: &[String]| -> Result<(), SelectionError> {
            if route_values.len() > MAX_ITEMS
                || dns_values.len() > MAX_ITEMS
                || routes.len() + route_values.len() > MAX_ITEMS
                || names.len() + dns_values.len() > MAX_ITEMS
            {
                return Err(SelectionError::InvalidInput);
            }
            for value in route_values {
                let candidate = route(value)?;
                if routes
                    .iter()
                    .any(|previous| routes_overlap(*previous, candidate))
                {
                    return Err(SelectionError::ResourceConflict);
                }
                routes.push(candidate);
            }
            for value in dns_values {
                let candidate = dns(value)?;
                if names
                    .iter()
                    .any(|previous: &String| dns_overlap(previous, &candidate))
                {
                    return Err(SelectionError::ResourceConflict);
                }
                names.push(candidate);
            }
            Ok(())
        };
    for claim in &snapshot.claims {
        identifier(&claim.organization_id)?;
        add_claims(&claim.routes, &claim.dns_suffixes)?;
    }
    add_claims(&request.routes, &request.dns_suffixes)?;
    Ok(CandidatePlan {
        resource_provenance: snapshot.provenance.clone(),
        resource_epoch: snapshot.epoch_after,
        resource_expires_at: snapshot.expires_at,
        organization_id: authenticated_organization.to_owned(),
        provider_id: selected.id.clone(),
        protocol: selected.protocol,
        layer: request.layer,
        routes: request.routes.clone(),
        dns_suffixes: request
            .dns_suffixes
            .iter()
            .map(|name| dns(name).expect("validated suffix"))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (SelectionPolicy, SelectionRequest, Vec<Provider>) {
        let policy = SelectionPolicy {
            organization_id: "org-a".into(),
            provider_id: "gw-a".into(),
            protocol: AccessProtocol::Quic,
            l2: true,
            l3: true,
        };
        let request = SelectionRequest {
            organization_id: "org-a".into(),
            provider_id: "gw-a".into(),
            protocol: AccessProtocol::Quic,
            layer: Layer::L3,
            routes: vec!["10.2.0.0/24".into()],
            dns_suffixes: vec!["Example.Test.".into()],
        };
        let providers = vec![Provider {
            organization_id: "org-a".into(),
            id: "gw-a".into(),
            protocol: AccessProtocol::Quic,
            l2: true,
            l3: true,
            state: ProviderState::Ready,
        }];
        (policy, request, providers)
    }

    fn snapshot(claims: &[ResourceClaims]) -> ResourceSnapshot {
        let mut owners = vec![ResourceClaims {
            organization_id: "org-a".into(),
            provider_id: "gw-a".into(),
            routes: vec![],
            dns_suffixes: vec![],
        }];
        owners.extend_from_slice(claims);
        ResourceSnapshot {
            provenance: "test-owner".into(),
            epoch_before: 7,
            epoch_after: 7,
            captured_at: 100,
            expires_at: 200,
            all_providers_and_organizations: true,
            routes_complete: true,
            dns_complete: true,
            claims: owners,
        }
    }

    fn context() -> ResourceSnapshotContext {
        ResourceSnapshotContext {
            provenance: "test-owner".into(),
            current_epoch: 7,
            now: 150,
        }
    }

    #[test]
    fn exact_selection_returns_only_a_candidate() {
        let (policy, request, providers) = fixture();
        let result = plan(
            "org-a",
            &policy,
            &request,
            &providers,
            &snapshot(&[]),
            &context(),
        )
        .unwrap();
        assert_eq!(result.organization_id, "org-a");
        assert_eq!(result.provider_id, "gw-a");
        assert_eq!(result.protocol, AccessProtocol::Quic);
        assert_eq!(result.dns_suffixes, ["example.test"]);
        assert_eq!(result.routes, ["10.2.0.0/24"]);
    }

    #[test]
    fn unavailable_snapshot_and_epoch_changes_fail_closed() {
        let (policy, request, providers) = fixture();
        let mut bad = snapshot(&[]);
        bad.claims.clear(); // même une déclaration complète vide ne suffit pas
        assert_eq!(
            plan("org-a", &policy, &request, &providers, &bad, &context()),
            Err(SelectionError::SnapshotUnavailable)
        );
        for invalidate in [
            |s: &mut ResourceSnapshot| s.all_providers_and_organizations = false,
            |s: &mut ResourceSnapshot| s.routes_complete = false,
            |s: &mut ResourceSnapshot| s.dns_complete = false,
            |s: &mut ResourceSnapshot| s.epoch_after += 1,
            |s: &mut ResourceSnapshot| s.epoch_before = 0,
            |s: &mut ResourceSnapshot| s.captured_at = 151,
            |s: &mut ResourceSnapshot| s.captured_at = 0,
            |s: &mut ResourceSnapshot| s.expires_at = 150,
            |s: &mut ResourceSnapshot| s.provenance = "other-owner".into(),
            |s: &mut ResourceSnapshot| s.claims[0].provider_id = "other".into(),
            |s: &mut ResourceSnapshot| s.claims.push(s.claims[0].clone()),
        ] {
            let mut bad = snapshot(&[]);
            invalidate(&mut bad);
            assert_eq!(
                plan("org-a", &policy, &request, &providers, &bad, &context()),
                Err(SelectionError::SnapshotUnavailable)
            );
        }
        let mut stale = context();
        stale.current_epoch += 1;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &stale
            ),
            Err(SelectionError::SnapshotUnavailable)
        );
        let mut second = providers.clone();
        second.push(Provider {
            id: "other".into(),
            ..providers[0].clone()
        });
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &second,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::SnapshotUnavailable)
        );
        let candidate = plan(
            "org-a",
            &policy,
            &request,
            &providers,
            &snapshot(&[]),
            &context(),
        )
        .unwrap();
        assert_eq!(
            (
                candidate.resource_provenance.as_str(),
                candidate.resource_epoch,
                candidate.resource_expires_at
            ),
            ("test-owner", 7, 200)
        );
    }

    #[test]
    fn no_cross_org_or_implicit_fallback() {
        let (mut policy, mut request, mut providers) = fixture();
        assert_eq!(
            plan(
                "org-b",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::OrganizationMismatch)
        );
        request.organization_id = "org-b".into();
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::OrganizationMismatch)
        );
        request.organization_id = "org-a".into();
        policy.provider_id = "gw-b".into();
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::PolicyMismatch)
        );
        policy.provider_id = "gw-a".into();
        request.protocol = AccessProtocol::Ikev2;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::PolicyMismatch)
        );
        request.protocol = AccessProtocol::Quic;
        providers[0].protocol = AccessProtocol::OpenVpn;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::ProtocolMismatch)
        );
        providers[0].protocol = AccessProtocol::Quic;
        providers[0].organization_id = "org-b".into();
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::OrganizationMismatch)
        );
        providers[0].organization_id = "org-a".into();
        providers.push(providers[0].clone());
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::DuplicateProvider)
        );
        providers.clear();
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::ProviderMissing)
        );
        providers.push(Provider {
            organization_id: "org-a".into(),
            id: "gw-b".into(),
            protocol: AccessProtocol::Quic,
            l2: true,
            l3: true,
            state: ProviderState::Ready,
        });
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::ProviderMissing)
        );
    }

    #[test]
    fn only_ready_and_authorized_layer_is_selectable() {
        let (mut policy, mut request, mut providers) = fixture();
        for state in [
            ProviderState::Unsupported,
            ProviderState::Unconfigured,
            ProviderState::Unavailable,
            ProviderState::Connecting,
            ProviderState::Connected,
            ProviderState::Disconnecting,
            ProviderState::Error,
        ] {
            providers[0].state = state;
            assert_eq!(
                plan(
                    "org-a",
                    &policy,
                    &request,
                    &providers,
                    &snapshot(&[]),
                    &context()
                ),
                Err(SelectionError::ProviderNotReady)
            );
        }
        providers[0].state = ProviderState::Ready;
        policy.l3 = false;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::LayerUnsupported)
        );
        policy.l3 = true;
        providers[0].l3 = false;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::LayerUnsupported)
        );
        request.layer = Layer::L2;
        assert!(plan(
            "org-a",
            &policy,
            &request,
            &providers,
            &snapshot(&[]),
            &context()
        )
        .is_ok());
        policy.l2 = false;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::LayerUnsupported)
        );
        policy.l2 = true;
        policy.protocol = AccessProtocol::Ikev2;
        request.protocol = AccessProtocol::Ikev2;
        providers[0].protocol = AccessProtocol::Ikev2;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::LayerUnsupported)
        );
        policy.protocol = AccessProtocol::OpenVpn;
        request.protocol = AccessProtocol::OpenVpn;
        providers[0].protocol = AccessProtocol::OpenVpn;
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::LayerUnsupported)
        );
    }

    #[test]
    fn overlapping_routes_and_dns_are_refused_across_all_owners() {
        let (policy, mut request, providers) = fixture();
        let mut claims = vec![ResourceClaims {
            organization_id: "org-b".into(),
            provider_id: "other".into(),
            routes: vec!["10.2.0.0/16".into()],
            dns_suffixes: vec![],
        }];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&claims),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
        claims[0].routes = vec!["10.2.0.128/25".into()];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&claims),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
        claims[0].routes = vec!["10.3.0.0/16".into()];
        claims[0].dns_suffixes = vec!["SUB.EXAMPLE.TEST.".into()];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&claims),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
        claims[0].dns_suffixes = vec!["notexample.test".into()];
        assert!(plan(
            "org-a",
            &policy,
            &request,
            &providers,
            &snapshot(&claims),
            &context()
        )
        .is_ok());
        request.routes.push("10.2.0.128/25".into());
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
        request.routes.pop();
        request.dns_suffixes.push("EXAMPLE.TEST".into());
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
    }

    #[test]
    fn conflicts_between_cross_org_owners_are_rejected_without_requested_resources() {
        let (policy, mut request, providers) = fixture();
        request.routes.clear();
        request.dns_suffixes.clear();
        let mut claims = vec![
            ResourceClaims {
                organization_id: "org-b".into(),
                provider_id: "shared".into(),
                routes: vec!["10.40.0.0/16".into()],
                dns_suffixes: vec![],
            },
            ResourceClaims {
                organization_id: "org-c".into(),
                provider_id: "shared".into(),
                routes: vec!["10.40.1.0/24".into()],
                dns_suffixes: vec![],
            },
        ];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&claims),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
        claims[1].routes = vec!["10.41.0.0/16".into()];
        claims[0].dns_suffixes = vec!["Example.Test.".into()];
        claims[1].dns_suffixes = vec!["sub.example.test".into()];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&claims),
                &context()
            ),
            Err(SelectionError::ResourceConflict)
        );
    }

    #[test]
    fn invalid_or_unbounded_resource_views_fail_closed() {
        let (policy, mut request, providers) = fixture();
        for bad in [
            "0.0.0.0/0",
            "10.2.0.1/24",
            "10.2.0.0/024",
            "::/0",
            "10.2.0.0/33",
        ] {
            request.routes = vec![bad.into()];
            assert_eq!(
                plan(
                    "org-a",
                    &policy,
                    &request,
                    &providers,
                    &snapshot(&[]),
                    &context()
                ),
                Err(SelectionError::InvalidInput)
            );
        }
        request.routes.clear();
        for bad in [
            "",
            ".",
            "*.example.test",
            "a..test",
            "-a.test",
            "a.test..",
            "é.test",
        ] {
            request.dns_suffixes = vec![bad.into()];
            assert_eq!(
                plan(
                    "org-a",
                    &policy,
                    &request,
                    &providers,
                    &snapshot(&[]),
                    &context()
                ),
                Err(SelectionError::InvalidInput)
            );
        }
        request.dns_suffixes.clear();
        let claims = [ResourceClaims {
            organization_id: "../bad".into(),
            provider_id: "other".into(),
            routes: vec![],
            dns_suffixes: vec![],
        }];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&claims),
                &context()
            ),
            Err(SelectionError::InvalidInput)
        );
        request.routes = vec!["10.0.0.0/8".into(); MAX_ITEMS + 1];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&[]),
                &context()
            ),
            Err(SelectionError::InvalidInput)
        );
    }

    #[test]
    fn only_whole_rfc1918_prefixes_are_accepted() {
        let (policy, mut request, providers) = fixture();
        for private in [
            "10.0.0.0/8",
            "10.255.255.255/32",
            "172.16.0.0/12",
            "172.31.255.255/32",
            "192.168.0.0/16",
            "192.168.255.255/32",
        ] {
            request.routes = vec![private.into()];
            assert!(
                plan(
                    "org-a",
                    &policy,
                    &request,
                    &providers,
                    &snapshot(&[]),
                    &context()
                )
                .is_ok(),
                "{private}"
            );
        }
        for public in [
            "8.8.8.0/24",
            "9.255.255.255/32",
            "11.0.0.0/8",
            "172.15.255.255/32",
            "172.32.0.0/16",
            "192.167.255.255/32",
            "192.169.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "10.0.0.0/7",
            "172.0.0.0/11",
            "192.168.0.0/15",
        ] {
            request.routes = vec![public.into()];
            assert_eq!(
                plan(
                    "org-a",
                    &policy,
                    &request,
                    &providers,
                    &snapshot(&[]),
                    &context()
                ),
                Err(SelectionError::InvalidInput),
                "{public}"
            );
        }
        request.routes.clear();
        let existing = [ResourceClaims {
            organization_id: "org-b".into(),
            provider_id: "other".into(),
            routes: vec!["8.8.8.0/24".into()],
            dns_suffixes: vec![],
        }];
        assert_eq!(
            plan(
                "org-a",
                &policy,
                &request,
                &providers,
                &snapshot(&existing),
                &context()
            ),
            Err(SelectionError::InvalidInput)
        );
    }
}
