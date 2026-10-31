//! LAB_ONLY: organization-scoped in-memory hub registry.
//!
//! The caller must obtain `authenticated_organization` from a verified identity
//! and authorization decision, never from a network request. This registry does
//! not itself authenticate principals or implement administration privileges.
use std::collections::BTreeMap;

use crate::{Hub, Limits};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FabricError {
    InvalidIdentifier,
    OrganizationDenied,
    DuplicateHub,
    UnknownHub,
    HubLimit,
    HubNotEmpty,
}

/// Keys are a pair of opaque, case-sensitive identifiers, never names inferred
/// from a hub or tenant label. Identifiers are restricted to 64 ASCII bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct HubKey {
    organization_id: String,
    hub_id: String,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn key(
    authenticated_organization: &str,
    organization_id: &str,
    hub_id: &str,
) -> Result<HubKey, FabricError> {
    if !valid_id(authenticated_organization) || !valid_id(organization_id) || !valid_id(hub_id) {
        return Err(FabricError::InvalidIdentifier);
    }
    // Check authorization before the lookup so another organization's hubs
    // cannot be enumerated through success vs. unknown-hub responses.
    if authenticated_organization != organization_id {
        return Err(FabricError::OrganizationDenied);
    }
    Ok(HubKey {
        organization_id: organization_id.to_owned(),
        hub_id: hub_id.to_owned(),
    })
}

pub struct Fabric {
    hubs: BTreeMap<HubKey, Hub>,
    max_hubs: usize,
}
impl Fabric {
    pub fn new(max_hubs: usize) -> Self {
        Self {
            hubs: BTreeMap::new(),
            max_hubs,
        }
    }
    /// Nombre de hubs réellement présents, toutes organisations comprises.
    pub fn hub_count(&self) -> usize {
        self.hubs.len()
    }

    pub fn create_hub(
        &mut self,
        authenticated_organization: &str,
        organization_id: &str,
        hub_id: &str,
        limits: Limits,
    ) -> Result<(), FabricError> {
        let key = key(authenticated_organization, organization_id, hub_id)?;
        if self.hubs.contains_key(&key) {
            return Err(FabricError::DuplicateHub);
        }
        if self.hubs.len() >= self.max_hubs {
            return Err(FabricError::HubLimit);
        }
        self.hubs.insert(key, Hub::new(limits));
        Ok(())
    }
    /// Remove only an empty virtual hub; never removes a hub with attached ports.
    pub fn remove_empty_hub(
        &mut self,
        authenticated_organization: &str,
        organization_id: &str,
        hub_id: &str,
    ) -> Result<(), FabricError> {
        let key = key(authenticated_organization, organization_id, hub_id)?;
        if !self
            .hubs
            .get(&key)
            .ok_or(FabricError::UnknownHub)?
            .is_empty()
        {
            return Err(FabricError::HubNotEmpty);
        }
        self.hubs.remove(&key);
        Ok(())
    }
    pub fn hub(
        &self,
        authenticated_organization: &str,
        organization_id: &str,
        hub_id: &str,
    ) -> Result<&Hub, FabricError> {
        let key = key(authenticated_organization, organization_id, hub_id)?;
        self.hubs.get(&key).ok_or(FabricError::UnknownHub)
    }
    pub fn hub_mut(
        &mut self,
        authenticated_organization: &str,
        organization_id: &str,
        hub_id: &str,
    ) -> Result<&mut Hub, FabricError> {
        let key = key(authenticated_organization, organization_id, hub_id)?;
        self.hubs.get_mut(&key).ok_or(FabricError::UnknownHub)
    }
}
