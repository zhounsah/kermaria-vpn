//! LAB_ONLY : politique signée et journal anti-rejeu local.
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{
    digest, hmac,
    signature::{UnparsedPublicKey, ED25519},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
    path::Path,
};
#[cfg(any(unix, windows))]
use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom},
};
use thiserror::Error;

pub mod openvpn;
pub mod production;
use openvpn::OpenVpnTunnelGrant;

/// Stable, domain-separated identity for an authenticated AD SID. This does
/// not grant access: the caller must also verify an explicit signed grant.
pub fn ad_subject_hash(organization: &str, sid: &str) -> Result<[u8; 32], Error> {
    if !valid_id(organization) || sid.len() > 184 {
        return Err(Error::Invalid);
    }
    let mut parts = sid.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return Err(Error::Invalid);
    }
    let canonical_number = |value: &str, maximum: u64| {
        !value.is_empty()
            && (value == "0" || !value.starts_with('0'))
            && value.bytes().all(|c| c.is_ascii_digit())
            && value.parse::<u64>().is_ok_and(|number| number <= maximum)
    };
    if !parts.next().is_some_and(|v| canonical_number(v, 0xffff_ffff_ffff)) {
        return Err(Error::Invalid);
    }
    let subauthorities: Vec<_> = parts.collect();
    if subauthorities.is_empty()
        || subauthorities.len() > 15
        || subauthorities.iter().any(|v| !canonical_number(v, u32::MAX.into()))
    {
        return Err(Error::Invalid);
    }
    let mut context = digest::Context::new(&digest::SHA256);
    context.update(b"KERMARIA-AD-SUBJECT-V1\0");
    context.update(&(organization.len() as u16).to_be_bytes());
    context.update(organization.as_bytes());
    context.update(&(sid.len() as u16).to_be_bytes());
    context.update(sid.as_bytes());
    let mut result = [0; 32];
    result.copy_from_slice(context.finish().as_ref());
    Ok(result)
}

/// Hash a canonical authenticated subject in its own identity namespace.
/// AD hashes remain byte-for-byte compatible with existing signed policies.
pub fn subject_hash(organization: &str, subject: &str) -> Result<[u8; 32], Error> {
    if let Some(id) = subject.strip_prefix("local:") {
        if !valid_id(organization) || id.len() != 32
            || !id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || id.bytes().all(|c| c == b'0')
        {
            return Err(Error::Invalid);
        }
        let mut context = digest::Context::new(&digest::SHA256);
        context.update(b"KERMARIA-LOCAL-SUBJECT-V1\0");
        context.update(&(organization.len() as u16).to_be_bytes());
        context.update(organization.as_bytes());
        context.update(&(subject.len() as u16).to_be_bytes());
        context.update(subject.as_bytes());
        let mut result = [0; 32];
        result.copy_from_slice(context.finish().as_ref());
        Ok(result)
    } else {
        ad_subject_hash(organization, subject)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u16,
    pub lab_only: bool,
    pub organization_id: String,
    pub revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub max_sessions: usize,
    pub queue_capacity: usize,
    pub bindings: Vec<Binding>,
    pub rules: Vec<Rule>,
    /// SHA-256 des certificats DER, hexadécimal minuscule.
    pub revoked_subjects: Vec<String>,
    #[serde(default)]
    pub router: Option<RouterConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ethernet_segments: Vec<EthernetSegment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_account_freshness: Vec<LocalAccountFreshness>,
    /// Administrator-supplied IP ACL, part of the signed policy bytes.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    pub ip_access_rules: Option<Vec<ip_access::IpAccessRule>>,
    /// Directional accounting annotations; they never grant transit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_unicast_quotas: Vec<PeerUnicastQuota>,
}

pub mod ip_access;

/// Signed per-hub limit for the age of local-account authentication data.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalAccountFreshness {
    pub hub_id: String,
    pub max_stale_seconds: u16,
}

/// Opt-in Ethernet forwarding for admitted L2 sessions on one hub segment.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EthernetSegment {
    pub hub_id: String,
    pub vlan_id: u16,
    pub bridge: Option<EthernetBridge>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EthernetBridge {
    pub port_id: u32,
    /// Canonical lowercase Windows interface GUID, without braces.
    pub interface_id: String,
    /// A single bridge port can carry several signed segments of its hub.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    pub trunk: Option<EthernetBridgeTrunk>,
    /// Optional ingress quota for known unicast to an admitted VPN client.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    pub max_unicast_frames_per_second: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EthernetBridgeTrunk {
    pub allowed_vlans: Vec<u16>,
    /// Untagged traffic is refused when no native VLAN has been configured.
    pub native_vlan: Option<u16>,
}
/// A canonical AD or local identity bound by the signed policy.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SubjectBinding {
    pub organization_id: String,
    pub subject_sid: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub source_mac: [u8; 6],
    pub allowed_modes: Vec<SubjectMode>,
    /// When present, AD group membership must be checked by the broker.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    pub required_group_sid: Option<String>,
    /// Authenticated certificate subject selected through KVP5, not a password grant.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    pub signed_certificate: Option<SignedCertificateIdentity>,
    /// Managed accounts can require proof that the AD user remains enabled without a group constraint.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_directory_freshness: bool,
    /// Optional ingress quota to a known bridge destination for an L2-only subject.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    pub max_unicast_frames_per_second: Option<u32>,
}

impl SubjectBinding {
    pub fn requires_directory_check(&self) -> bool {
        self.require_directory_freshness || self.required_group_sid.is_some()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedCertificateIdentity {
    pub authority_sha256: String,
    pub common_name: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SubjectMode { L2, L3 }

/// Explicit commercial certificate-mode authorization, signed with the policy.
/// The fingerprint must resolve to an existing certificate binding in the same hub.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CertificateModeGrant {
    pub hub_id: String,
    pub certificate_sha256: String,
    pub allowed_modes: Vec<SubjectMode>,
}

/// Exact configuration bytes authorized for one commercial site-to-site tunnel.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IpsecTunnelGrant {
    pub tunnel_id: String,
    pub configuration_sha256: String,
}

/// Explicit signed provider selection. Routes and DNS are exact subsets of the
/// existing, fully validated client-network grant for the same identity.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderGrant {
    pub organization_id: String,
    pub certificate_sha256: String,
    pub hub_id: String,
    pub port_id: u32,
    pub provider_id: String,
    pub protocol: ProviderProtocol,
    /// Canonical WireGuard public key; legacy grants may omit it but cannot authorize WG.
    #[serde(
        default,
        deserialize_with = "deserialize_present_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub wireguard_public_key: Option<String>,
    pub layer: ProviderLayer,
    pub routes: Vec<ClientRoute>,
    pub dns: Vec<ClientDns>,
    pub policy_revision: u64,
    pub policy_expires_at: u64,
}

fn deserialize_present_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderProtocol {
    Quic,
    TlsTcp,
    Wireguard,
    Openvpn,
    Ikev2,
    Sstp,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderLayer {
    L3,
    L2,
}

// Separate wire representation preserves existing Policy struct literals and
// rejects duplicate/unknown JSON fields through serde's struct visitor.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedPolicyDocument {
    version: u16,
    lab_only: bool,
    organization_id: String,
    revision: u64,
    issued_at: u64,
    expires_at: u64,
    max_sessions: usize,
    queue_capacity: usize,
    bindings: Vec<Binding>,
    rules: Vec<Rule>,
    revoked_subjects: Vec<String>,
    #[serde(default)]
    router: Option<RouterConfig>,
    #[serde(default)]
    provider_grants: Vec<ProviderGrant>,
    #[serde(default)]
    openvpn_tunnels: Vec<OpenVpnTunnelGrant>,
    #[serde(default)]
    subject_bindings: Vec<SubjectBinding>,
    #[serde(default)]
    certificate_mode_grants: Vec<CertificateModeGrant>,
    #[serde(default)]
    ipsec_tunnels: Vec<IpsecTunnelGrant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    local_account_freshness: Vec<LocalAccountFreshness>,
    #[serde(default)]
    ethernet_segments: Vec<EthernetSegment>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "ip_access::non_null")]
    ip_access_rules: Option<Vec<ip_access::IpAccessRule>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    peer_unicast_quotas: Vec<PeerUnicastQuota>,
}
impl SignedPolicyDocument {
    fn normalized_authorizations(document: &[u8]) -> Result<Vec<u8>, Error> {
        let mut signed: Self = serde_json::from_slice(document).map_err(|_| Error::Invalid)?;
        signed.revision = 0;
        signed.issued_at = 0;
        signed.expires_at = 0;
        serde_json::to_vec(&signed).map_err(|_| Error::Invalid)
    }

    fn split(self) -> (Policy, Vec<ProviderGrant>, Vec<OpenVpnTunnelGrant>, Vec<SubjectBinding>) {
        (
            Policy {
                version: self.version,
                lab_only: self.lab_only,
                organization_id: self.organization_id,
                revision: self.revision,
                issued_at: self.issued_at,
                expires_at: self.expires_at,
                max_sessions: self.max_sessions,
                queue_capacity: self.queue_capacity,
                bindings: self.bindings,
                rules: self.rules,
                revoked_subjects: self.revoked_subjects,
                router: self.router,
                ethernet_segments: self.ethernet_segments,
                local_account_freshness: self.local_account_freshness,
                ip_access_rules: self.ip_access_rules,
                peer_unicast_quotas: self.peer_unicast_quotas,
            },
            self.provider_grants,
            self.openvpn_tunnels,
            self.subject_bindings,
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    pub interfaces: Vec<RouterInterface>,
    pub permits: Vec<RouterPermit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub client_networks: Vec<ClientNetwork>,
    /// Explicit routed rights for a password-authenticated subject; independent of V1 certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_networks: Vec<SubjectNetwork>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SubjectNetwork {
    pub hub_id: String,
    pub port_id: u32,
    pub subject_sid: String,
    pub routes: Vec<ClientRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<ClientDns>,
    /// Optional accounting for one admitted L2 peer on an existing signed host route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routed_peer_limits: Vec<RoutedPeerLimit>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RoutedPeerLimit {
    pub peer_address: std::net::Ipv4Addr,
    pub peer_hub_id: String,
    pub peer_port_id: u32,
    pub peer_subject_sid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_subject_frames_per_second: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_subject_frames_per_second: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientNetwork {
    pub hub_id: String,
    pub port_id: u32,
    pub certificate_sha256: String,
    pub routes: Vec<ClientRoute>,
    pub dns: Vec<ClientDns>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientRoute {
    pub prefix: String,
    pub next_hop: std::net::Ipv4Addr,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientDns {
    pub suffix: String,
    pub servers: Vec<std::net::Ipv4Addr>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterInterface {
    pub id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub address: std::net::Ipv4Addr,
    pub network: std::net::Ipv4Addr,
    pub prefix: u8,
    pub mac: [u8; 6],
    pub mtu: u16,
    pub neighbors: Vec<RouterNeighbor>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterNeighbor {
    pub address: std::net::Ipv4Addr,
    pub mac: [u8; 6],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterPermit {
    pub from: String,
    pub to: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub certificate_der: Vec<u8>,
    pub organization_id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub source_mac: [u8; 6],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unicast_frames_per_second: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub organization_id: String,
    pub hub_id: String,
    pub from_port: u32,
    pub to_port: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerUnicastQuota {
    pub hub_id: String,
    pub from_port: u32,
    pub to_port: u32,
    pub max_frames_per_second: u32,
    pub authorization: PeerQuotaAuthorization,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PeerQuotaAuthorization { Rule, Segment }

/// A validated policy proposal, never an authorization until signed and verified.
/// The caller persists client_id separately; v2 policies contain no client identifier.
pub struct EnrollmentProposal<'a> {
    pub organization: &'a str,
    pub hub_id: &'a str,
    pub port_id: u32,
    pub vlan_id: u16,
    pub client_id: &'a str,
    pub mac: [u8; 6],
    pub certificate_der: &'a [u8],
    pub certificate_thumbprint: &'a str,
    pub acl: &'a [(u32, u32)],
}

/// Administrative changes are proposals only; the caller must sign, publish,
/// reload and independently confirm the resulting verified policy.
pub enum PortChange<'a> {
    RevokeCertificate,
    Edit { mac: [u8; 6], acl: &'a [(u32, u32)] },
}

/// Bind a change to an exact verified base, target and certificate. Revocation
/// is certificate-wide within the organization, including other hubs.
pub fn propose_port_change(
    effective: &VerifiedPolicy,
    organization: &str,
    hub_id: &str,
    port_id: u32,
    certificate_sha256: &str,
    base_revision: u64,
    base_sha256: &str,
    change: PortChange<'_>,
    now: u64,
    expires_at: u64,
) -> Result<Policy, Error> {
    let old = effective.policy();
    if organization != old.organization_id {
        return Err(Error::Denied);
    }
    if base_revision != old.revision || base_sha256 != fingerprint(effective.document()) {
        return Err(Error::Replay);
    }
    if now < old.issued_at || now >= old.expires_at || expires_at <= now {
        return Err(Error::Time);
    }
    // Policy alone cannot represent these signed extensions. Refuse instead of
    // silently discarding unrelated grants during serialization.
    if !effective.3.is_empty() || !effective.4.is_empty() || !effective.5.is_empty() {
        return Err(Error::Invalid);
    }
    if !valid_id(hub_id) || port_id == 0 || !is_hex_digest(certificate_sha256) {
        return Err(Error::Invalid);
    }
    let binding = old
        .bindings
        .iter()
        .find(|b| {
            b.hub_id == hub_id
                && b.port_id == port_id
                && fingerprint(&b.certificate_der) == certificate_sha256
        })
        .ok_or(Error::Denied)?;
    if old.revoked_subjects.iter().any(|s| s == certificate_sha256) {
        return Err(Error::Denied);
    }
    let mut next = old.clone();
    match change {
        PortChange::RevokeCertificate => {
            if next.revoked_subjects.len() >= 256 {
                return Err(Error::Invalid);
            }
            next.revoked_subjects.push(certificate_sha256.to_owned());
            next.peer_unicast_quotas.retain(|quota| quota.hub_id != hub_id ||
                (quota.from_port != port_id && quota.to_port != port_id));
            if let Some(router) = &mut next.router {
                router
                    .client_networks
                    .retain(|g| g.certificate_sha256 != certificate_sha256);
            }
        }
        PortChange::Edit { mac, acl } => {
            if mac == [0; 6]
                || mac[0] & 1 != 0
                || acl.len() > 4096
                || old.bindings.iter().any(|b| {
                    b.hub_id == hub_id
                        && b.port_id != port_id
                        && b.vlan_id == binding.vlan_id
                        && b.source_mac == mac
                })
                || old.router.as_ref().is_some_and(|r| {
                    r.interfaces.iter().any(|i| {
                        i.hub_id == hub_id
                            && i.vlan_id == binding.vlan_id
                            && (i.mac == mac
                                || (mac != binding.source_mac
                                    && i.neighbors.iter().any(|n| n.mac == binding.source_mac)))
                    })
                })
            {
                return Err(Error::Invalid);
            }
            let mut rules = BTreeSet::new();
            for &(from, to) in acl {
                let other = if from == port_id {
                    to
                } else if to == port_id {
                    from
                } else {
                    return Err(Error::Invalid);
                };
                let exists = old.bindings.iter().any(|b| {
                    b.hub_id == hub_id && b.port_id == other && b.vlan_id == binding.vlan_id
                }) || old.router.as_ref().is_some_and(|r| {
                    r.interfaces.iter().any(|i| {
                        i.hub_id == hub_id && i.port_id == other && i.vlan_id == binding.vlan_id
                    })
                });
                if other == port_id || !exists || !rules.insert((from, to)) {
                    return Err(Error::Invalid);
                }
            }
            next.bindings
                .iter_mut()
                .find(|b| b.hub_id == hub_id && b.port_id == port_id)
                .ok_or(Error::Invalid)?
                .source_mac = mac;
            next.rules
                .retain(|r| r.hub_id != hub_id || (r.from_port != port_id && r.to_port != port_id));
            if next.rules.len() + rules.len() > 4096 {
                return Err(Error::Invalid);
            }
            next.rules
                .extend(rules.into_iter().map(|(from_port, to_port)| Rule {
                    organization_id: organization.to_owned(),
                    hub_id: hub_id.to_owned(),
                    from_port,
                    to_port,
                }));
            let current_rules: BTreeSet<_> = next.rules.iter().map(|rule|
                (rule.hub_id.as_str(), rule.from_port, rule.to_port)).collect();
            next.peer_unicast_quotas.retain(|quota| quota.authorization != PeerQuotaAuthorization::Rule ||
                current_rules.contains(&(quota.hub_id.as_str(), quota.from_port, quota.to_port)));
            if let Some(router) = &next.router {
                validate_client_networks(&next, router)?;
            }
        }
    }
    next.revision = old.revision.checked_add(1).ok_or(Error::Replay)?;
    next.issued_at = now;
    next.expires_at = expires_at;
    Ok(next)
}

/// Prepare a new v2 policy from the effective verified policy. An empty hub
/// starts with the requested VLAN and no ACL; existing hubs must match their VLAN.
/// The caller must independently check that an empty administrative hub exists.
/// This function
/// does not sign, publish, persist an identity, or commit a revision. Provider
/// grants are not carried by Policy: a separately signed proposal must explicitly
/// reissue grants tied to its new revision and expiration.
pub fn propose_enrollment(
    effective: &VerifiedPolicy,
    input: &EnrollmentProposal<'_>,
    now: u64,
    expires_at: u64,
) -> Result<Policy, Error> {
    let old = effective.policy();
    if !effective.5.is_empty() { return Err(Error::Invalid); }
    if input.organization != old.organization_id {
        return Err(Error::Denied);
    }
    if now < old.issued_at || now >= old.expires_at || expires_at <= now {
        return Err(Error::Time);
    }
    if !valid_id(input.hub_id)
        || !valid_id(input.client_id)
        || input.port_id == 0
        || !(1..=4094).contains(&input.vlan_id)
        || input.mac == [0; 6]
        || input.mac[0] & 1 != 0
        || input.certificate_der.is_empty()
        || input.certificate_der.len() > 8192
        || !is_hex_digest(input.certificate_thumbprint)
        || fingerprint(input.certificate_der) != input.certificate_thumbprint
        || old
            .revoked_subjects
            .iter()
            .any(|s| s == input.certificate_thumbprint)
        || input.acl.len() > 4096
        || old.bindings.len() >= 256
    {
        return Err(Error::Invalid);
    }
    let mut vlans = BTreeSet::new();
    for binding in old.bindings.iter().filter(|b| b.hub_id == input.hub_id) {
        vlans.insert(binding.vlan_id);
        if binding.port_id == input.port_id
            || binding.source_mac == input.mac
            || binding.certificate_der == input.certificate_der
        {
            return Err(Error::Invalid);
        }
    }
    if vlans.len() > 1
        || vlans.iter().any(|vlan| *vlan != input.vlan_id)
        || (vlans.is_empty() != input.acl.is_empty())
    {
        return Err(Error::Invalid);
    }
    let vlan = input.vlan_id;
    if old.router.as_ref().is_some_and(|router| {
        router.interfaces.iter().any(|i| {
            i.hub_id == input.hub_id
                && (i.port_id == input.port_id || (i.vlan_id == vlan && i.mac == input.mac))
        })
    }) {
        return Err(Error::Invalid);
    }
    let mut rules = BTreeSet::new();
    for &(from, to) in input.acl {
        let other = if from == input.port_id {
            to
        } else if to == input.port_id {
            from
        } else {
            return Err(Error::Invalid);
        };
        if other == input.port_id
            || !old
                .bindings
                .iter()
                .any(|b| b.hub_id == input.hub_id && b.port_id == other && b.vlan_id == vlan)
            || !rules.insert((from, to))
        {
            return Err(Error::Invalid);
        }
    }
    if old
        .rules
        .len()
        .checked_add(rules.len())
        .is_none_or(|n| n > 4096)
    {
        return Err(Error::Invalid);
    }
    let mut next = old.clone();
    next.revision = old.revision.checked_add(1).ok_or(Error::Replay)?;
    next.issued_at = now;
    next.expires_at = expires_at;
    next.bindings.push(Binding {
        certificate_der: input.certificate_der.to_vec(),
        organization_id: input.organization.to_owned(),
        hub_id: input.hub_id.to_owned(),
        port_id: input.port_id,
        vlan_id: vlan,
        source_mac: input.mac,
        max_unicast_frames_per_second: None,
    });
    next.rules
        .extend(rules.into_iter().map(|(from_port, to_port)| Rule {
            organization_id: input.organization.to_owned(),
            hub_id: input.hub_id.to_owned(),
            from_port,
            to_port,
        }));
    Ok(next)
}

#[cfg(test)]
mod enrollment_proposal_tests {
    use super::*;

    #[test]
    fn peer_annotations_are_signed_scoped_and_do_not_create_rules() {
        use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
        use serde_json::json;
        let rng = SystemRandom::new();
        let key = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
        let mut p = policy().0;
        p.lab_only = false;
        p.bindings.clear();
        let mut doc = serde_json::to_value(&p).unwrap();
        let subject = |id: u32| json!({"organization_id":"org-a", "subject_sid":format!("local:{id:032x}"),
            "hub_id":"hub", "port_id":id, "vlan_id":10, "source_mac":[2,0,0,0,0,id], "allowed_modes":["l2"]});
        doc["subject_bindings"] = json!([subject(1), subject(2), subject(3)]);
        doc["rules"] = json!([{"organization_id":"org-a","hub_id":"hub","from_port":1,"to_port":2}]);
        let verify = |value: &serde_json::Value| {
            let bytes = serde_json::to_vec(value).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(&bytes, key.sign(&bytes).as_ref(), key.public_key().as_ref(), "org-a", 20, |_| Ok(()))
        };
        let old = verify(&doc).unwrap();
        assert!(old.policy().peer_unicast_quotas.is_empty());
        assert!(serde_json::to_value(old.policy()).unwrap().get("peer_unicast_quotas").is_none());
        doc["peer_unicast_quotas"] = json!([{"hub_id":"hub","from_port":1,"to_port":2,"max_frames_per_second":1200,"authorization":"rule"}]);
        let verified = verify(&doc).unwrap();
        assert_eq!(verified.policy().peer_unicast_quotas[0].max_frames_per_second, 1200);
        let bytes = serde_json::to_vec(&doc).unwrap();
        let sig = key.sign(&bytes);
        assert!(VerifiedPolicy::verify_active_candidate_readonly(&bytes, &[], key.public_key().as_ref(), "org-a", 20, |_| Ok(())).is_err());
        let mut changed = doc.clone();
        changed["peer_unicast_quotas"][0]["max_frames_per_second"] = json!(1201);
        assert!(VerifiedPolicy::verify_active_candidate_readonly(&serde_json::to_vec(&changed).unwrap(), sig.as_ref(), key.public_key().as_ref(), "org-a", 20, |_| Ok(())).is_err());
        for invalid in [json!(0), json!(65537), json!(null), json!(1.5)] {
            let mut bad = doc.clone(); bad["peer_unicast_quotas"][0]["max_frames_per_second"] = invalid;
            assert!(verify(&bad).is_err());
        }
        let mut bad = doc.clone(); bad["peer_unicast_quotas"][0]["to_port"] = json!(3);
        assert!(verify(&bad).is_err()); // no rule for 1 -> 3
        let mut bad = doc.clone(); bad["peer_unicast_quotas"] = json!(null);
        assert!(verify(&bad).is_err());
        let mut bad = doc.clone(); bad["peer_unicast_quotas"][0]["hub_id"] = json!("other-hub");
        assert!(verify(&bad).is_err());
        let mut bad = doc.clone(); bad["peer_unicast_quotas"][0]["to_port"] = json!(1);
        assert!(verify(&bad).is_err());
        let mut bad = doc.clone(); bad["peer_unicast_quotas"].as_array_mut().unwrap().push(doc["peer_unicast_quotas"][0].clone());
        assert!(verify(&bad).is_err());
        let mut bad = doc.clone(); bad["subject_bindings"][1]["vlan_id"] = json!(11);
        assert!(verify(&bad).is_err());
        let mut bad = doc.clone(); bad["subject_bindings"][1]["allowed_modes"] = json!(["l3"]);
        assert!(verify(&bad).is_err());
        let mut certificate = doc.clone();
        certificate["subject_bindings"].as_array_mut().unwrap().retain(|v| v["port_id"] != 1);
        certificate["bindings"] = json!([{"certificate_der":[1], "organization_id":"org-a", "hub_id":"hub",
            "port_id":1, "vlan_id":10, "source_mac":[2,0,0,0,0,1], "max_unicast_frames_per_second":2000}]);
        certificate["certificate_mode_grants"] = json!([{"hub_id":"hub", "certificate_sha256":fingerprint(&[1]), "allowed_modes":["l2"]}]);
        assert!(verify(&certificate).is_err()); // existing certificate unicast quota cannot be replaced
        certificate["bindings"][0].as_object_mut().unwrap().remove("max_unicast_frames_per_second");
        assert!(verify(&certificate).is_ok());
        let mut segment = doc.clone();
        segment["rules"] = json!([]);
        segment["ethernet_segments"] = json!([{"hub_id":"hub","vlan_id":10,"bridge":null}]);
        segment["peer_unicast_quotas"][0]["authorization"] = json!("segment");
        assert!(verify(&segment).is_ok());
        segment["ethernet_segments"] = json!([]);
        assert!(verify(&segment).is_err());
        segment["peer_unicast_quotas"][0]["authorization"] = json!("rule");
        assert!(verify(&segment).is_err()); // annotation never substitutes for an ACL
    }

    #[test]
    fn peer_annotations_withdraw_only_the_removed_local_port() {
        use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
        use serde_json::json;
        let key = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref()).unwrap();
        let mut p = policy().0; p.lab_only = false; p.bindings.clear();
        let mut doc = serde_json::to_value(&p).unwrap();
        doc["subject_bindings"] = json!((1..=3).map(|id| json!({"organization_id":"org-a", "subject_sid":format!("local:{id:032x}"),
            "hub_id":"hub", "port_id":id, "vlan_id":10, "source_mac":[2,0,0,0,0,id], "allowed_modes":["l2"]})).collect::<Vec<_>>());
        doc["ethernet_segments"] = json!([{"hub_id":"hub","vlan_id":10,"bridge":null}]);
        let quota = |from, to| json!({"hub_id":"hub","from_port":from,"to_port":to,"max_frames_per_second":1200,"authorization":"segment"});
        doc["peer_unicast_quotas"] = json!([quota(1,2),quota(2,1),quota(1,3)]);
        let verify = |value: &serde_json::Value| { let b = serde_json::to_vec(value).unwrap();
            VerifiedPolicy::verify_active_candidate_readonly(&b, key.sign(&b).as_ref(), key.public_key().as_ref(), "org-a", 20, |_| Ok(())).unwrap() };
        let old = verify(&doc);
        let mut next = doc.clone(); next["revision"] = json!(3);
        next["subject_bindings"].as_array_mut().unwrap().retain(|v| v["port_id"] != 2);
        next["peer_unicast_quotas"].as_array_mut().unwrap().retain(|v| v["from_port"] != 2 && v["to_port"] != 2);
        assert_eq!(verify(&next).local_l2_withdrawal_of(&old, 20).unwrap().port_id, 2);
        next["peer_unicast_quotas"][0]["max_frames_per_second"] = json!(1201);
        assert!(verify(&next).local_l2_withdrawal_of(&old, 20).is_none());
    }

    #[test]
    fn removing_an_acl_prunes_its_peer_annotation_without_touching_witnesses() {
        use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
        use serde_json::json;
        let key = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref()).unwrap();
        let mut p = policy().0; p.lab_only = false;
        let mut doc = serde_json::to_value(&p).unwrap();
        doc["bindings"] = json!((1..=3).map(|id: u8| json!({"certificate_der":[id],"organization_id":"org-a", "hub_id":"hub",
            "port_id":id,"vlan_id":10,"source_mac":[2,0,0,0,0,id]})).collect::<Vec<_>>());
        doc["certificate_mode_grants"] = json!((1..=3).map(|id: u8| json!({"hub_id":"hub", "certificate_sha256":fingerprint(&[id]),
            "allowed_modes":["l2"]})).collect::<Vec<_>>());
        let rule = |from, to| json!({"organization_id":"org-a","hub_id":"hub","from_port":from,"to_port":to});
        let quota = |from, to| json!({"hub_id":"hub","from_port":from,"to_port":to,"max_frames_per_second":1200,"authorization":"rule"});
        doc["rules"] = json!([rule(1,2),rule(1,3),rule(2,3)]);
        doc["peer_unicast_quotas"] = json!([quota(1,2),quota(1,3),quota(2,3)]);
        let bytes = serde_json::to_vec(&doc).unwrap();
        let verified = VerifiedPolicy::verify_active_candidate_readonly(&bytes, key.sign(&bytes).as_ref(), key.public_key().as_ref(), "org-a", 20, |_| Ok(())).unwrap();
        let proposed = propose_port_change(&verified, "org-a", "hub", 1, &fingerprint(&[1]), 2, &fingerprint(&bytes),
            PortChange::Edit { mac:[2,0,0,0,0,1], acl:&[(1,3)] }, 20, 90).unwrap();
        assert_eq!(proposed.peer_unicast_quotas.iter().map(|q| (q.from_port,q.to_port)).collect::<Vec<_>>(), [(1,3),(2,3)]);
        let revoked = propose_port_change(&verified, "org-a", "hub", 1, &fingerprint(&[1]), 2, &fingerprint(&bytes),
            PortChange::RevokeCertificate, 20, 90).unwrap();
        assert_eq!(revoked.peer_unicast_quotas.iter().map(|q| (q.from_port,q.to_port)).collect::<Vec<_>>(), [(2,3)]);
    }

    #[test]
    fn subject_unicast_quota_is_signed_bounded_and_l2_only() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use serde_json::json;
        let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let mut candidate = policy().0;
        candidate.lab_only = false;
        let mut document = serde_json::to_value(&candidate).unwrap();
        document["subject_bindings"] = json!([{
            "organization_id": "org-a", "subject_sid": "local:0123456789abcdef0123456789abcdef",
            "hub_id": "hub", "port_id": 2, "vlan_id": 10, "source_mac": [2,0,0,0,0,2],
            "allowed_modes": ["l2"], "max_unicast_frames_per_second": 1200
        }]);
        let bytes = serde_json::to_vec(&document).unwrap();
        let signature = signer.sign(&bytes);
        let verify = |bytes: &[u8], signature: &[u8]| VerifiedPolicy::verify_active_candidate_readonly(
            bytes, signature, signer.public_key().as_ref(), "org-a", 20, |_| Ok(()));
        assert_eq!(verify(&bytes, signature.as_ref()).unwrap().subject_bindings()[0].max_unicast_frames_per_second, Some(1200));
        for invalid in [json!(0), json!(65537), json!(null)] {
            let mut changed = document.clone();
            changed["subject_bindings"][0]["max_unicast_frames_per_second"] = invalid;
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert!(verify(&bytes, signer.sign(&bytes).as_ref()).is_err());
        }
        for modes in [json!(["l3"]), json!(["l2", "l3"])] {
            let mut changed = document.clone();
            changed["subject_bindings"][0]["allowed_modes"] = modes;
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert!(verify(&bytes, signer.sign(&bytes).as_ref()).is_err());
        }
        document["subject_bindings"][0]["max_unicast_frames_per_second"] = json!(1201);
        assert!(verify(&serde_json::to_vec(&document).unwrap(), signature.as_ref()).is_err());
    }

    #[test]
    fn local_account_freshness_is_signed_scoped_and_validated() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use serde_json::json;
        let key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let mut p = policy().0;
        p.lab_only = false;
        let mut document = serde_json::to_value(&p).unwrap();
        let verify = |bytes: &[u8], lab: bool| {
            let signature = key.sign(bytes);
            VerifiedPolicy::verify_and_commit_for_mode(bytes, signature.as_ref(), key.public_key().as_ref(), "org-a", 20, None, lab, |_, _| Ok(()))
        };
        let legacy = serde_json::to_vec(&document).unwrap();
        assert_eq!(verify(&legacy, false).unwrap().local_account_max_stale_seconds("hub"), 10);
        document["local_account_freshness"] = json!([
            {"hub_id":"hub", "max_stale_seconds":1},
            {"hub_id":"future-hub", "max_stale_seconds":7},
            {"hub_id":"upper-bound", "max_stale_seconds":10}
        ]);
        let bytes = serde_json::to_vec(&document).unwrap();
        let verified = verify(&bytes, false).unwrap();
        assert_eq!(verified.local_account_max_stale_seconds("hub"), 1);
        assert_eq!(verified.local_account_max_stale_seconds("future-hub"), 7);
        assert_eq!(verified.local_account_max_stale_seconds("upper-bound"), 10);
        assert_eq!(verified.local_account_max_stale_seconds("other"), 10);
        assert_eq!(verified.local_account_freshness().len(), 3);
        let changed = propose_port_change(&verified, "org-a", "hub", 1, &fingerprint(&[1]),
            verified.policy().revision, &fingerprint(verified.document()),
            PortChange::RevokeCertificate, 20, 90).unwrap();
        assert_eq!(changed.local_account_freshness, verified.local_account_freshness());
        let thumbprint = fingerprint(&[2]);
        let enrollment = EnrollmentProposal {
            organization: "org-a", hub_id: "hub", port_id: 2, vlan_id: 10,
            client_id: "client", mac: [2, 0, 0, 0, 0, 2], certificate_der: &[2],
            certificate_thumbprint: &thumbprint, acl: &[(1, 2)],
        };
        let enrolled = propose_enrollment(&verified, &enrollment, 20, 90).unwrap();
        assert_eq!(enrolled.local_account_freshness, verified.local_account_freshness());
        assert!(verified.authorize_subject("org-a", "future-hub", "LOCAL:test", SubjectMode::L2, 20).is_err());
        let signature = key.sign(&bytes);
        let mut altered = document.clone();
        altered["local_account_freshness"][0]["max_stale_seconds"] = json!(2);
        let altered = serde_json::to_vec(&altered).unwrap();
        assert!(VerifiedPolicy::verify_active_candidate_readonly(&altered, signature.as_ref(), key.public_key().as_ref(), "org-a", 20, |_| Ok(())).is_err());
        assert!(VerifiedPolicy::verify_active_candidate_readonly(&bytes, signature.as_ref(), key.public_key().as_ref(), "other-org", 20, |_| Ok(())).is_err());

        for bad in [json!([{ "hub_id":"hub", "max_stale_seconds":0 }]),
                    json!([{ "hub_id":"hub", "max_stale_seconds":11 }]),
                    json!([{ "hub_id":"hub", "max_stale_seconds":-1 }]),
                    json!([{ "hub_id":"hub", "max_stale_seconds":1.5 }]),
                    json!([{ "hub_id":"bad id", "max_stale_seconds":1 }]),
                    json!([{ "hub_id":"", "max_stale_seconds":1 }]),
                    json!([{ "hub_id":"hub", "max_stale_seconds":1, "extra":true }]),
                    json!([{ "hub_id":"hub", "max_stale_seconds":1 }, { "hub_id":"hub", "max_stale_seconds":2 }]),
                    json!(null)] {
            let mut bad_document = document.clone();
            bad_document["local_account_freshness"] = bad;
            assert!(verify(&serde_json::to_vec(&bad_document).unwrap(), false).is_err());
        }
        let duplicate_entry = String::from_utf8(bytes.clone()).unwrap().replace("\"max_stale_seconds\":1", "\"max_stale_seconds\":1,\"max_stale_seconds\":2");
        assert!(verify(duplicate_entry.as_bytes(), false).is_err());
        let duplicate_field = String::from_utf8(bytes.clone()).unwrap().replacen("\"local_account_freshness\":", "\"local_account_freshness\":[],\"local_account_freshness\":", 1);
        assert!(verify(duplicate_field.as_bytes(), false).is_err());
        let mut unknown = document.clone();
        unknown["unknown"] = json!(true);
        assert!(verify(&serde_json::to_vec(&unknown).unwrap(), false).is_err());
        document["lab_only"] = json!(true);
        assert!(verify(&serde_json::to_vec(&document).unwrap(), true).is_err());
        document["local_account_freshness"] = json!([]);
        assert!(verify(&serde_json::to_vec(&document).unwrap(), true).is_ok());
    }

    #[test]
    fn commercial_certificate_requires_exact_signed_mode_and_fresh_policy() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let mut policy = policy().0;
        policy.lab_only = false;
        let mut document = serde_json::to_value(&policy).unwrap();
        let verify = |doc: &serde_json::Value| {
            let bytes = serde_json::to_vec(doc).unwrap();
            let sig = signer.sign(&bytes);
            VerifiedPolicy::verify_active_candidate_readonly(&bytes, sig.as_ref(), signer.public_key().as_ref(), "org-a", 20, |_| Ok(()))
        };
        let legacy = verify(&document).unwrap();
        assert!(legacy.authorize_commercial_certificate("org-a", "hub", &[1], SubjectMode::L2, 20).is_err());
        document["certificate_mode_grants"] = serde_json::json!([{"hub_id":"hub","certificate_sha256":fingerprint(&[1]),"allowed_modes":["l2"]}]);
        let verified = verify(&document).unwrap();
        assert!(verified.authorize_commercial_certificate("org-a", "hub", &[1], SubjectMode::L2, 20).is_ok());
        assert!(verified.authorize_commercial_certificate("org-a", "hub", &[1], SubjectMode::L3, 20).is_err());
        assert!(verified.authorize_commercial_certificate("org-a", "hub", &[2], SubjectMode::L2, 20).is_err());
        assert!(verified.authorize_commercial_certificate("org-a", "other", &[1], SubjectMode::L2, 20).is_err());
        assert!(verified.authorize_commercial_certificate("org-a", "hub", &[1], SubjectMode::L2, 100).is_err());
        let signed_bytes = serde_json::to_vec(&document).unwrap();
        let signature = signer.sign(&signed_bytes);
        let mut tampered = document.clone();
        tampered["certificate_mode_grants"][0]["allowed_modes"] = serde_json::json!(["l2", "l3"]);
        let changed_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(VerifiedPolicy::verify_active_candidate_readonly(&changed_bytes, signature.as_ref(), signer.public_key().as_ref(), "org-a", 20, |_| Ok(())).is_err());
        document["certificate_mode_grants"][0]["certificate_sha256"] = serde_json::json!(fingerprint(&[2]));
        assert!(verify(&document).is_err());
        document["certificate_mode_grants"][0]["certificate_sha256"] = serde_json::json!(fingerprint(&[1]));
        document["certificate_mode_grants"][0]["allowed_modes"] = serde_json::json!(["l3"]);
        assert!(verify(&document).is_err()); // No signed router/ACL/neighbor.
    }

    #[test]
    fn client_grants_require_private_canonical_routes_binding_acl_and_permits() {
        let mut p = policy().0;
        let interface =
            |id: &str, hub: &str, port: u32, network: &str, address: &str, mac| RouterInterface {
                id: id.into(),
                hub_id: hub.into(),
                port_id: port,
                vlan_id: 10,
                network: network.parse().unwrap(),
                address: address.parse().unwrap(),
                prefix: 24,
                mac,
                mtu: 1500,
                neighbors: vec![],
            };
        let mut a = interface("a", "hub", 100, "10.1.0.0", "10.1.0.1", [2, 0, 0, 0, 1, 1]);
        a.neighbors.push(RouterNeighbor {
            address: "10.1.0.2".parse().unwrap(),
            mac: p.bindings[0].source_mac,
        });
        p.bindings.push(Binding {
            certificate_der: vec![2],
            organization_id: "org-a".into(),
            hub_id: "other".into(),
            port_id: 2,
            vlan_id: 10,
            source_mac: [2, 0, 0, 0, 0, 2],
            max_unicast_frames_per_second: None,
        });
        p.rules = vec![
            Rule {
                organization_id: "org-a".into(),
                hub_id: "hub".into(),
                from_port: 1,
                to_port: 100,
            },
            Rule {
                organization_id: "org-a".into(),
                hub_id: "hub".into(),
                from_port: 100,
                to_port: 1,
            },
        ];
        let mut r = RouterConfig {
            interfaces: vec![
                a,
                interface(
                    "b",
                    "other",
                    200,
                    "10.2.0.0",
                    "10.2.0.1",
                    [2, 0, 0, 0, 1, 2],
                ),
            ],
            permits: vec![
                RouterPermit {
                    from: "a".into(),
                    to: "b".into(),
                },
                RouterPermit {
                    from: "b".into(),
                    to: "a".into(),
                },
            ],
            client_networks: vec![ClientNetwork {
                hub_id: "hub".into(),
                port_id: 1,
                certificate_sha256: fingerprint(&[1]),
                routes: vec![ClientRoute {
                    prefix: "10.2.0.0/24".into(),
                    next_hop: "10.1.0.1".parse().unwrap(),
                }],
                dns: vec![ClientDns {
                    suffix: "internal.example".into(),
                    servers: vec!["10.2.0.53".parse().unwrap()],
                }],
            }],
            subject_networks: vec![],
        };
        assert!(validate_client_networks(&p, &r).is_ok());
        let original = r.clone();
        for bad in [
            "0.0.0.0/0",
            "10.2.0.1/24",
            "8.8.8.0/24",
            "10.0.0.0/8",
            "10.2.0.0/024",
        ] {
            r.client_networks[0].routes[0].prefix = bad.into();
            assert_eq!(
                validate_client_networks(&p, &r),
                Err(Error::Invalid),
                "{bad}"
            );
        }
        r = original.clone();
        r.client_networks[0].certificate_sha256 = fingerprint(&[2]);
        assert!(validate_client_networks(&p, &r).is_err());
        r = original.clone();
        r.permits.pop();
        assert!(validate_client_networks(&p, &r).is_err());
        r = original.clone();
        r.client_networks[0].dns[0].servers = vec!["10.3.0.1".parse().unwrap()];
        assert!(validate_client_networks(&p, &r).is_err());
        r = original.clone();
        r.client_networks[0].dns[0].suffix = "example..test".into();
        assert!(validate_client_networks(&p, &r).is_err());
        r = original.clone();
        r.client_networks.push(r.client_networks[0].clone());
        assert!(validate_client_networks(&p, &r).is_err());
        // Exercise the actual signed-policy verification path, not only the validator.
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
        let path = std::env::temp_dir().join(format!("kvp-l3-policy-{}.log", std::process::id()));
        drop(std::fs::File::create(&path).unwrap());
        let mut store =
            RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[4; 32]).unwrap();
        p.router = Some(original.clone());
        let bytes = serde_json::to_vec(&p).unwrap();
        let sig = signer.sign(&bytes);
        let verified = VerifiedPolicy::verify_and_commit(
            &bytes,
            sig.as_ref(),
            signer.public_key().as_ref(),
            "org-a",
            20,
            &mut store,
        )
        .unwrap();
        assert_eq!(verified.document(), bytes);
        assert_eq!(verified.signature(), sig.as_ref());
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &bytes,
                sig.as_ref(),
                signer.public_key().as_ref(),
                "other",
                20,
                &mut store
            ),
            Err(Error::Invalid)
        ));
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &bytes,
                sig.as_ref(),
                signer.public_key().as_ref(),
                "org-a",
                100,
                &mut store
            ),
            Err(Error::Time)
        ));
        // The two signed-policy modes must never accept each other's documents.
        assert!(matches!(
            VerifiedPolicy::verify_active_candidate_and_commit_checked(
                &bytes,
                sig.as_ref(),
                signer.public_key().as_ref(),
                "org-a",
                20,
                &mut store,
                |_| Ok(())
            ),
            Err(Error::Invalid)
        ));
        let mut active = p.clone();
        active.lab_only = false;
        active.revision = 3;
        let active_bytes = serde_json::to_vec(&active).unwrap();
        let active_sig = signer.sign(&active_bytes);
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &active_bytes,
                active_sig.as_ref(),
                signer.public_key().as_ref(),
                "org-a",
                20,
                &mut store
            ),
            Err(Error::Invalid)
        ));
        assert!(VerifiedPolicy::verify_active_candidate_and_commit_checked(
            &active_bytes,
            active_sig.as_ref(),
            signer.public_key().as_ref(),
            "org-a",
            20,
            &mut store,
            |_| Err(Error::Invalid)
        )
        .is_err());
        assert!(VerifiedPolicy::verify_active_candidate_and_commit_checked(
            &active_bytes,
            active_sig.as_ref(),
            signer.public_key().as_ref(),
            "org-a",
            20,
            &mut store,
            |_| Ok(())
        )
        .is_ok());
        p.revision = 3;
        let mut changed = p.clone();
        changed.revision = 1;
        let old = serde_json::to_vec(&changed).unwrap();
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &old,
                signer.sign(&old).as_ref(),
                signer.public_key().as_ref(),
                "org-a",
                20,
                &mut store
            ),
            Err(Error::Replay)
        ));
        // A route-only grant is a complete signed L3 grant. Empty DNS must not
        // prevent the private IPv4 route from being admitted.
        p.revision += 1;
        p.router.as_mut().unwrap().client_networks[0].dns.clear();
        let route_only = serde_json::to_vec(&p).unwrap();
        let route_only_signature = signer.sign(&route_only);
        assert!(matches!(
            VerifiedPolicy::verify_and_commit(
                &route_only,
                sig.as_ref(),
                signer.public_key().as_ref(),
                "org-a",
                20,
                &mut store
            ),
            Err(Error::Signature)
        ));
        let verified_route_only = VerifiedPolicy::verify_and_commit(
            &route_only,
            route_only_signature.as_ref(),
            signer.public_key().as_ref(),
            "org-a",
            20,
            &mut store,
        )
        .unwrap();
        let grant = &verified_route_only
            .policy()
            .router
            .as_ref()
            .unwrap()
            .client_networks[0];
        assert_eq!(grant.routes[0].prefix, "10.2.0.0/24");
        assert!(grant.dns.is_empty());
        drop(store);
        std::fs::remove_file(path).unwrap();
        p.rules.pop();
        assert!(validate_client_networks(&p, &original).is_err());
    }

    fn policy() -> VerifiedPolicy {
        VerifiedPolicy(
            Policy {
                version: 2,
                lab_only: true,
                organization_id: "org-a".into(),
                revision: 2,
                issued_at: 10,
                expires_at: 100,
                max_sessions: 4,
                queue_capacity: 4,
                bindings: vec![Binding {
                    certificate_der: vec![1],
                    organization_id: "org-a".into(),
                    hub_id: "hub".into(),
                    port_id: 1,
                    vlan_id: 10,
                    source_mac: [2, 0, 0, 0, 0, 1],
                    max_unicast_frames_per_second: None,
                }],
                rules: vec![],
                revoked_subjects: vec![],
                router: None,
                ethernet_segments: Vec::new(),
                local_account_freshness: Vec::new(),
                ip_access_rules: None,
                peer_unicast_quotas: Vec::new(),
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    #[test]
    fn proposal_enforces_scope_certificate_acl_vlan_and_time() {
        let p = policy();
        let cert = [2u8, 3, 4];
        let thumb = fingerprint(&cert);
        let acl = [(1, 2), (2, 1)];
        let mut request = EnrollmentProposal {
            organization: "org-a",
            hub_id: "hub",
            port_id: 2,
            vlan_id: 10,
            client_id: "client-a",
            mac: [2, 0, 0, 0, 0, 2],
            certificate_der: &cert,
            certificate_thumbprint: &thumb,
            acl: &acl,
        };
        let next = propose_enrollment(&p, &request, 20, 90).unwrap();
        assert_eq!(next.revision, 3);
        assert_eq!(next.bindings[1].vlan_id, 10);
        assert_eq!(next.rules.len(), 2);
        assert_eq!(p.policy().bindings.len(), 1);
        request.organization = "org-b";
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Denied
        );
        request.organization = "org-a";
        request.certificate_thumbprint =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.certificate_thumbprint = &thumb;
        request.acl = &[(2, 99)];
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.acl = &acl;
        assert_eq!(
            propose_enrollment(&p, &request, 100, 200).unwrap_err(),
            Error::Time
        );
        assert_eq!(
            propose_enrollment(&p, &request, 20, 20).unwrap_err(),
            Error::Time
        );
        request.port_id = 1;
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
    }

    #[test]
    fn first_port_proposal_has_explicit_vlan_and_no_acl() {
        let p = policy();
        let cert = [3u8, 4, 5];
        let thumb = fingerprint(&cert);
        let mut request = EnrollmentProposal {
            organization: "org-a",
            hub_id: "new-hub",
            port_id: 1,
            vlan_id: 42,
            client_id: "first",
            mac: [2, 0, 0, 0, 0, 2],
            certificate_der: &cert,
            certificate_thumbprint: &thumb,
            acl: &[],
        };
        let next = propose_enrollment(&p, &request, 20, 90).unwrap();
        assert_eq!(next.bindings.last().unwrap().vlan_id, 42);
        assert_eq!(next.bindings.last().unwrap().hub_id, "new-hub");
        assert!(next.rules.is_empty());
        request.vlan_id = 0;
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.vlan_id = 42;
        request.acl = &[(1, 2)];
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
        request.acl = &[];
        request.hub_id = "hub";
        assert_eq!(
            propose_enrollment(&p, &request, 20, 90).unwrap_err(),
            Error::Invalid
        );
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("signature invalide")]
    Signature,
    #[error("politique invalide")]
    Invalid,
    #[error("politique hors de sa période de validité")]
    Time,
    #[error("politique périmée ou rejouée")]
    Replay,
    #[error("stockage anti-rejeu indisponible ou corrompu")]
    Store,
    #[error("identité ou périmètre refusé")]
    Denied,
}

pub fn fingerprint(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn is_hex_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !is_hex_digest(s) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn private_prefix(s: &str) -> Option<(u32, u8)> {
    let (ip, bits) = s.split_once('/')?;
    let address: std::net::Ipv4Addr = ip.parse().ok()?;
    let prefix: u8 = bits.parse().ok()?;
    if prefix == 0 || prefix > 32 || bits != prefix.to_string() || ip != address.to_string() {
        return None;
    }
    let value = u32::from(address);
    let mask = u32::MAX << (32 - prefix);
    if value & mask != value {
        return None;
    }
    let private = [
        (u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0)), 8),
        (u32::from(std::net::Ipv4Addr::new(172, 16, 0, 0)), 12),
        (u32::from(std::net::Ipv4Addr::new(192, 168, 0, 0)), 16),
    ];
    private
        .iter()
        .any(|(net, size)| prefix >= *size && value >> (32 - size) == net >> (32 - size))
        .then_some((value, prefix))
}

fn contains(net: u32, bits: u8, address: std::net::Ipv4Addr) -> bool {
    u32::from(address) >> (32 - bits) == net >> (32 - bits)
}

fn valid_suffix(s: &str) -> bool {
    s.len() <= 253
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn validate_client_networks(p: &Policy, router: &RouterConfig) -> Result<(), Error> {
    if router.client_networks.len() > 256 {
        return Err(Error::Invalid);
    }
    let mut seen = BTreeSet::new();
    for grant in &router.client_networks {
        if !is_hex_digest(&grant.certificate_sha256)
            || grant.routes.is_empty()
            || grant.routes.len() > 32
            || grant.dns.len() > 16
            || !seen.insert((&grant.hub_id, grant.port_id, &grant.certificate_sha256))
            || p.revoked_subjects.contains(&grant.certificate_sha256)
        {
            return Err(Error::Invalid);
        }
        let binding = p
            .bindings
            .iter()
            .find(|b| {
                b.hub_id == grant.hub_id
                    && b.port_id == grant.port_id
                    && fingerprint(&b.certificate_der) == grant.certificate_sha256
            })
            .ok_or(Error::Invalid)?;
        let ingress = router
            .interfaces
            .iter()
            .find(|i| i.hub_id == binding.hub_id && i.vlan_id == binding.vlan_id)
            .ok_or(Error::Invalid)?;
        let (ingress_net, ingress_bits) =
            private_prefix(&format!("{}/{}", ingress.network, ingress.prefix))
                .ok_or(Error::Invalid)?;
        if !contains(ingress_net, ingress_bits, ingress.address) {
            return Err(Error::Invalid);
        }
        if !ingress
            .neighbors
            .iter()
            .any(|n| n.mac == binding.source_mac)
            || ![
                (binding.port_id, ingress.port_id),
                (ingress.port_id, binding.port_id),
            ]
            .iter()
            .all(|(from, to)| {
                p.rules
                    .iter()
                    .any(|r| r.hub_id == binding.hub_id && r.from_port == *from && r.to_port == *to)
            })
        {
            return Err(Error::Invalid);
        }
        let mut prefixes = BTreeSet::new();
        let mut routes = Vec::new();
        for route in &grant.routes {
            let (net, bits) = private_prefix(&route.prefix).ok_or(Error::Invalid)?;
            if !prefixes.insert((net, bits)) || route.next_hop != ingress.address {
                return Err(Error::Invalid);
            }
            let destination = router
                .interfaces
                .iter()
                .find(|i| {
                    let candidate = format!("{}/{}", i.network, i.prefix);
                    private_prefix(&candidate).is_some_and(|(other, size)| {
                        bits >= size && (net >> (32 - size)) == (other >> (32 - size))
                    })
                })
                .ok_or(Error::Invalid)?;
            if destination.id == ingress.id
                || ![
                    (ingress.id.as_str(), destination.id.as_str()),
                    (destination.id.as_str(), ingress.id.as_str()),
                ]
                .iter()
                .all(|(from, to)| {
                    router
                        .permits
                        .iter()
                        .any(|permit| permit.from == *from && permit.to == *to)
                })
            {
                return Err(Error::Invalid);
            }
            routes.push((net, bits));
        }
        let mut suffixes = BTreeSet::new();
        for dns in &grant.dns {
            if !valid_suffix(&dns.suffix)
                || !suffixes.insert(&dns.suffix)
                || dns.servers.is_empty()
                || dns.servers.len() > 8
            {
                return Err(Error::Invalid);
            }
            let mut servers = BTreeSet::new();
            if dns.servers.iter().any(|server| {
                !servers.insert(*server)
                    || !routes
                        .iter()
                        .any(|(net, bits)| contains(*net, *bits, *server))
            }) {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}

fn prefixes_overlap(a: (u32, u8), b: (u32, u8)) -> bool {
    let bits = a.1.min(b.1);
    a.0 >> (32 - bits) == b.0 >> (32 - bits)
}

/// Validate only explicit subject grants. Legacy certificate networks are unaffected.
fn validate_subject_networks(p: &Policy, router: &RouterConfig, bindings: &[SubjectBinding]) -> Result<(), Error> {
    if router.subject_networks.len() > 256 { return Err(Error::Invalid); }
    let mut selectors = BTreeSet::new();
    for grant in &router.subject_networks {
        if grant.routes.is_empty() || grant.routes.len() > 32 || grant.dns.len() > 16
            || !selectors.insert((&grant.hub_id, grant.port_id, &grant.subject_sid)) {
            return Err(Error::Invalid);
        }
        let mut matches = bindings.iter().filter(|b| b.organization_id == p.organization_id
            && b.hub_id == grant.hub_id && b.port_id == grant.port_id && b.subject_sid == grant.subject_sid
            && b.signed_certificate.is_none() && b.allowed_modes.contains(&SubjectMode::L3));
        let binding = matches.next().ok_or(Error::Invalid)?;
        if matches.next().is_some() { return Err(Error::Invalid); }
        let hash = subject_hash(&p.organization_id, &binding.subject_sid)?;
        let hash_hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        if p.revoked_subjects.contains(&hash_hex) { return Err(Error::Invalid); }

        let mut ingress_matches = router.interfaces.iter().filter(|i| i.hub_id == binding.hub_id && i.vlan_id == binding.vlan_id);
        let ingress = ingress_matches.next().ok_or(Error::Invalid)?;
        if ingress_matches.next().is_some() { return Err(Error::Invalid); }
        let pair = private_prefix(&format!("{}/{}", ingress.network, ingress.prefix)).ok_or(Error::Invalid)?;
        if pair.1 != 30 { return Err(Error::Invalid); }
        let router_addr = u32::from(ingress.address);
        if router_addr != pair.0 + 1 && router_addr != pair.0 + 2 { return Err(Error::Invalid); }
        let peer_addr = pair.0 + if router_addr == pair.0 + 1 { 2 } else { 1 };
        if ingress.neighbors.iter().filter(|n| n.mac == binding.source_mac && u32::from(n.address) == peer_addr).count() != 1
            || ingress.neighbors.iter().filter(|n| n.mac == binding.source_mac || u32::from(n.address) == peer_addr).count() != 1
            || ![(binding.port_id, ingress.port_id), (ingress.port_id, binding.port_id)].iter().all(|(from, to)|
                p.rules.iter().any(|r| r.organization_id == p.organization_id && r.hub_id == binding.hub_id && r.from_port == *from && r.to_port == *to)) {
            return Err(Error::Invalid);
        }
        let mut routes = Vec::new();
        for route in &grant.routes {
            let prefix = private_prefix(&route.prefix).ok_or(Error::Invalid)?;
            if route.next_hop != ingress.address || prefixes_overlap(prefix, pair)
                || routes.iter().any(|existing| prefixes_overlap(*existing, prefix)) {
                return Err(Error::Invalid);
            }
            let mut destination = None;
            for interface in &router.interfaces {
                let network = private_prefix(&format!("{}/{}", interface.network, interface.prefix)).ok_or(Error::Invalid)?;
                if prefixes_overlap(prefix, network) {
                    // A route must lie wholly inside one unambiguous signed interface.
                    if interface.id == ingress.id || prefix.1 < network.1 || destination.is_some()
                        || prefixes_overlap(pair, network) || !contains(network.0, network.1, interface.address) {
                        return Err(Error::Invalid);
                    }
                    destination = Some(interface);
                }
            }
            let destination = destination.ok_or(Error::Invalid)?;
            if ![(ingress.id.as_str(), destination.id.as_str()), (destination.id.as_str(), ingress.id.as_str())]
                .iter().all(|(from, to)| router.permits.iter().any(|permit| permit.from == *from && permit.to == *to)) {
                return Err(Error::Invalid);
            }
            routes.push(prefix);
        }
        let mut routed_peers = BTreeSet::new();
        if grant.routed_peer_limits.len() > grant.routes.len()
            || (p.lab_only && !grant.routed_peer_limits.is_empty())
        {
            return Err(Error::Invalid);
        }
        for limit in &grant.routed_peer_limits {
            let address = u32::from(limit.peer_address);
            let limits = [limit.from_subject_frames_per_second, limit.to_subject_frames_per_second];
            if !routed_peers.insert(address)
                || !valid_id(&limit.peer_hub_id) || limit.peer_hub_id == grant.hub_id || limit.peer_port_id == 0
                || subject_hash(&p.organization_id, &limit.peer_subject_sid).is_err()
                || limits.iter().all(Option::is_none)
                || limits.into_iter().flatten().any(|fps| !(1..=65536).contains(&fps))
                || !routes.contains(&(address, 32))
                || !router.interfaces.iter().any(|interface| {
                    interface.hub_id == limit.peer_hub_id && interface.address != limit.peer_address
                        && private_prefix(&format!("{}/{}", interface.network, interface.prefix))
                            .is_some_and(|(net, bits)| contains(net, bits, limit.peer_address))
                })
            {
                return Err(Error::Invalid);
            }
        }
        let mut suffixes: Vec<&str> = Vec::new();
        for dns in &grant.dns {
            if !valid_suffix(&dns.suffix) || dns.servers.is_empty() || dns.servers.len() > 4
                || dns.servers.iter().collect::<BTreeSet<_>>().len() != dns.servers.len()
                || dns.servers.iter().any(|server| !routes.iter().any(|&(network, bits)| contains(network, bits, *server)))
                || suffixes.iter().any(|suffix| *suffix == dns.suffix
                    || suffix.strip_suffix(dns.suffix.as_str()).is_some_and(|parent| parent.ends_with('.'))
                    || dns.suffix.strip_suffix(*suffix).is_some_and(|parent| parent.ends_with('.'))) {
                return Err(Error::Invalid);
            }
            suffixes.push(&dns.suffix);
        }
    }
    Ok(())
}

/// Full selector: no default provider, protocol, layer, route or DNS is inferred.
pub struct ProviderRequest<'a> {
    pub organization_id: &'a str,
    pub certificate_der: &'a [u8],
    pub hub_id: &'a str,
    pub port_id: u32,
    pub provider_id: &'a str,
    pub protocol: ProviderProtocol,
    pub layer: ProviderLayer,
    pub routes: &'a [ClientRoute],
    pub dns: &'a [ClientDns],
}

fn validate_provider_grants(p: &Policy, grants: &[ProviderGrant]) -> Result<(), Error> {
    if grants.len() > 256 {
        return Err(Error::Invalid);
    }
    let mut selectors = BTreeSet::new();
    let mut wireguard_keys = BTreeSet::new();
    for g in grants {
        if let Some(encoded) = &g.wireguard_public_key {
            let bytes = STANDARD.decode(encoded).map_err(|_| Error::Invalid)?;
            let key: [u8; 32] = bytes.try_into().map_err(|_| Error::Invalid)?;
            if g.protocol != ProviderProtocol::Wireguard
                || key == [0; 32]
                || STANDARD.encode(key) != *encoded
                || !wireguard_keys.insert(key)
            {
                return Err(Error::Invalid);
            }
        }
        if g.organization_id != p.organization_id
            || !valid_id(&g.provider_id)
            || !valid_id(&g.hub_id)
            || g.port_id == 0
            || !is_hex_digest(&g.certificate_sha256)
            || g.policy_revision != p.revision
            || g.policy_expires_at != p.expires_at
            || (g.layer == ProviderLayer::L2
                && !matches!(g.protocol, ProviderProtocol::Quic | ProviderProtocol::TlsTcp))
            || !selectors.insert((&g.hub_id, g.port_id, &g.certificate_sha256, &g.provider_id))
            || g.routes.is_empty()
            || g.routes.len() > 32
            || g.dns.len() > 16
        {
            return Err(Error::Invalid);
        }
        let client = p
            .router
            .as_ref()
            .and_then(|r| {
                r.client_networks.iter().find(|c| {
                    c.hub_id == g.hub_id
                        && c.port_id == g.port_id
                        && c.certificate_sha256 == g.certificate_sha256
                })
            })
            .ok_or(Error::Invalid)?;
        let mut route_names = BTreeSet::new();
        for route in &g.routes {
            if !route_names.insert(&route.prefix) || !client.routes.contains(route) {
                return Err(Error::Invalid);
            }
        }
        let mut suffixes = BTreeSet::new();
        for dns in &g.dns {
            if !suffixes.insert(&dns.suffix)
                || !client.dns.contains(dns)
                || dns.servers.iter().any(|server| {
                    !g.routes.iter().any(|route| {
                        private_prefix(&route.prefix)
                            .is_some_and(|(net, bits)| contains(net, bits, *server))
                    })
                })
            {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}

/// Externally enforced, globally scoped key uniqueness and current-policy lease.
/// Implementations must atomically reject keys assigned to another organization,
/// principal/certificate, hub, port, provider, or effective policy; serialize
/// allocation, changes and revocation across *all* organizations; and hold the
/// lease across the caller's operation. No implementation is provided here.
pub trait WireGuardKeyRegistry {
    fn check(&mut self, binding: &WireGuardKeyScope<'_>) -> Result<(), Error>;
}

pub struct WireGuardKeyScope<'a> {
    pub key: &'a [u8; 32],
    pub organization_id: &'a str,
    pub certificate_sha256: &'a str,
    pub hub_id: &'a str,
    pub port_id: u32,
    pub provider_id: &'a str,
    pub policy_revision: u64,
    pub policy_sha256: &'a str,
}

/// LAB_ONLY : fichier local et répertoire protégés par les ACL appropriées.
/// Le journal ne détecte pas la suppression, la restauration ou un ancien
/// préfixe authentique sans ancrage externe ; les chemins et points de
/// réanalyse doivent aussi être protégés contre les modifications privilégiées.
/// Une seule instance en lecture/écriture est admise ; journal incomplet ou
/// altéré => refus fermé. Une lecture des attributs Windows peut rester possible.
/// Sous Windows, le fichier doit être préprovisionné : un fichier absent ne
/// sera pas recréé. La durabilité après panne électrique dépend du stockage et
/// de la procédure de provisionnement et n'est pas démontrée.
pub struct RevisionStore {
    file: File,
    scope: String,
    revision: u64,
    hash: String,
    journal_key: hmac::Key,
    last_tag: String,
    poisoned: bool,
    #[cfg(test)]
    fault: TestStoreFault,
}

/// Authenticated snapshot of an existing journal, held against writers.
/// This view cannot commit policies and never opens the file for writing.
pub struct ReadOnlyRevisionStore(RevisionStore);

impl ReadOnlyRevisionStore {
    pub fn matches_current_policy(&self, revision: u64, document: &[u8]) -> bool {
        self.0.matches_current_policy(revision, document)
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Default)]
enum TestStoreFault {
    #[default]
    None,
    PartialWrite,
    SyncFailure,
}

const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
fn open_locked_journal(path: &Path) -> Result<File, Error> {
    use std::os::fd::AsRawFd;
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(|_| Error::Store)?;
    // SAFETY: le fd est valide ; le verrou est conservé jusqu'à sa fermeture.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Store);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Store)?;
    Ok(file)
}

#[cfg(unix)]
fn open_locked_journal_read_only(path: &Path) -> Result<File, Error> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW)
        .open(path).map_err(|_| Error::Store)?;
    // SAFETY: the live descriptor holds the lock until the file is dropped.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(Error::Store);
    }
    Ok(file)
}

#[cfg(windows)]
fn open_shared_journal_read_only(path: &Path) -> Result<File, Error> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new().read(true).share_mode(1)
        .custom_flags(0x0020_0000).open(path).map_err(|_| Error::Store)?;
    if file.metadata().map_err(|_| Error::Store)?.file_attributes() & 0x400 != 0 {
        return Err(Error::Store);
    }
    Ok(file)
}

#[cfg(windows)]
fn open_locked_journal(path: &Path) -> Result<File, Error> {
    use std::os::windows::fs::OpenOptionsExt;
    // share_mode(0) refuse les autres accès en lecture/écriture et le
    // renommage/suppression tant que ce handle vit ; les lectures d'attributs
    // restent possibles. GENERIC_WRITE permet FlushFileBuffers ; le curseur
    // privé est placé en fin avant les écritures sous ce verrou exclusif.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .map_err(|_| Error::Store)?;
    file.sync_all().map_err(|_| Error::Store)?;
    Ok(file)
}

#[cfg(windows)]
fn open_locked_journal_read_only(path: &Path) -> Result<File, Error> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new().read(true).share_mode(0)
        .custom_flags(0x0020_0000).open(path).map_err(|_| Error::Store)?;
    if file.metadata().map_err(|_| Error::Store)?.file_attributes() & 0x400 != 0 {
        return Err(Error::Store);
    }
    Ok(file)
}

impl RevisionStore {
    pub fn matches_current_policy(&self, revision: u64, document: &[u8]) -> bool {
        !self.poisoned && revision == self.revision && fingerprint(document) == self.hash
    }

    #[cfg(any(unix, windows))]
    pub fn open(
        path: &Path,
        organization: &str,
        key: &[u8],
        journal_secret: &[u8],
    ) -> Result<Self, Error> {
        Self::open_internal(path, organization, key, journal_secret, false, false)
    }

    /// Authenticate an existing journal without creating or writing any file.
    /// The exclusive lock is held for the lifetime of the returned view.
    #[cfg(any(unix, windows))]
    pub fn open_read_only(
        path: &Path,
        organization: &str,
        key: &[u8],
        journal_secret: &[u8],
    ) -> Result<ReadOnlyRevisionStore, Error> {
        Self::open_internal(path, organization, key, journal_secret, true, false).map(ReadOnlyRevisionStore)
    }

    /// Windows read-only lease allowing other readers while excluding writers and deletion.
    #[cfg(windows)]
    pub fn open_read_only_shared(path: &Path, organization: &str, key: &[u8], journal_secret: &[u8])
        -> Result<ReadOnlyRevisionStore, Error> {
        Self::open_internal(path, organization, key, journal_secret, true, true).map(ReadOnlyRevisionStore)
    }

    #[cfg(not(any(unix, windows)))]
    pub fn open_read_only(
        _path: &Path,
        _organization: &str,
        _key: &[u8],
        _journal_secret: &[u8],
    ) -> Result<ReadOnlyRevisionStore, Error> {
        Err(Error::Store)
    }

    #[cfg(any(unix, windows))]
    fn open_internal(
        path: &Path,
        organization: &str,
        key: &[u8],
        journal_secret: &[u8],
        read_only: bool,
        shared: bool,
    ) -> Result<Self, Error> {
        if !valid_id(organization)
            || key.is_empty()
            || key.len() > 256
            || !key.len().is_multiple_of(32)
            || journal_secret.len() != 32
        {
            return Err(Error::Store);
        }
        #[cfg(windows)]
        let mut file = if shared {
            open_shared_journal_read_only(path)?
        } else if read_only {
            open_locked_journal_read_only(path)?
        } else {
            open_locked_journal(path)?
        };
        #[cfg(unix)]
        let mut file = if read_only && !shared {
            open_locked_journal_read_only(path)?
        } else {
            open_locked_journal(path)?
        };
        let scope = organization.to_owned();
        let metadata = file.metadata().map_err(|_| Error::Store)?;
        if !metadata.is_file() || metadata.len() > MAX_JOURNAL_BYTES {
            return Err(Error::Store);
        }
        let mut data = String::new();
        (&mut file)
            .take(MAX_JOURNAL_BYTES + 1)
            .read_to_string(&mut data)
            .map_err(|_| Error::Store)?;
        if data.len() as u64 > MAX_JOURNAL_BYTES || (!data.is_empty() && !data.ends_with('\n')) {
            return Err(Error::Store);
        }
        let mut revision = 0;
        let mut hash = String::new();
        let journal_key = hmac::Key::new(hmac::HMAC_SHA256, journal_secret);
        let mut last_tag = "0".repeat(64);
        /* Only LF is canonical. str::lines would silently discard a CR in
         * CRLF, accepting modified journal bytes without authenticating it. */
        for line in data.split_terminator('\n') {
            let (message, tag) = line.rsplit_once(' ').ok_or(Error::Store)?;
            let fields: Vec<_> = message.split(' ').collect();
            if fields.len() != 6 || fields[0] != "v2" || fields[1] != scope || fields[5] != last_tag
            {
                return Err(Error::Store);
            }
            let n: u64 = fields[2].parse().map_err(|_| Error::Store)?;
            if n <= revision
                || !is_hex_digest(fields[3])
                || !is_hex_digest(fields[4])
                || !is_hex_digest(tag)
            {
                return Err(Error::Store);
            }
            let tag_bytes = decode_hex(tag).ok_or(Error::Store)?;
            hmac::verify(&journal_key, message.as_bytes(), &tag_bytes).map_err(|_| Error::Store)?;
            revision = n;
            hash = fields[3].to_owned();
            last_tag = tag.to_owned();
        }
        file.seek(SeekFrom::End(0)).map_err(|_| Error::Store)?;
        Ok(Self {
            file,
            scope,
            revision,
            hash,
            journal_key,
            last_tag,
            poisoned: false,
            #[cfg(test)]
            fault: TestStoreFault::None,
        })
    }
    #[cfg(not(any(unix, windows)))]
    pub fn open(
        _path: &Path,
        _organization: &str,
        _key: &[u8],
        _journal_secret: &[u8],
    ) -> Result<Self, Error> {
        Err(Error::Store)
    }
    fn commit(&mut self, revision: u64, bytes: &[u8], signer: &[u8]) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Store);
        }
        let hash = fingerprint(bytes);
        if revision == self.revision && hash == self.hash {
            return Ok(());
        }
        if revision <= self.revision {
            return Err(Error::Replay);
        }
        let message = format!(
            "v2 {} {} {} {} {}",
            self.scope,
            revision,
            hash,
            fingerprint(signer),
            self.last_tag
        );
        let tag: String = hmac::sign(&self.journal_key, message.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let entry = format!("{message} {tag}\n");
        let length = self.file.metadata().map_err(|_| Error::Store)?.len();
        if length > MAX_JOURNAL_BYTES || entry.len() as u64 > MAX_JOURNAL_BYTES - length {
            return Err(Error::Store);
        }
        if self.append_and_sync(entry.as_bytes()).is_err() {
            self.poisoned = true;
            return Err(Error::Store);
        }
        self.revision = revision;
        self.hash = hash;
        self.last_tag = tag;
        Ok(())
    }

    fn append_and_sync(&mut self, entry: &[u8]) -> std::io::Result<()> {
        #[cfg(test)]
        if matches!(self.fault, TestStoreFault::PartialWrite) {
            self.file.write_all(&entry[..entry.len() / 2])?;
            return Err(std::io::Error::other("LAB_ONLY injected partial write"));
        }
        self.file.write_all(entry)?;
        #[cfg(test)]
        if matches!(self.fault, TestStoreFault::SyncFailure) {
            return Err(std::io::Error::other("LAB_ONLY injected sync failure"));
        }
        self.file.sync_all()
    }
}

// Shared structural/time validator. Production authority validates proposals before
// opening custody; existing LAB/active verification semantics remain unchanged.
fn validate_document(
    document: &[u8],
    expected_org: &str,
    now: u64,
    expected_lab: bool,
) -> Result<(Policy, Vec<ProviderGrant>, Vec<OpenVpnTunnelGrant>, Vec<SubjectBinding>), Error> {
    if document.len() > 1_048_576 {
        return Err(Error::Invalid);
    }
    let signed: SignedPolicyDocument =
        serde_json::from_slice(document).map_err(|_| Error::Invalid)?;
    let mut freshness_hubs = BTreeSet::new();
    if signed.local_account_freshness.len() > 256
        || (expected_lab && !signed.local_account_freshness.is_empty())
        || signed.local_account_freshness.iter().any(|entry| {
            !valid_id(&entry.hub_id)
                || !(1..=10).contains(&entry.max_stale_seconds)
                || !freshness_hubs.insert(&entry.hub_id)
        })
    {
        return Err(Error::Invalid);
    }
    let certificate_modes = signed.certificate_mode_grants.clone();
    let mut tunnel_ids = BTreeSet::new();
    if signed.ipsec_tunnels.len() > 256
        || (expected_lab && !signed.ipsec_tunnels.is_empty())
        || signed.ipsec_tunnels.iter().any(|grant| {
            !valid_id(&grant.tunnel_id)
                || !is_hex_digest(&grant.configuration_sha256)
                || !tunnel_ids.insert(&grant.tunnel_id)
        })
    {
        return Err(Error::Invalid);
    }
    let (p, provider_grants, openvpn_tunnels, subject_bindings) = signed.split();
    if p.ip_access_rules.as_ref().is_some_and(|rules| {
        rules.len() > 4096 || rules.iter().any(|rule| !valid_id(&rule.hub_id) || !rule.valid())
    }) {
        return Err(Error::Invalid);
    }
    if p.version != 2
        || p.lab_only != expected_lab
        || !valid_id(&p.organization_id)
        || p.organization_id != expected_org
        || p.revision == 0
        || p.issued_at >= p.expires_at
        || p.max_sessions == 0
        || p.max_sessions > 256
        || p.queue_capacity == 0
        || p.queue_capacity > 128
        || p.bindings.len() + subject_bindings.len() > 256
        || certificate_modes.len() > 256
        || p.rules.len() > 4096
        || p.revoked_subjects.len() > 256
    {
        return Err(Error::Invalid);
    }
    if now < p.issued_at || now >= p.expires_at {
        return Err(Error::Time);
    }
    let (mut identities, mut ports, mut macs) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut port_vlans = BTreeMap::new();
    for b in &p.bindings {
        if b.certificate_der.is_empty()
            || b.certificate_der.len() > 8192
            || b.organization_id != p.organization_id
            || !valid_id(&b.hub_id)
            || b.port_id == 0
            || !(1..=4094).contains(&b.vlan_id)
            || b.source_mac == [0; 6]
            || b.source_mac[0] & 1 != 0
            || b.max_unicast_frames_per_second
                .is_some_and(|n| !(1..=65536).contains(&n))
            || !identities.insert((&b.certificate_der, &b.hub_id))
            || !ports.insert((&b.hub_id, b.port_id))
            || !macs.insert((&b.hub_id, b.vlan_id, b.source_mac))
        {
            return Err(Error::Invalid);
        }
        port_vlans.insert((&b.hub_id, b.port_id), b.vlan_id);
    }
    let mut subject_identities = BTreeSet::new();
    let mut signed_certificate_identities = BTreeSet::new();
    for b in &subject_bindings {
        let mut modes = BTreeSet::new();
        if b.organization_id != p.organization_id
            || subject_hash(&b.organization_id, &b.subject_sid).is_err()
            || b.required_group_sid.as_ref().is_some_and(|group|
                ad_subject_hash(&b.organization_id, &b.subject_sid).is_err()
                    || ad_subject_hash(&b.organization_id, group).is_err())
            || b.require_directory_freshness && (expected_lab || ad_subject_hash(&b.organization_id, &b.subject_sid).is_err())
            || b.signed_certificate.as_ref().is_some_and(|certificate|
                expected_lab || b.required_group_sid.is_some() || !b.subject_sid.starts_with("local:") ||
                certificate.authority_sha256.len() != 64 ||
                !certificate.authority_sha256.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) ||
                certificate.common_name.is_empty() || certificate.common_name.len() > 128 ||
                certificate.common_name != certificate.common_name.trim() || certificate.common_name.chars().any(char::is_control) ||
                !signed_certificate_identities.insert((&b.hub_id, &certificate.authority_sha256, &certificate.common_name)))
            || !valid_id(&b.hub_id) || b.port_id == 0
            || !(1..=4094).contains(&b.vlan_id)
            || b.source_mac == [0; 6] || b.source_mac[0] & 1 != 0
            || b.allowed_modes.is_empty() || b.allowed_modes.len() > 2
            || b.allowed_modes.iter().any(|m| !modes.insert(*m))
            || b.max_unicast_frames_per_second.is_some_and(|n|
                !(1..=65536).contains(&n) || b.allowed_modes.as_slice() != [SubjectMode::L2])
            || !subject_identities.insert((&b.subject_sid, &b.hub_id))
            || !ports.insert((&b.hub_id, b.port_id))
            || !macs.insert((&b.hub_id, b.vlan_id, b.source_mac))
        { return Err(Error::Invalid); }
        port_vlans.insert((&b.hub_id, b.port_id), b.vlan_id);
    }
    if let Some(router) = &p.router {
        if router.interfaces.is_empty()
            || router.interfaces.len() > 32
            || router.permits.len() > 256
        {
            return Err(Error::Invalid);
        }
        let mut ids = BTreeSet::new();
        for i in &router.interfaces {
            if !valid_id(&i.id)
                || !valid_id(&i.hub_id)
                || i.port_id == 0
                || !(1..=4094).contains(&i.vlan_id)
                || i.mac == [0; 6]
                || i.mac[0] & 1 != 0
                || i.neighbors.len() > 128
                || !ids.insert(&i.id)
                || !ports.insert((&i.hub_id, i.port_id))
                || !macs.insert((&i.hub_id, i.vlan_id, i.mac))
                || !p
                    .bindings
                    .iter()
                    .any(|b| b.hub_id == i.hub_id && b.vlan_id == i.vlan_id)
                    && !subject_bindings.iter().any(|b| b.hub_id == i.hub_id && b.vlan_id == i.vlan_id)
            {
                return Err(Error::Invalid);
            }
            port_vlans.insert((&i.hub_id, i.port_id), i.vlan_id);
        }
        if router
            .permits
            .iter()
            .any(|r| r.from == r.to || !ids.contains(&r.from) || !ids.contains(&r.to))
        {
            return Err(Error::Invalid);
        }
    }
    let mut rules = BTreeSet::new();
    let mut segments = BTreeSet::new();
    let mut bridge_interfaces = BTreeSet::new();
    let mut bridge_ports = BTreeSet::new();
    let mut bridged_vlans = BTreeSet::new();
    if p.ethernet_segments.len() > 256 || expected_lab && !p.ethernet_segments.is_empty() {
        return Err(Error::Invalid);
    }
    for segment in &p.ethernet_segments {
        let hub = &segment.hub_id;
        let vlan = segment.vlan_id;
        if !valid_id(hub) || !(1..=4094).contains(&vlan) || !segments.insert((hub, vlan)) {
            return Err(Error::Invalid);
        }
        if let Some(bridge) = &segment.bridge {
            let id = bridge.interface_id.as_bytes();
            if bridge.port_id == 0
                || bridge.max_unicast_frames_per_second.is_some_and(|n| !(1..=65536).contains(&n))
                || ports.contains(&(hub, bridge.port_id))
                || !bridge_ports.insert((hub, bridge.port_id))
                || id.len() != 36
                || !id.iter().enumerate().all(|(index, byte)| match index {
                    8 | 13 | 18 | 23 => *byte == b'-',
                    _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
                })
                || !id.iter().any(|b| *b != b'0' && *b != b'-')
                || !bridge_interfaces.insert(id)
                || bridge_interfaces.len() > 16
            {
                return Err(Error::Invalid);
            }
            if let Some(trunk) = &bridge.trunk {
                if trunk.allowed_vlans.is_empty() || trunk.allowed_vlans.len() > 256 ||
                    !trunk.allowed_vlans.contains(&vlan) ||
                    trunk.native_vlan.is_some_and(|native| !trunk.allowed_vlans.contains(&native)) ||
                    trunk.allowed_vlans.iter().any(|vlan| !(1..=4094).contains(vlan) || !bridged_vlans.insert((hub, *vlan)))
                {
                    return Err(Error::Invalid);
                }
            } else if !bridged_vlans.insert((hub, vlan)) {
                return Err(Error::Invalid);
            }
        }
    }
    // Every allowed VLAN has its own signed segment. A covered segment may
    // remain configured when its last client is removed, as for an access bridge.
    if !bridged_vlans.is_subset(&segments) || p.ethernet_segments.iter().any(|segment| {
        let hub = &segment.hub_id;
        let vlan = segment.vlan_id;
        !bridged_vlans.contains(&(hub, vlan)) && !p.bindings.iter().any(|b| &b.hub_id == hub && b.vlan_id == vlan) &&
            !subject_bindings.iter().any(|b| &b.hub_id == hub && b.vlan_id == vlan)
    }) {
        return Err(Error::Invalid);
    }
    for r in &p.rules {
        if r.organization_id != p.organization_id
            || r.from_port == r.to_port
            || !ports.contains(&(&r.hub_id, r.from_port))
            || !ports.contains(&(&r.hub_id, r.to_port))
            || port_vlans.get(&(&r.hub_id, r.from_port)) != port_vlans.get(&(&r.hub_id, r.to_port))
            || port_vlans.get(&(&r.hub_id, r.from_port)).is_some_and(|vlan| {
                segments.contains(&(&r.hub_id, *vlan))
                    && !p.router.as_ref().is_some_and(|router| router.interfaces.iter().any(|i| {
                        i.hub_id == r.hub_id && (i.port_id == r.from_port || i.port_id == r.to_port)
                    }))
            })
            || !rules.insert((&r.hub_id, r.from_port, r.to_port))
        {
            return Err(Error::Invalid);
        }
    }
    // An annotation only selects an existing accounting budget. It is not an
    // ACL and is never consumed by any of the existing rule authorizers.
    if p.peer_unicast_quotas.len() > 4096 || (expected_lab && !p.peer_unicast_quotas.is_empty()) {
        return Err(Error::Invalid);
    }
    if !p.peer_unicast_quotas.is_empty() {
        let l2_certificates: BTreeSet<_> = certificate_modes.iter()
            .filter(|grant| grant.allowed_modes.contains(&SubjectMode::L2))
            .map(|grant| (grant.hub_id.as_str(), grant.certificate_sha256.as_str()))
            .collect();
        let mut l2_ports = BTreeMap::new();
        for binding in &p.bindings {
            let hash = fingerprint(&binding.certificate_der);
            if l2_certificates.contains(&(binding.hub_id.as_str(), hash.as_str())) {
                l2_ports.insert((binding.hub_id.as_str(), binding.port_id),
                    (binding.vlan_id, binding.max_unicast_frames_per_second.is_some()));
            }
        }
        for binding in &subject_bindings {
            if binding.allowed_modes.contains(&SubjectMode::L2) {
                l2_ports.insert((binding.hub_id.as_str(), binding.port_id), (binding.vlan_id, false));
            }
        }
        let mut pairs = BTreeSet::new();
        for quota in &p.peer_unicast_quotas {
            let source = l2_ports.get(&(quota.hub_id.as_str(), quota.from_port));
            let destination = l2_ports.get(&(quota.hub_id.as_str(), quota.to_port));
            if !valid_id(&quota.hub_id) || quota.from_port == quota.to_port
                || !(1..=65536).contains(&quota.max_frames_per_second)
                || !pairs.insert((&quota.hub_id, quota.from_port, quota.to_port))
                || source.is_none_or(|(_, legacy_unicast)| *legacy_unicast)
                || source.map(|(vlan, _)| vlan) != destination.map(|(vlan, _)| vlan)
                || destination.is_none()
            { return Err(Error::Invalid); }
            let vlan = source.expect("checked source").0;
            match quota.authorization {
                PeerQuotaAuthorization::Rule if !rules.contains(&(&quota.hub_id, quota.from_port, quota.to_port)) => return Err(Error::Invalid),
                PeerQuotaAuthorization::Segment if !segments.contains(&(&quota.hub_id, vlan)) => return Err(Error::Invalid),
                _ => {}
            }
        }
    }
    let mut revoked = BTreeSet::new();
    for s in &p.revoked_subjects {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || !revoked.insert(s)
        {
            return Err(Error::Invalid);
        }
    }
    if let Some(router) = &p.router {
        validate_client_networks(&p, router)?;
        validate_subject_networks(&p, router, &subject_bindings)?;
    }
    for binding in subject_bindings.iter().filter(|b| b.allowed_modes.contains(&SubjectMode::L3)) {
        let router = p.router.as_ref().ok_or(Error::Invalid)?;
        let ingress = router.interfaces.iter().find(|i| i.hub_id == binding.hub_id && i.vlan_id == binding.vlan_id).ok_or(Error::Invalid)?;
        let (net, bits) = private_prefix(&format!("{}/{}", ingress.network, ingress.prefix)).ok_or(Error::Invalid)?;
        if !contains(net, bits, ingress.address)
            || !ingress.neighbors.iter().any(|n| n.mac == binding.source_mac && contains(net, bits, n.address))
            || ![(binding.port_id, ingress.port_id), (ingress.port_id, binding.port_id)].iter().all(|(from, to)| p.rules.iter().any(|r| r.hub_id == binding.hub_id && r.from_port == *from && r.to_port == *to))
        { return Err(Error::Invalid); }
    }
    let mut certificate_selectors = BTreeSet::new();
    for grant in &certificate_modes {
        let mut modes = BTreeSet::new();
        let binding = p.bindings.iter().find(|b| b.hub_id == grant.hub_id && fingerprint(&b.certificate_der) == grant.certificate_sha256).ok_or(Error::Invalid)?;
        if !is_hex_digest(&grant.certificate_sha256) || grant.allowed_modes.is_empty() || grant.allowed_modes.len() > 2
            || grant.allowed_modes.iter().any(|mode| !modes.insert(*mode))
            || !certificate_selectors.insert((&grant.hub_id, &grant.certificate_sha256)) { return Err(Error::Invalid); }
        if grant.allowed_modes.contains(&SubjectMode::L3) {
            let ingress = p.router.as_ref().ok_or(Error::Invalid)?.interfaces.iter()
                .find(|i| i.hub_id == binding.hub_id && i.vlan_id == binding.vlan_id).ok_or(Error::Invalid)?;
            let (net, bits) = private_prefix(&format!("{}/{}", ingress.network, ingress.prefix)).ok_or(Error::Invalid)?;
            if !contains(net, bits, ingress.address)
                || !ingress.neighbors.iter().any(|n| n.mac == binding.source_mac && contains(net, bits, n.address))
                || ![(binding.port_id, ingress.port_id), (ingress.port_id, binding.port_id)].iter().all(|(from, to)| p.rules.iter().any(|r| r.hub_id == binding.hub_id && r.from_port == *from && r.to_port == *to)) { return Err(Error::Invalid); }
        }
    }
    validate_provider_grants(&p, &provider_grants)?;
    openvpn::validate(&p, &openvpn_tunnels)?;
    Ok((p, provider_grants, openvpn_tunnels, subject_bindings))
}

#[derive(Clone)]
pub struct VerifiedPolicy(
    Policy,
    Vec<u8>,
    Vec<u8>,
    Vec<ProviderGrant>,
    Vec<OpenVpnTunnelGrant>,
    Vec<SubjectBinding>,
);
impl VerifiedPolicy {
    pub fn verify_and_commit(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        store: &mut RevisionStore,
    ) -> Result<Self, Error> {
        Self::verify_and_commit_checked(document, signature, key, expected_org, now, store, |_| {
            Ok(())
        })
    }

    /// Le moteur valide intégralement sa configuration avant l'avancement durable.
    pub fn verify_and_commit_checked(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        store: &mut RevisionStore,
        prepare: impl FnOnce(&Policy) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::verify_and_commit_for_mode(
            document,
            signature,
            key,
            expected_org,
            now,
            Some(store),
            true,
            |policy, _| prepare(policy),
        )
    }

    /// ACTIVE_CANDIDATE only: the revision journal has no independent rollback anchor.
    /// Callers must not expose this as a production-ready policy verifier.
    pub fn verify_active_candidate_and_commit_checked(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        store: &mut RevisionStore,
        prepare: impl FnOnce(&Policy) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::verify_and_commit_for_mode(
            document,
            signature,
            key,
            expected_org,
            now,
            Some(store),
            false,
            |policy, _| prepare(policy),
        )
    }

    /// Verifies an active candidate without opening or changing a revision journal.
    /// Does not provide antirollback protection.
    pub fn verify_active_candidate_readonly(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        prepare: impl FnOnce(&Policy) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::verify_and_commit_for_mode(
            document,
            signature,
            key,
            expected_org,
            now,
            None,
            false,
            |policy, _| prepare(policy),
        )
    }

    fn verify_and_commit_for_mode(
        document: &[u8],
        signature: &[u8],
        key: &[u8],
        expected_org: &str,
        now: u64,
        store: Option<&mut RevisionStore>,
        expected_lab: bool,
        prepare: impl FnOnce(&Policy, &[SubjectBinding]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if store.as_ref().is_some_and(|s| s.poisoned) {
            return Err(Error::Store);
        }
        if document.len() > 1_048_576 {
            return Err(Error::Invalid);
        }
        if key.is_empty() || key.len() > 256 || !key.len().is_multiple_of(32) {
            return Err(Error::Signature);
        }
        let signer = key
            .as_chunks::<32>()
            .0
            .iter()
            .find(|candidate| {
                UnparsedPublicKey::new(&ED25519, candidate)
                    .verify(document, signature)
                    .is_ok()
            })
            .ok_or(Error::Signature)?;
        let (p, provider_grants, openvpn_tunnels, subject_bindings) =
            validate_document(document, expected_org, now, expected_lab)?;
        if store.as_ref().is_some_and(|s| s.scope != p.organization_id) {
            return Err(Error::Invalid);
        }
        prepare(&p, &subject_bindings)?;
        if let Some(store) = store {
            store.commit(p.revision, document, signer)?;
        }
        Ok(Self(
            p,
            document.to_vec(),
            signature.to_vec(),
            provider_grants,
            openvpn_tunnels,
            subject_bindings,
        ))
    }
    /// Verifies an active candidate and prepares its full fabric before
    /// committing the revision journal. Preparation must not activate traffic.
    /// Like the existing active-candidate verifier, this journal is not an
    /// independent rollback anchor; production requires the authority chain.
    pub fn verify_active_candidate_and_commit_checked_with_subjects(
        document: &[u8], signature: &[u8], key: &[u8], expected_org: &str,
        now: u64, store: &mut RevisionStore,
        prepare: impl FnOnce(&Policy, &[SubjectBinding]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        Self::verify_and_commit_for_mode(document, signature, key, expected_org, now, Some(store), false, prepare)
    }

    /// Subject bindings authenticated by the policy signature.
    pub fn subject_bindings(&self) -> &[SubjectBinding] { &self.5 }

    /// Classifies two already-verified commercial policies. The caller still
    /// owns authority, checkpoint and revision verification before activation.
    pub fn is_time_only_renewal_of(&self, previous: &Self, now: u64) -> bool {
        let (next, old) = (self.policy(), previous.policy());
        if next.lab_only || old.lab_only
            || old.revision.checked_add(1) != Some(next.revision)
            || now >= old.expires_at
            || next.issued_at < old.issued_at
            || next.issued_at > now
            || next.expires_at <= old.expires_at
        {
            return false;
        }
        match (
            SignedPolicyDocument::normalized_authorizations(self.document()),
            SignedPolicyDocument::normalized_authorizations(previous.document()),
        ) {
            (Ok(next), Ok(old)) => next == old,
            _ => false,
        }
    }

    /// Only the private routes and DNS of existing subjects may differ.
    /// All topology, other permissions, quotas and bindings remain identical.
    pub fn is_subject_network_only_successor(&self, previous: &Self, now: u64) -> bool {
        let classify = || -> Option<bool> {
            let next: SignedPolicyDocument = serde_json::from_slice(self.document()).ok()?;
            let mut old: SignedPolicyDocument = serde_json::from_slice(previous.document()).ok()?;
            if old.lab_only || next.lab_only || old.revision.checked_add(1) != Some(next.revision)
                || now < old.issued_at || now >= old.expires_at || next.issued_at < old.issued_at
                || next.issued_at > now || next.expires_at < old.expires_at
            {
                return Some(false);
            }
            let before = &mut old.router.as_mut()?.subject_networks;
            let after = &next.router.as_ref()?.subject_networks;
            if before == after {
                return Some(false);
            }
            *before = after.clone();
            old.revision = next.revision;
            old.issued_at = next.issued_at;
            old.expires_at = next.expires_at;
            Some(serde_json::to_vec(&old).ok()? == serde_json::to_vec(&next).ok()?)
        };
        classify().unwrap_or(false)
    }

    /// A signed successor can retire a Password L2 port without replacing the
    /// fabric. All surviving policy fields, including other ACLs and quotas,
    /// must remain identical.
    pub fn local_l2_withdrawal_of<'a>(&self, previous: &'a Self, now: u64) -> Option<&'a SubjectBinding> {
        let (next, mut old): (SignedPolicyDocument, SignedPolicyDocument) = (
            serde_json::from_slice(self.document()).ok()?,
            serde_json::from_slice(previous.document()).ok()?,
        );
        if old.lab_only || next.lab_only || old.revision.checked_add(1) != Some(next.revision)
            || now < old.issued_at || now >= old.expires_at || next.issued_at < old.issued_at
            || next.issued_at > now || next.expires_at < old.expires_at
            || next.subject_bindings.len().checked_add(1) != Some(old.subject_bindings.len())
        {
            return None;
        }
        let removed = previous.subject_bindings().iter().find(|binding| {
            !next.subject_bindings.iter().any(|current| current.organization_id == binding.organization_id
                && current.hub_id == binding.hub_id && current.subject_sid == binding.subject_sid)
        })?;
        if !removed.subject_sid.starts_with("local:") || removed.signed_certificate.is_some()
            || removed.allowed_modes.as_slice() != [SubjectMode::L2]
        {
            return None;
        }
        old.subject_bindings.retain(|binding| !(binding.organization_id == removed.organization_id
            && binding.hub_id == removed.hub_id && binding.port_id == removed.port_id));
        old.rules.retain(|rule| !(rule.organization_id == removed.organization_id
            && rule.hub_id == removed.hub_id
            && (rule.from_port == removed.port_id || rule.to_port == removed.port_id)));
        old.peer_unicast_quotas.retain(|quota| !(quota.hub_id == removed.hub_id
            && (quota.from_port == removed.port_id || quota.to_port == removed.port_id)));
        old.revision = next.revision;
        old.issued_at = next.issued_at;
        old.expires_at = next.expires_at;
        (serde_json::to_vec(&old).ok()? == serde_json::to_vec(&next).ok()?).then_some(removed)
    }

    /// Signed entries; an absent hub uses the ten-second default.
    pub fn local_account_freshness(&self) -> &[LocalAccountFreshness] { &self.0.local_account_freshness }

    pub fn local_account_max_stale_seconds(&self, hub: &str) -> u16 {
        self.0.local_account_freshness.iter().find(|entry| entry.hub_id == hub)
            .map_or(10, |entry| entry.max_stale_seconds)
    }

    /// Legacy certificate bindings do not implicitly grant a commercial mode.
    pub fn authorize_commercial_certificate(&self, organization: &str, hub: &str, certificate: &[u8], mode: SubjectMode, now: u64) -> Result<&Binding, Error> {
        let binding = self.authorize(organization, hub, certificate, now)?;
        let document: SignedPolicyDocument = serde_json::from_slice(&self.1).map_err(|_| Error::Denied)?;
        let hash = fingerprint(certificate);
        if !document.certificate_mode_grants.iter().any(|g| g.hub_id == hub && g.certificate_sha256 == hash && g.allowed_modes.contains(&mode)) {
            return Err(Error::Denied);
        }
        Ok(binding)
    }

    /// The subject must come from a trusted, namespace-checked authentication result.
    pub fn authorize_subject(&self, organization: &str, hub: &str, sid: &str, mode: SubjectMode, now: u64) -> Result<&SubjectBinding, Error> {
        if now < self.0.issued_at || now >= self.0.expires_at { return Err(Error::Time); }
        let hash = subject_hash(organization, sid).map_err(|_| Error::Denied)?;
        let hash_hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        if organization != self.0.organization_id || self.0.revoked_subjects.contains(&hash_hex) { return Err(Error::Denied); }
        self.5.iter().find(|b| b.organization_id == organization && b.hub_id == hub && b.subject_sid == sid &&
            b.signed_certificate.is_none() && b.allowed_modes.contains(&mode)).ok_or(Error::Denied)
    }

    /// The caller must pass the subject authenticated by the password admission path.
    /// No routes, DNS, or authorization are inferred when this signed selector is absent.
    pub fn authorize_subject_network(&self, organization: &str, hub: &str, port: u32, sid: &str, now: u64) -> Result<&SubjectNetwork, Error> {
        let binding = self.authorize_subject(organization, hub, sid, SubjectMode::L3, now)?;
        if binding.port_id != port { return Err(Error::Denied); }
        self.0.router.as_ref().and_then(|router| router.subject_networks.iter().find(|grant|
            grant.hub_id == hub && grant.port_id == port && grant.subject_sid == sid)).ok_or(Error::Denied)
    }

    /// Call only with an identity and authority from successful TLS client authentication.
    pub fn authorize_signed_client_certificate(&self, organization: &str, hub: &str, certificate: &[u8],
        authority: &str, common_name: &str, mode: SubjectMode, now: u64) -> Result<&SubjectBinding, Error> {
        if now < self.0.issued_at || now >= self.0.expires_at { return Err(Error::Time); }
        if organization != self.0.organization_id || self.0.lab_only ||
            self.0.revoked_subjects.contains(&fingerprint(certificate)) {
            return Err(Error::Denied);
        }
        let binding = self.5.iter().find(|b| b.organization_id == organization && b.hub_id == hub &&
            b.allowed_modes.contains(&mode) && b.signed_certificate.as_ref().is_some_and(|identity|
                identity.authority_sha256 == authority && identity.common_name == common_name))
            .ok_or(Error::Denied)?;
        let subject = subject_hash(organization, &binding.subject_sid).map_err(|_| Error::Denied)?;
        let hash: String = subject.iter().map(|byte| format!("{byte:02x}")).collect();
        if self.0.revoked_subjects.contains(&hash) { return Err(Error::Denied); }
        Ok(binding)
    }
    pub fn authorize(
        &self,
        organization: &str,
        hub: &str,
        certificate: &[u8],
        now: u64,
    ) -> Result<&Binding, Error> {
        if now < self.0.issued_at || now >= self.0.expires_at {
            return Err(Error::Time);
        }
        if organization != self.0.organization_id
            || self.0.revoked_subjects.contains(&fingerprint(certificate))
        {
            return Err(Error::Denied);
        }
        self.0
            .bindings
            .iter()
            .find(|b| b.hub_id == hub && b.certificate_der == certificate)
            .ok_or(Error::Denied)
    }
    /// Checks the signed policy against the held revision journal and trusted
    /// time. This is not an independent rollback anchor or an authorization.
    pub fn check_current(&self, now: u64, store: &RevisionStore) -> Result<(), Error> {
        if store.poisoned
            || store.scope != self.0.organization_id
            || store.revision != self.0.revision
            || store.hash != fingerprint(&self.1)
        {
            return Err(Error::Replay);
        }
        if now < self.0.issued_at || now >= self.0.expires_at {
            return Err(Error::Time);
        }
        Ok(())
    }
    /// Authorizes exact configuration bytes against a current commercial policy.
    /// Callers must supply trusted time and recheck before sensitive operations.
    /// The revision journal alone does not prevent full snapshot rollback.
    pub fn authorize_ipsec_tunnel(
        &self,
        organization: &str,
        tunnel_id: &str,
        configuration_bytes: &[u8],
        now: u64,
        store: &RevisionStore,
    ) -> Result<(), Error> {
        self.check_current(now, store)?;
        if self.0.lab_only || organization != self.0.organization_id {
            return Err(Error::Denied);
        }
        let document: SignedPolicyDocument =
            serde_json::from_slice(&self.1).map_err(|_| Error::Denied)?;
        let hash = fingerprint(configuration_bytes);
        if document.ipsec_tunnels.iter().any(|grant| {
            grant.tunnel_id == tunnel_id && grant.configuration_sha256 == hash
        }) {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
    /// Authorizes exactly one complete signed selection against the current
    /// journal state. The caller must hold the same protected store and supply
    /// trustworthy time; this does not authenticate a live session or peer. A caller
    /// must recheck after any policy update and before each sensitive operation.
    /// The store has no independent protection against full snapshot rollback.
    pub fn authorize_provider(
        &self,
        request: &ProviderRequest<'_>,
        now: u64,
        store: &RevisionStore,
    ) -> Result<&ProviderGrant, Error> {
        if request.protocol == ProviderProtocol::Wireguard {
            return Err(Error::Denied);
        }
        self.match_provider(request, now, store)
    }

    /// Checks a signed provider/key binding, not key possession or admission.
    /// Registry and store must remain current and serialized across any action.
    pub fn verify_wireguard_provider_binding(
        &self,
        request: &ProviderRequest<'_>,
        key: &[u8; 32],
        now: u64,
        store: &RevisionStore,
        registry: &mut impl WireGuardKeyRegistry,
    ) -> Result<&ProviderGrant, Error> {
        if request.protocol != ProviderProtocol::Wireguard || *key == [0; 32] {
            return Err(Error::Denied);
        }
        let grant = self.match_provider(request, now, store)?;
        if grant.wireguard_public_key.as_deref() != Some(STANDARD.encode(key).as_str()) {
            return Err(Error::Denied);
        }
        let hash = fingerprint(&self.1);
        registry
            .check(&WireGuardKeyScope {
                key,
                organization_id: &grant.organization_id,
                certificate_sha256: &grant.certificate_sha256,
                hub_id: &grant.hub_id,
                port_id: grant.port_id,
                provider_id: &grant.provider_id,
                policy_revision: self.0.revision,
                policy_sha256: &hash,
            })
            .map_err(|_| Error::Denied)?;
        Ok(grant)
    }

    fn match_provider(
        &self,
        request: &ProviderRequest<'_>,
        now: u64,
        store: &RevisionStore,
    ) -> Result<&ProviderGrant, Error> {
        if store.poisoned
            || store.scope != self.0.organization_id
            || store.revision != self.0.revision
            || store.hash != fingerprint(&self.1)
        {
            return Err(Error::Replay);
        }
        let binding = self.authorize(
            request.organization_id,
            request.hub_id,
            request.certificate_der,
            now,
        )?;
        if binding.port_id != request.port_id {
            return Err(Error::Denied);
        }
        let certificate_sha256 = fingerprint(request.certificate_der);
        self.3
            .iter()
            .find(|g| {
                g.organization_id == request.organization_id
                    && g.hub_id == request.hub_id
                    && g.port_id == request.port_id
                    && g.certificate_sha256 == certificate_sha256
                    && g.provider_id == request.provider_id
                    && g.protocol == request.protocol
                    && g.layer == request.layer
                    && g.routes == request.routes
                    && g.dns == request.dns
            })
            .ok_or(Error::Denied)
    }
    pub fn provider_grants(&self) -> &[ProviderGrant] {
        &self.3
    }
    pub fn policy(&self) -> &Policy {
        &self.0
    }
    pub fn document(&self) -> &[u8] {
        &self.1
    }
    pub fn signature(&self) -> &[u8] {
        &self.2
    }
    /// Returns the legacy policy only; signed extensions, including subject
    /// bindings, are not represented. Do not use this alone for AD admission.
    pub fn into_policy(self) -> Policy {
        self.0
    }
}

#[cfg(all(test, any(unix, windows)))]
mod revision_store_tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct TestFile(PathBuf);
    impl TestFile {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "kvp-journal-{}-{stamp}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            File::options()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            Self(path)
        }
    }
    impl Drop for TestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn open(path: &Path) -> RevisionStore {
        RevisionStore::open(path, "org_lab", &[1; 32], &[2; 32]).unwrap()
    }

    #[test]
    fn read_only_revision_store_authenticates_and_preserves_existing_journal() {
        let path = TestFile::new();
        let mut writer = open(&path.0);
        writer.commit(1, b"first", b"signer").unwrap();
        writer.commit(2, b"second", b"signer").unwrap();
        drop(writer);
        let original = std::fs::read(&path.0).unwrap();
        let modified = std::fs::metadata(&path.0).unwrap().modified().unwrap();

        let reader = RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[2; 32]).unwrap();
        assert!(reader.matches_current_policy(2, b"second"));
        assert!(!reader.matches_current_policy(1, b"first"));
        assert!(!reader.matches_current_policy(2, b"different"));
        assert!(RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        assert!(RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        drop(reader);
        assert_eq!(std::fs::read(&path.0).unwrap(), original);
        assert_eq!(std::fs::metadata(&path.0).unwrap().modified().unwrap(), modified);
        assert!(RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[3; 32]).is_err());
        assert!(RevisionStore::open_read_only(&path.0, "other", &[1; 32], &[2; 32]).is_err());

        let mut altered = original.clone();
        altered[0] ^= 1;
        std::fs::write(&path.0, &altered).unwrap();
        assert!(RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        assert_eq!(std::fs::read(&path.0).unwrap(), altered);
        std::fs::write(&path.0, &original[..original.len() - 1]).unwrap();
        assert!(RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        std::fs::remove_file(&path.0).unwrap();
        assert!(RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        assert!(!path.0.exists());
    }

    #[cfg(windows)]
    #[test]
    fn shared_read_only_revision_store_blocks_writers() {
        use std::os::windows::fs::OpenOptionsExt;
        let path = TestFile::new();
        let mut writer = open(&path.0);
        writer.commit(1, b"policy", b"signer").unwrap();
        drop(writer);
        let lease = OpenOptions::new().read(true).share_mode(1).open(&path.0).unwrap();
        let reader = RevisionStore::open_read_only_shared(&path.0, "org_lab", &[1; 32], &[2; 32]).unwrap();
        assert!(reader.matches_current_policy(1, b"policy"));
        assert!(RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        drop(reader);
        assert!(RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]).is_err());
        drop(lease);
        assert!(RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn read_only_revision_store_accepts_read_only_file() {
        let path = TestFile::new();
        let mut writer = open(&path.0);
        writer.commit(1, b"policy", b"signer").unwrap();
        drop(writer);
        let mut permissions = std::fs::metadata(&path.0).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&path.0, permissions).unwrap();
        let result = RevisionStore::open_read_only(&path.0, "org_lab", &[1; 32], &[2; 32]);
        assert!(result.as_ref().is_ok_and(|store| store.matches_current_policy(1, b"policy")));
        drop(result);
        let mut permissions = std::fs::metadata(&path.0).unwrap().permissions();
        permissions.set_readonly(false);
        std::fs::set_permissions(&path.0, permissions).unwrap();
    }

    #[test]
    fn partial_write_poison_is_terminal_and_partial_record_fails_reopen() {
        let path = TestFile::new();
        let mut store = open(&path.0);
        store.commit(1, b"first", b"signer").unwrap();
        store.fault = TestStoreFault::PartialWrite;
        assert_eq!(store.commit(2, b"second", b"signer"), Err(Error::Store));
        assert_eq!(store.revision, 1);
        assert_eq!(store.commit(1, b"first", b"signer"), Err(Error::Store));
        assert_eq!(store.commit(3, b"third", b"signer"), Err(Error::Store));
        let prepared = std::cell::Cell::new(false);
        assert!(matches!(
            VerifiedPolicy::verify_and_commit_checked(
                b"{}",
                &[],
                &[1; 32],
                "org_lab",
                0,
                &mut store,
                |_| {
                    prepared.set(true);
                    Ok(())
                }
            ),
            Err(Error::Store)
        ));
        assert!(!prepared.get());
        drop(store);
        assert!(matches!(
            RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]),
            Err(Error::Store)
        ));
    }

    #[test]
    fn sync_failure_poison_is_terminal_even_if_full_record_was_written() {
        let path = TestFile::new();
        let mut store = open(&path.0);
        store.commit(1, b"first", b"signer").unwrap();
        store.fault = TestStoreFault::SyncFailure;
        assert_eq!(store.commit(2, b"second", b"signer"), Err(Error::Store));
        assert_eq!(store.revision, 1);
        assert_eq!(store.commit(1, b"first", b"signer"), Err(Error::Store));
        assert_eq!(store.commit(3, b"third", b"signer"), Err(Error::Store));
        drop(store);
        /* In this injected failure the full record is still visible. Reopen
         * validates the chain; it does not prove survival of a power failure. */
        let store = open(&path.0);
        assert_eq!(store.revision, 2);
    }

    #[test]
    fn oversized_file_is_rejected_before_replay() {
        let path = TestFile::new();
        File::options()
            .write(true)
            .open(&path.0)
            .unwrap()
            .set_len(MAX_JOURNAL_BYTES + 1)
            .unwrap();
        assert!(matches!(
            RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]),
            Err(Error::Store)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn missing_file_is_not_recreated() {
        let path = TestFile::new();
        std::fs::remove_file(&path.0).unwrap();
        assert!(matches!(
            RevisionStore::open(&path.0, "org_lab", &[1; 32], &[2; 32]),
            Err(Error::Store)
        ));
        assert!(!path.0.exists());
    }
}

#[cfg(test)]
mod subject_namespace_tests {
    use super::*;
    #[test]
    fn canonical_local_ids_and_ad_compatibility() {
        let id = "local:0123456789abcdef0123456789abcdef";
        assert!(subject_hash("org", id).is_ok());
        assert_ne!(subject_hash("org", id).unwrap(), subject_hash("other", id).unwrap());
        for invalid in ["local:00000000000000000000000000000000", "local:0123456789ABCDEF0123456789abcdef",
            "local:01234567-89ab-cdef-0123-456789abcdef", "local:123", "LOCAL:0123456789abcdef0123456789abcdef"] {
            assert!(subject_hash("org", invalid).is_err(), "{invalid}");
        }
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(subject_hash("org", sid).unwrap(), ad_subject_hash("org", sid).unwrap());
        assert_ne!(subject_hash("org", id).unwrap(), subject_hash("org", sid).unwrap());
    }
}
