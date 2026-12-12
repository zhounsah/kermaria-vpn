//! Site-to-site IPsec configuration and side-effect-free strongSwan provisioning plans.

use kvp_router::Ipv4Prefix;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt::Write, net::Ipv4Addr};
use thiserror::Error;

#[cfg(target_os = "linux")]
pub mod appliance;
#[cfg(any(target_os = "linux", windows))]
pub mod strongswan;

pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024;
const MAX_SELECTOR_PAIRS: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid site-to-site configuration document")]
    Document,
    #[error("custom local IKE ports unsupported by Linux backend")]
    UnsupportedLocalPorts,
    #[error("invalid site-to-site configuration field: {0}")]
    Field(&'static str),
    #[error("local or remote network selectors overlap")]
    Overlap,
    #[error(
        "remote gateway overlaps a protected network; transport would risk routing into the tunnel"
    )]
    GatewayOverlap,
    #[error("tunnels share a reserved resource: {0}")]
    Conflict(&'static str),
}

#[cfg(any(test, target_os = "linux"))]
fn linux_plan_error_reason(error: &Error) -> &'static str {
    match error {
        Error::UnsupportedLocalPorts => "linux_ipsec_local_ports_unsupported",
        _ => "invalid_desired_state",
    }
}

#[cfg(test)]
mod linux_plan_error_tests {
    #[test]
    fn unsupported_ports_have_explicit_fault_and_other_errors_remain_generic() {
        assert_eq!(
            super::linux_plan_error_reason(&super::Error::UnsupportedLocalPorts),
            "linux_ipsec_local_ports_unsupported"
        );
        assert_eq!(
            super::linux_plan_error_reason(&super::Error::Document),
            "invalid_desired_state"
        );
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IkeVersion {
    Ikev1,
    Ikev2,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Authentication {
    PreSharedKey {
        credential: String,
    },
    Certificate {
        certificate: String,
        remote_ca: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Network {
    PolicyBased,
    RouteBased {
        interface_id: u32,
        tunnel_address: Option<String>,
        #[serde(default)]
        manual_routes: bool,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Profile {
    Auto,
    Manual {
        ike_cipher: Cipher,
        ike_integrity: Integrity,
        ike_group: Group,
        ike_lifetime_seconds: u32,
        esp_cipher: Cipher,
        esp_integrity: Integrity,
        esp_pfs_group: Option<Group>,
        esp_lifetime_seconds: u32,
    },
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Cipher {
    Aes128,
    Aes256,
}

impl Cipher {
    fn keyword(self) -> &'static str {
        match self {
            Self::Aes128 => "aes128",
            Self::Aes256 => "aes256",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Integrity {
    Sha1,
    Sha256,
    Sha384,
}

impl Integrity {
    fn keyword(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Group {
    Modp2048,
    Modp3072,
    Ecp256,
    Ecp384,
}

impl Group {
    fn keyword(self) -> &'static str {
        match self {
            Self::Modp2048 => "modp2048",
            Self::Modp3072 => "modp3072",
            Self::Ecp256 => "ecp256",
            Self::Ecp384 => "ecp384",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    tunnel_id: String,
    local_address: Ipv4Addr,
    wan_interface: String,
    remote_endpoint: String,
    local_ike_port: Option<u16>,
    local_natt_port: Option<u16>,
    local_identity: Option<String>,
    remote_identity: Option<String>,
    request_id_base: u32,
    ike_version: IkeVersion,
    authentication: Authentication,
    network: Network,
    local_subnets: Vec<String>,
    remote_subnets: Vec<String>,
    profile: Profile,
    mtu: Option<u16>,
    mss: Option<u16>,
}

/// An operator review artifact. The appliance must enforce this traffic scope
/// separately from the negotiated selectors (including wildcard selectors).
#[derive(Debug, Serialize)]
pub struct ProvisioningPlan {
    pub connection_name: String,
    pub wan_interface: String,
    pub ike_version: IkeVersion,
    pub certificate: Option<String>,
    pub psk_credential: Option<String>,
    pub local_subnets: Vec<String>,
    pub remote_subnets: Vec<String>,
    pub static_routes: Vec<String>,
    pub xfrm_interface_id: Option<u32>,
    pub xfrm_interface_name: Option<String>,
    pub tunnel_address: Option<String>,
    pub mtu: Option<u16>,
    pub mss: Option<u16>,
    pub children: Vec<String>,
    pub reqids: Vec<u32>,
    pub swanctl_connections: String,
    pub nftables_forwarding: String,
}

/// All tunnels on an appliance share one IPv4 forwarding domain.
pub fn validate_plan_set<'a>(
    plans: impl IntoIterator<Item = &'a ProvisioningPlan>,
) -> Result<(), Error> {
    let mut names = BTreeSet::new();
    let mut reqids = BTreeSet::new();
    let mut interfaces = BTreeSet::new();
    let mut secrets = BTreeSet::new();
    let mut local = Vec::new();
    let mut remote = Vec::new();
    for plan in plans {
        if !names.insert(&plan.connection_name) {
            return Err(Error::Conflict("tunnel name"));
        }
        if plan.reqids.iter().any(|id| !reqids.insert(*id)) {
            return Err(Error::Conflict("IPsec request ID"));
        }
        if plan
            .xfrm_interface_id
            .is_some_and(|id| !interfaces.insert(id))
        {
            return Err(Error::Conflict("XFRM interface ID"));
        }
        if plan
            .psk_credential
            .as_ref()
            .is_some_and(|id| !secrets.insert(id))
        {
            return Err(Error::Conflict("pre-shared key reference"));
        }
        local.extend(subnets(&plan.local_subnets)?);
        for candidate in subnets(&plan.remote_subnets)? {
            if remote.iter().any(|old| overlaps(old, &candidate)) {
                return Err(Error::Conflict("remote prefixes"));
            }
            remote.push(candidate);
        }
    }
    if remote
        .iter()
        .any(|entry| local.iter().any(|other| overlaps(entry, other)))
    {
        return Err(Error::Conflict("local and remote prefixes"));
    }
    Ok(())
}

fn overlaps(a: &(Ipv4Prefix, Ipv4Addr), b: &(Ipv4Prefix, Ipv4Addr)) -> bool {
    a.0.contains(b.1) || b.0.contains(a.1)
}

impl Tunnel {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(Error::Document);
        }
        let tunnel: Self = serde_json::from_slice(bytes).map_err(|_| Error::Document)?;
        tunnel.validate()?;
        Ok(tunnel)
    }

    pub fn id(&self) -> &str {
        &self.tunnel_id
    }

    fn validate(&self) -> Result<(), Error> {
        if !safe_label(&self.tunnel_id, 48) {
            return Err(Error::Field("tunnel_id"));
        }
        if !safe_wan_interface(&self.wan_interface) || !unicast(self.local_address) {
            return Err(Error::Field("WAN binding"));
        }
        if self.request_id_base == 0 || self.request_id_base > u32::MAX - MAX_SELECTOR_PAIRS as u32
        {
            return Err(Error::Field("request_id_base"));
        }
        if !endpoint(&self.remote_endpoint) {
            return Err(Error::Field("remote_endpoint"));
        }
        let ike_port = self.local_ike_port.unwrap_or(500);
        let natt_port = self.local_natt_port.unwrap_or(4500);
        if ike_port == 0
            || natt_port == 0
            || ike_port == natt_port
            || ike_port == 4500
            || natt_port == 500
        {
            return Err(Error::Field("local IKE ports"));
        }
        for id in [&self.local_identity, &self.remote_identity]
            .into_iter()
            .flatten()
        {
            if !identity(id) {
                return Err(Error::Field("IKE identity"));
            }
        }
        match &self.authentication {
            Authentication::PreSharedKey { credential } if safe_label(credential, 64) => {}
            Authentication::Certificate {
                certificate,
                remote_ca,
            } if self.ike_version == IkeVersion::Ikev2
                && self.local_identity.is_some()
                && self.remote_identity.is_some()
                && certificate_filename(certificate)
                && certificate_filename(remote_ca) => {}
            _ => return Err(Error::Field("authentication")),
        }
        let local = subnets(&self.local_subnets)?;
        let remote = subnets(&self.remote_subnets)?;
        if local.len() * remote.len() > MAX_SELECTOR_PAIRS {
            return Err(Error::Field("too many local/remote network pairs"));
        }
        for (index, entry) in local.iter().chain(&remote).enumerate() {
            if local
                .iter()
                .chain(&remote)
                .skip(index + 1)
                .any(|peer| overlaps(entry, peer))
            {
                return Err(Error::Overlap);
            }
        }
        if remote
            .iter()
            .any(|entry| entry.0.contains(self.local_address))
            || self
                .remote_endpoint
                .parse::<Ipv4Addr>()
                .is_ok_and(|address| {
                    address == self.local_address
                        || local
                            .iter()
                            .chain(&remote)
                            .any(|entry| entry.0.contains(address))
                })
        {
            return Err(Error::GatewayOverlap);
        }
        if let Network::RouteBased {
            interface_id,
            tunnel_address,
            ..
        } = &self.network
        {
            if *interface_id == 0 {
                return Err(Error::Field("interface_id"));
            }
            if let Some(tunnel_address) = tunnel_address {
                let (ip, prefix_length) = address_prefix(tunnel_address)?;
                let network = u32::from(ip) & (u32::MAX << (32 - prefix_length));
                let prefix = Ipv4Prefix::new(network.into(), prefix_length)
                    .map_err(|_| Error::Field("tunnel_address"))?;
                if prefix.contains(self.local_address)
                    || self
                        .remote_endpoint
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|gateway| prefix.contains(gateway))
                    || local
                        .iter()
                        .chain(&remote)
                        .any(|entry| prefix.contains(entry.1) || entry.0.contains(network.into()))
                {
                    return Err(Error::Overlap);
                }
            }
        }
        if self.mtu.is_some_and(|mtu| !(576..=9000).contains(&mtu))
            || self
                .mss
                .is_some_and(|mss| mss != 0 && !(536..=8960).contains(&mss))
            || matches!((self.mtu, self.mss), (Some(mtu), Some(mss)) if mss > mtu - 40)
        {
            return Err(Error::Field("MTU/MSS"));
        }
        proposal(&self.profile, self.ike_version)?;
        Ok(())
    }

    pub fn prepare(&self) -> Result<ProvisioningPlan, Error> {
        // Linux interface names retain the existing appliance contract.
        if !safe_label(&self.wan_interface, 15) {
            return Err(Error::Field("WAN binding"));
        }
        if self.local_ike_port.is_some() || self.local_natt_port.is_some() {
            return Err(Error::UnsupportedLocalPorts);
        }
        self.prepare_windows_review()
    }

    // Review-only planning: never use this to configure a Linux gateway.
    pub(crate) fn prepare_windows_review(&self) -> Result<ProvisioningPlan, Error> {
        let (ike, esp, ike_lifetime, esp_lifetime) = proposal(&self.profile, self.ike_version)?;
        let name = format!("kvp-{}", self.tunnel_id);
        let mut config = format!("connections {{\n  {name} {{\n");
        let version = match self.ike_version {
            IkeVersion::Ikev1 => 1,
            IkeVersion::Ikev2 => 2,
        };
        writeln!(config, "    version = {version}\n    local_addrs = {}\n    remote_addrs = {}\n    proposals = {ike}\n    dpd_delay = 10s\n    mobike = no", self.local_address, self.remote_endpoint).unwrap();
        let grace = ike_lifetime / 10;
        let renew_at = ike_lifetime - grace;
        if self.ike_version == IkeVersion::Ikev1 {
            writeln!(config, "    aggressive = no\n    dpd_timeout = 30s\n    reauth_time = {renew_at}s\n    over_time = {grace}s").unwrap();
        } else {
            writeln!(
                config,
                "    rekey_time = {renew_at}s\n    over_time = {grace}s"
            )
            .unwrap();
        }

        let local_id = self
            .local_identity
            .clone()
            .unwrap_or_else(|| self.local_address.to_string());
        let remote_id = self
            .remote_identity
            .as_deref()
            .unwrap_or(&self.remote_endpoint);
        let (certificate, psk_credential) = match &self.authentication {
            Authentication::PreSharedKey { credential } => {
                writeln!(config, "    local {{\n      auth = psk\n      id = {local_id}\n    }}\n    remote {{\n      auth = psk\n      id = {remote_id}\n    }}").unwrap();
                (None, Some(credential.clone()))
            }
            Authentication::Certificate {
                certificate,
                remote_ca,
            } => {
                writeln!(config, "    local {{\n      auth = pubkey\n      id = {local_id}\n      certs = {certificate}\n    }}\n    remote {{\n      auth = pubkey\n      id = {remote_id}\n      cacerts = {remote_ca}\n      revocation = strict\n    }}").unwrap();
                (Some(certificate.clone()), None)
            }
        };
        let mut children = Vec::new();
        let mut reqids = Vec::new();
        let mut static_routes = Vec::new();
        let mut xfrm_interface_id = None;
        let mut tunnel_address = None;
        writeln!(config, "    children {{").unwrap();
        match &self.network {
            Network::RouteBased {
                interface_id,
                tunnel_address: address,
                manual_routes,
            } => {
                xfrm_interface_id = Some(*interface_id);
                tunnel_address.clone_from(address);
                if !manual_routes {
                    static_routes.clone_from(&self.remote_subnets);
                }
                children.push(format!("{name}-net"));
                render_child(
                    &mut config,
                    &children[0],
                    "0.0.0.0/0",
                    "0.0.0.0/0",
                    &esp,
                    esp_lifetime,
                    SaBinding {
                        reqid: self.request_id_base,
                        interface_id: xfrm_interface_id,
                    },
                );
                reqids.push(self.request_id_base);
            }
            Network::PolicyBased if self.ike_version == IkeVersion::Ikev1 => {
                // IKEv1 negotiates only one local and one remote selector per CHILD_SA.
                for local in &self.local_subnets {
                    for remote in &self.remote_subnets {
                        let child = format!("{name}-net-{}", children.len() + 1);
                        let reqid = self.request_id_base + children.len() as u32;
                        render_child(
                            &mut config,
                            &child,
                            local,
                            remote,
                            &esp,
                            esp_lifetime,
                            SaBinding {
                                reqid,
                                interface_id: None,
                            },
                        );
                        children.push(child);
                        reqids.push(reqid);
                    }
                }
            }
            Network::PolicyBased => {
                children.push(format!("{name}-net"));
                render_child(
                    &mut config,
                    &children[0],
                    &self.local_subnets.join(", "),
                    &self.remote_subnets.join(", "),
                    &esp,
                    esp_lifetime,
                    SaBinding {
                        reqid: self.request_id_base,
                        interface_id: None,
                    },
                );
                reqids.push(self.request_id_base);
            }
        }
        config.push_str("    }\n  }\n}\n");
        let xfrm_interface_name = xfrm_interface_id.map(|id| format!("kvp{id:08x}"));
        let filter = self.forwarding_filter(&reqids, xfrm_interface_name.as_deref());
        Ok(ProvisioningPlan {
            connection_name: name,
            wan_interface: self.wan_interface.clone(),
            ike_version: self.ike_version,
            certificate,
            psk_credential,
            local_subnets: self.local_subnets.clone(),
            remote_subnets: self.remote_subnets.clone(),
            static_routes,
            xfrm_interface_id,
            xfrm_interface_name,
            tunnel_address,
            mtu: self.mtu,
            mss: self.mss,
            children,
            reqids,
            swanctl_connections: config,
            nftables_forwarding: filter,
        })
    }

    fn forwarding_filter(&self, reqids: &[u32], device: Option<&str>) -> String {
        let reqids = reqids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let (inbound, outbound) = match device {
            Some(device) => (
                format!("iifname \"{device}\""),
                format!("oifname \"{device}\""),
            ),
            None => (
                format!("ipsec in reqid {{ {reqids} }}"),
                format!("ipsec out reqid {{ {reqids} }}"),
            ),
        };
        let local = self.local_subnets.join(", ");
        let remote = self.remote_subnets.join(", ");
        format!(
            "table ip kvp_tunnel_{} {{\n  chain forward {{\n    type filter hook forward priority -10; policy accept;\n    {inbound} ip saddr {{ {remote} }} ip daddr {{ {local} }} counter accept\n    {inbound} counter drop\n    {outbound} ip saddr {{ {local} }} ip daddr {{ {remote} }} counter accept\n    {outbound} counter drop\n    ip saddr {{ {local} }} ip daddr {{ {remote} }} counter drop\n    ip saddr {{ {remote} }} ip daddr {{ {local} }} counter drop\n  }}\n}}\n",
            self.request_id_base
        )
    }
}

struct SaBinding {
    reqid: u32,
    interface_id: Option<u32>,
}

fn render_child(
    config: &mut String,
    child: &str,
    local: &str,
    remote: &str,
    esp: &str,
    lifetime: u32,
    binding: SaBinding,
) {
    let rekey = lifetime - lifetime / 10;
    writeln!(config, "      {child} {{\n        mode = tunnel\n        local_ts = {local}\n        remote_ts = {remote}\n        esp_proposals = {esp}\n        life_time = {lifetime}s\n        rekey_time = {rekey}s\n        start_action = none\n        dpd_action = clear").unwrap();
    writeln!(config, "        reqid = {}", binding.reqid).unwrap();
    if let Some(id) = binding.interface_id {
        writeln!(config, "        if_id_in = {id}\n        if_id_out = {id}").unwrap();
    }
    config.push_str("      }\n");
}

fn proposal(profile: &Profile, version: IkeVersion) -> Result<(String, String, u32, u32), Error> {
    match profile {
        Profile::Auto => Ok(match version {
            IkeVersion::Ikev1 => (
                "aes256-sha256-modp2048".into(),
                "aes256-sha256-modp2048".into(),
                28_800,
                3_600,
            ),
            IkeVersion::Ikev2 => (
                "aes256gcm16-prfsha256-ecp256".into(),
                "aes256gcm16-ecp256".into(),
                28_800,
                3_600,
            ),
        }),
        Profile::Manual {
            ike_cipher,
            ike_integrity,
            ike_group,
            ike_lifetime_seconds,
            esp_cipher,
            esp_integrity,
            esp_pfs_group,
            esp_lifetime_seconds,
        } => {
            if !(300..=86_400).contains(ike_lifetime_seconds)
                || !(120..=86_400).contains(esp_lifetime_seconds)
                || (version == IkeVersion::Ikev2
                    && (matches!(ike_integrity, Integrity::Sha1)
                        || matches!(esp_integrity, Integrity::Sha1)))
            {
                return Err(Error::Field("manual proposal or lifetime"));
            }
            let ike = match version {
                IkeVersion::Ikev1 => format!(
                    "{}-{}-{}",
                    ike_cipher.keyword(),
                    ike_integrity.keyword(),
                    ike_group.keyword()
                ),
                IkeVersion::Ikev2 => format!(
                    "{}-{}-prf{}-{}",
                    ike_cipher.keyword(),
                    ike_integrity.keyword(),
                    ike_integrity.keyword(),
                    ike_group.keyword()
                ),
            };
            let mut esp = format!("{}-{}", esp_cipher.keyword(), esp_integrity.keyword());
            if let Some(group) = esp_pfs_group {
                write!(esp, "-{}", group.keyword()).unwrap();
            }
            Ok((ike, esp, *ike_lifetime_seconds, *esp_lifetime_seconds))
        }
    }
}

fn safe_label(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn safe_wan_interface(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && !value.ends_with(' ')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_ ".contains(&byte))
}

fn certificate_filename(value: &str) -> bool {
    value
        .rsplit_once('.')
        .is_some_and(|(name, extension)| safe_label(name, 64) && matches!(extension, "pem" | "der"))
}

fn unicast(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0 && first != 127 && first < 224 && !ip.is_link_local()
}

fn endpoint(value: &str) -> bool {
    if let Ok(ip) = value.parse::<Ipv4Addr>() {
        return unicast(ip);
    }
    value.len() <= 253
        && value.contains('.')
        && value.bytes().any(|byte| byte.is_ascii_alphabetic())
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn identity(value: &str) -> bool {
    endpoint(value)
        || value.split_once('@').is_some_and(|(account, host)| {
            endpoint(host)
                && (account.is_empty()
                    || account.len() <= 64
                        && account
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._-+".contains(&byte)))
        })
}

fn address_prefix(value: &str) -> Result<(Ipv4Addr, u8), Error> {
    let (ip, size) = value.split_once('/').ok_or(Error::Field("IPv4 CIDR"))?;
    let ip: Ipv4Addr = ip.parse().map_err(|_| Error::Field("IPv4 CIDR"))?;
    let length: u8 = size.parse().map_err(|_| Error::Field("IPv4 CIDR"))?;
    if !unicast(ip) || !(1..=32).contains(&length) || length.to_string() != size {
        return Err(Error::Field("IPv4 CIDR"));
    }
    Ok((ip, length))
}

fn subnets(values: &[String]) -> Result<Vec<(Ipv4Prefix, Ipv4Addr)>, Error> {
    if values.is_empty() || values.len() > MAX_SELECTOR_PAIRS {
        return Err(Error::Field("IPv4 networks"));
    }
    values
        .iter()
        .map(|value| {
            let (ip, size) = address_prefix(value)?;
            let prefix = Ipv4Prefix::new(ip, size)
                .map_err(|_| Error::Field("non-canonical IPv4 network"))?;
            if [
                Ipv4Addr::new(127, 0, 0, 0),
                Ipv4Addr::new(169, 254, 0, 0),
                Ipv4Addr::new(224, 0, 0, 0),
            ]
            .into_iter()
            .any(|reserved| prefix.contains(reserved))
            {
                return Err(Error::Field("reserved IPv4 network"));
            }
            Ok((prefix, ip))
        })
        .collect()
}
