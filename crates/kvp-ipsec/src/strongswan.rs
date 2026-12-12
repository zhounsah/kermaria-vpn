//! Minimal strongSwan control. Configuration loads are full-daemon reconciliations.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Association {
    pub connection_name: String,
    pub ike_up: bool,
    pub uptime_seconds: Option<u64>,
    pub children: Vec<ChildAssociation>,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ChildAssociation {
    pub name: String,
    pub installed: bool,
    pub reqid: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct ScopedAccessObservation {
    pub ikev2_loaded: bool,
    pub ikev2_address_reserved: bool,
    pub l2tp_transport_loaded: bool,
    pub baseline_restored: bool,
}

/// Inputs supplied by the protected native lease allocator and certificate map.
pub struct Ikev2LeaseProfile<'a> {
    pub lease_id: &'a str,
    pub server_endpoint: Ipv4Addr,
    pub peer_endpoint: Ipv4Addr,
    pub client_address: Ipv4Addr,
    pub server_identity: &'a str,
    pub peer_identity: &'a str,
    pub server_certificate: &'a [u8],
    pub peer_certificate: &'a [u8],
    pub server_certificate_sha256: &'a str,
    pub peer_certificate_sha256: &'a str,
    pub protected_prefixes: &'a [String],
}

#[derive(Debug, serde::Serialize)]
pub struct StagedIkev2Lease {
    pub connection: String,
    pub assigned_address: Ipv4Addr,
}

/// A validated Windows site-to-site connection, without credential material.
pub struct WindowsSiteProfile {
    connection: String,
    child: String,
    local_identity: String,
    remote_identity: String,
    configuration: Section,
}

/// Distinguishes refusal before any VICI mutation from a potentially applied
/// load. The latter must be retained in the caller's durable recovery record.
#[derive(Debug)]
pub enum SiteStageError {
    NotSent(BackendError),
    OutcomeUnknown(BackendError),
}
impl WindowsSiteProfile {
    pub fn connection(&self) -> &str {
        &self.connection
    }
    pub fn child(&self) -> &str {
        &self.child
    }
    pub fn local_identity(&self) -> &str {
        &self.local_identity
    }
    pub fn remote_identity(&self) -> &str {
        &self.remote_identity
    }
}

/// Convert the existing site-to-site contract into one VICI connection.
/// This step has no side effects and does not establish ownership of a name.
pub fn prepare_windows_site(
    document: &[u8],
    initiate_on_nat_port: bool,
) -> Result<WindowsSiteProfile, BackendError> {
    let tunnel = crate::Tunnel::parse(document).map_err(|_| BackendError::InvalidInput)?;
    if !matches!(
        tunnel.authentication,
        crate::Authentication::PreSharedKey { .. }
    ) || !matches!(tunnel.network, crate::Network::PolicyBased)
        || tunnel.local_subnets.len() != 1
        || tunnel.remote_subnets.len() != 1
        || tunnel.mtu.is_some()
        || tunnel.mss.is_some()
    {
        return Err(BackendError::Unsupported);
    }
    let (ike, esp, ike_lifetime, esp_lifetime) =
        crate::proposal(&tunnel.profile, tunnel.ike_version)
            .map_err(|_| BackendError::InvalidInput)?;
    let connection = format!("kvp-{}", tunnel.tunnel_id);
    let ikev2 = tunnel.ike_version == crate::IkeVersion::Ikev2;
    if ikev2
        && matches!(
            &tunnel.profile,
            crate::Profile::Manual {
                esp_integrity: crate::Integrity::Sha384,
                ..
            }
        )
    {
        return Err(BackendError::Unsupported);
    }
    let child = format!("{connection}-net{}", if ikev2 { "" } else { "-1" });
    let local_identity = tunnel
        .local_identity
        .unwrap_or_else(|| tunnel.local_address.to_string());
    let remote_identity = tunnel
        .remote_identity
        .unwrap_or_else(|| tunnel.remote_endpoint.clone());
    if !identity_ok(&local_identity) || !identity_ok(&remote_identity) {
        return Err(BackendError::InvalidInput);
    }
    let mut config = Section::default();
    config.values.extend([
        ("version".into(), if ikev2 { "2" } else { "1" }.into()),
        ("dpd_delay".into(), "10s".into()),
        (
            if ikev2 { "rekey_time" } else { "reauth_time" }.into(),
            format!("{}s", ike_lifetime - ike_lifetime / 10),
        ),
        ("over_time".into(), format!("{}s", ike_lifetime / 10)),
    ]);
    if ikev2 {
        config.values.insert("mobike".into(), "no".into());
    } else {
        config.values.insert("aggressive".into(), "no".into());
        config.values.insert("dpd_timeout".into(), "30s".into());
        config.values.insert("rand_time".into(), "0s".into());
    }
    if initiate_on_nat_port {
        config.values.extend([
            (
                "local_port".into(),
                tunnel.local_natt_port.unwrap_or(4500).to_string(),
            ),
            ("remote_port".into(), "4500".into()),
            ("encap".into(), "yes".into()),
        ]);
    } else if let Some(port) = tunnel.local_ike_port {
        config.values.insert("local_port".into(), port.to_string());
    }
    config.lists.extend([
        ("local_addrs".into(), vec![tunnel.local_address.to_string()]),
        ("remote_addrs".into(), vec![tunnel.remote_endpoint]),
        ("proposals".into(), vec![ike]),
    ]);
    for (side, identity) in [("local", &local_identity), ("remote", &remote_identity)] {
        let mut auth = Section::default();
        auth.values.extend([
            ("auth".into(), "psk".into()),
            ("id".into(), identity.clone()),
        ]);
        config.sections.insert(side.into(), auth);
    }
    let mut child_config = Section::default();
    child_config.values.extend([
        ("mode".into(), "tunnel".into()),
        ("life_time".into(), format!("{esp_lifetime}s")),
        ("reqid".into(), tunnel.request_id_base.to_string()),
        ("start_action".into(), "none".into()),
        ("dpd_action".into(), "clear".into()),
    ]);
    if ikev2 {
        child_config.values.insert(
            "rekey_time".into(),
            format!("{}s", esp_lifetime - esp_lifetime / 10),
        );
    }
    child_config.lists.extend([
        ("local_ts".into(), tunnel.local_subnets),
        ("remote_ts".into(), tunnel.remote_subnets),
        ("esp_proposals".into(), vec![esp]),
    ]);
    let mut children = Section::default();
    children.sections.insert(child.clone(), child_config);
    config.sections.insert("children".into(), children);
    Ok(WindowsSiteProfile {
        connection,
        child,
        local_identity,
        remote_identity,
        configuration: config,
    })
}

/// Side-effect-free planning only. It does not enable multi-tunnel runtime,
/// establish WFP ownership, authorize any profile or install a connection.
pub fn validate_windows_site_documents(documents: &[&[u8]]) -> Result<(), BackendError> {
    if documents.len() > 256 {
        return Err(BackendError::LimitExceeded);
    }
    let mut plans = Vec::with_capacity(documents.len());
    let mut identity_owners = BTreeSet::new();
    for document in documents {
        let profile = prepare_windows_site(document, false)?;
        // Current PSKs are registered for both identities; an identity shared
        // by different tunnels could select an unintended key. Keep this gate
        // conservative until a peer-only ownership contract is qualified.
        let local = profile
            .local_identity()
            .trim_start_matches('@')
            .to_ascii_lowercase();
        let remote = profile
            .remote_identity()
            .trim_start_matches('@')
            .to_ascii_lowercase();
        if identity_owners.contains(&local) || identity_owners.contains(&remote) {
            return Err(BackendError::Rejected);
        }
        identity_owners.insert(local);
        identity_owners.insert(remote);
        let tunnel = crate::Tunnel::parse(document).map_err(|_| BackendError::InvalidInput)?;
        plans.push(
            tunnel
                .prepare_windows_review()
                .map_err(|_| BackendError::InvalidInput)?,
        );
    }
    crate::validate_plan_set(&plans).map_err(|_| BackendError::Rejected)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Ikev2LeaseAssociation {
    pub ike_id: u64,
    pub request_id: u32,
    pub assigned_address: Ipv4Addr,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub inbound_spi: u32,
    pub outbound_spi: u32,
}
#[derive(Debug)]
pub enum BackendError {
    InvalidInput,
    Unsupported,
    Io(std::io::ErrorKind),
    Timeout,
    LimitExceeded,
    Protocol,
    Rejected,
    CommandFailed(Option<i32>),
}
impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "strongSwan backend: {self:?}")
    }
}
impl std::error::Error for BackendError {}
impl From<std::io::Error> for BackendError {
    fn from(e: std::io::Error) -> Self {
        if matches!(
            e.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            Self::Timeout
        } else {
            Self::Io(e.kind())
        }
    }
}

pub struct StrongSwan {
    pub swanctl: PathBuf,
    pub uri: String,
}
const TIMEOUT: Duration = Duration::from_secs(20);
const LIMIT: usize = 512 * 1024;
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn identity_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._-:".contains(&b))
        && s.bytes().any(|b| b.is_ascii_alphanumeric())
}
impl StrongSwan {
    /// Stage only a previously validated named connection. The caller must own
    /// the namespace exclusively and persist its recovery intent before calling.
    /// An error after sending is ambiguous: callers must reconcile explicitly;
    /// this method never blindly deletes a potentially foreign connection.
    /// Success confirms only the VICI reply and name inventory, not the loaded
    /// parameters, an IKE association, the matching PSK, or any traffic.
    pub fn stage_windows_site_connection(
        &self,
        site: &WindowsSiteProfile,
    ) -> Result<(), SiteStageError> {
        let before: BTreeSet<_> = self
            .connections()
            .map_err(SiteStageError::NotSent)?
            .into_iter()
            .collect();
        if before.contains(&site.connection) {
            return Err(SiteStageError::NotSent(BackendError::Rejected));
        }
        if self
            .site_has_association(site)
            .map_err(SiteStageError::NotSent)?
        {
            return Err(SiteStageError::NotSent(BackendError::Rejected));
        }
        self.load_named_configuration(&site.connection, &site.configuration)
            .map_err(SiteStageError::OutcomeUnknown)?;
        let mut expected = before;
        expected.insert(site.connection.clone());
        let after: BTreeSet<_> = self
            .connections()
            .map_err(SiteStageError::OutcomeUnknown)?
            .into_iter()
            .collect();
        if after != expected {
            return Err(SiteStageError::OutcomeUnknown(BackendError::Protocol));
        }
        Ok(())
    }
    /// Withdraw this exact site connection and confirm that it has no IKE SA.
    /// The caller must have proven exclusive ownership of the name before
    /// calling. An error is an unconfirmed withdrawal and must remain retryable.
    /// This does not withdraw any credential or claim that traffic is fenced.
    pub fn withdraw_windows_site_connection(
        &self,
        site: &WindowsSiteProfile,
    ) -> Result<(), BackendError> {
        let mut expected: BTreeSet<_> = self.connections()?.into_iter().collect();
        if expected.remove(&site.connection) {
            self.unload_connection(&site.connection)?;
        }
        let after: BTreeSet<_> = self.connections()?.into_iter().collect();
        if after != expected {
            return Err(BackendError::Protocol);
        }
        if self.site_has_association(site)? {
            self.terminate(&site.connection)?;
        }
        if self.site_has_association(site)? {
            return Err(BackendError::Protocol);
        }
        Ok(())
    }
    fn site_has_association(&self, site: &WindowsSiteProfile) -> Result<bool, BackendError> {
        let mut found = false;
        self.visit_vici_sas(Some(&site.connection), |packet| {
            for association in associations(packet)? {
                if association.connection_name != site.connection {
                    return Err(BackendError::Protocol);
                }
                found = true;
            }
            Ok(())
        })?;
        Ok(found)
    }
    /// Load the complete configuration of a dedicated Unix daemon. swanctl
    /// removes VICI connections absent from the file. Errors may leave partial changes.
    #[cfg(unix)]
    pub fn load_connection(&self, path: &Path) -> Result<(), BackendError> {
        self.load_batch("--load-conns", path)
    }
    /// Windows may share its daemon with the existing site-to-site service.
    /// Full-daemon reconciliation is unavailable on this platform.
    #[cfg(windows)]
    pub fn load_connection(&self, _path: &Path) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    /// Credential loading is intentionally unavailable: swanctl reconciles keys
    /// globally and does not report all credential failures in its exit status.
    pub fn load_credentials(&self, _path: &Path) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    /// Refuses ambiguous CHILD names; this signature cannot select an IKE configuration.
    pub fn initiate(&self, child: &str) -> Result<(), BackendError> {
        if !name_ok(child) {
            return Err(BackendError::InvalidInput);
        }
        Err(BackendError::Unsupported)
    }
    pub fn terminate(&self, connection: &str) -> Result<(), BackendError> {
        if !name_ok(connection) {
            return Err(BackendError::InvalidInput);
        }
        self.action(
            "terminate",
            &[("ike", connection), ("timeout", "15000")],
            true,
        )
    }
    pub fn unload_connection(&self, connection: &str) -> Result<(), BackendError> {
        if !name_ok(connection) {
            return Err(BackendError::InvalidInput);
        }
        self.action("unload-conn", &[("name", connection)], false)
    }
    /// Remove one VICI-managed shared secret by its assigned identifier.
    pub fn unload_shared(&self, id: &str) -> Result<(), BackendError> {
        if !name_ok(id) {
            return Err(BackendError::InvalidInput);
        }
        self.action("unload-shared", &[("id", id)], false)
    }
    /// Only IDs owned by the VICI credential backend; other backends are not enumerated.
    pub fn shared_ids(&self) -> Result<Vec<String>, BackendError> {
        self.get_shared_ids()
    }
    /// Requires exclusive ownership of the supplied ID for the entire transaction.
    pub fn stage_windows_site_secret(
        &self,
        id: &str,
        site: &WindowsSiteProfile,
        key: &[u8],
    ) -> Result<(), SiteStageError> {
        if !name_ok(id) || key.is_empty() {
            return Err(SiteStageError::NotSent(BackendError::InvalidInput));
        }
        let before: BTreeSet<_> = self
            .shared_ids()
            .map_err(SiteStageError::NotSent)?
            .into_iter()
            .collect();
        if before.contains(id) {
            return Err(SiteStageError::NotSent(BackendError::Rejected));
        }
        self.load_shared_for_pair(id, site.local_identity(), site.remote_identity(), key)?;
        let mut expected = before;
        expected.insert(id.to_string());
        let after: BTreeSet<_> = self
            .shared_ids()
            .map_err(SiteStageError::OutcomeUnknown)?
            .into_iter()
            .collect();
        if expected != after {
            return Err(SiteStageError::OutcomeUnknown(BackendError::Protocol));
        }
        Ok(())
    }
    /// Withdraw only an exclusively owned identifier and confirm its absence.
    pub fn withdraw_windows_site_secret(&self, id: &str) -> Result<(), BackendError> {
        if !name_ok(id) {
            return Err(BackendError::InvalidInput);
        }
        let mut expected: BTreeSet<_> = self.shared_ids()?.into_iter().collect();
        if expected.remove(id) {
            self.unload_shared(id)?;
        }
        let after: BTreeSet<_> = self.shared_ids()?.into_iter().collect();
        if after != expected {
            return Err(BackendError::Protocol);
        }
        Ok(())
    }
    /// Load one IKE PSK, associated with one literal remote identity.
    /// The caller owns and must clear `key`; this method clears its request buffer.
    pub fn load_shared(
        &self,
        id: &str,
        remote_identity: &str,
        key: &[u8],
    ) -> Result<(), BackendError> {
        if !name_ok(id) || !identity_ok(remote_identity) || key.is_empty() {
            return Err(BackendError::InvalidInput);
        }
        self.load_credential(
            "load-shared",
            &[("id", id.as_bytes()), ("type", b"IKE"), ("data", key)],
            &[remote_identity],
        )
    }
    /// Load a named site-to-site PSK with both exact IKE identities as owners.
    /// The caller must exclusively own the identifier and clear `key` afterwards.
    pub fn load_shared_for_pair(
        &self,
        id: &str,
        local_identity: &str,
        remote_identity: &str,
        key: &[u8],
    ) -> Result<(), SiteStageError> {
        if !name_ok(id)
            || !identity_ok(local_identity)
            || !identity_ok(remote_identity)
            || key.is_empty()
        {
            return Err(SiteStageError::NotSent(BackendError::InvalidInput));
        }
        self.load_credential(
            "load-shared",
            &[("id", id.as_bytes()), ("type", b"IKE"), ("data", key)],
            &[local_identity, remote_identity],
        )
        .map_err(SiteStageError::OutcomeUnknown)
    }
    /// Load a PEM or DER X.509 certificate; `ca` selects its VICI flag.
    pub fn load_x509(&self, certificate: &[u8], ca: bool) -> Result<(), BackendError> {
        if certificate.is_empty() {
            return Err(BackendError::InvalidInput);
        }
        self.load_credential(
            "load-cert",
            &[
                ("type", b"X509"),
                ("flag", if ca { b"CA" } else { b"NONE" }),
                ("data", certificate),
            ],
            &[],
        )
    }
    /// Load a PEM or DER private key, using strongSwan's `any` type.
    pub fn load_private_key(&self, key: &[u8]) -> Result<(), BackendError> {
        if key.is_empty() {
            return Err(BackendError::InvalidInput);
        }
        self.load_credential("load-key", &[("type", b"any"), ("data", key)], &[])
    }
    /// Names loaded through VICI only; other configuration backends are excluded.
    pub fn connections(&self) -> Result<Vec<String>, BackendError> {
        self.get_connections()
    }
    pub fn list(&self) -> Result<Vec<Association>, BackendError> {
        self.list_vici()
    }

    // Not exposed through the helper: the VICI endpoint has not yet been
    // bound to the daemon process by the caller's ownership contract.
    #[cfg(any(unix, windows))]
    #[allow(dead_code)]
    fn observe_site_candidate(
        &self,
        site: &WindowsSiteProfile,
    ) -> Result<Option<SiteStatisticsCandidate>, BackendError> {
        let mut candidate = None;
        self.visit_vici_sas(Some(&site.connection), |packet| {
            if candidate.is_some() {
                return Err(BackendError::Protocol);
            }
            candidate = Some(match_site_statistics(site, packet)?);
            Ok(())
        })?;
        Ok(candidate)
    }

    /// Reserve an already authorized IPv4 address in a named, single-address
    /// VICI pool. The caller must serialize use of the reserved lease names and
    /// allocate the address from its approved network before calling.
    pub fn reserve_ikev2_address(
        &self,
        lease_id: &str,
        address: Ipv4Addr,
    ) -> Result<(), BackendError> {
        let name = ikev2_pool_name(lease_id)?;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
        {
            return Err(BackendError::InvalidInput);
        }
        if !self.pool_information(Some(&name))?.sections.is_empty() {
            return Err(BackendError::Rejected);
        }
        let specification = format!("{address}/32");
        let result = (|| {
            self.load_single_address_pool(&name, &specification)?;
            let observation = self.pool_information(Some(&name))?;
            verify_reserved_pool(&observation, &name, address)
        })();
        if result.is_err() {
            self.release_ikev2_address(lease_id)?;
        }
        result
    }

    /// Remove only the pool owned by this lease. The caller must first revoke
    /// data access and withdraw the connection profile that references it.
    pub fn release_ikev2_address(&self, lease_id: &str) -> Result<(), BackendError> {
        let name = ikev2_pool_name(lease_id)?;
        let observation = self.pool_information(Some(&name))?;
        if observation.sections.is_empty() {
            return Ok(());
        }
        if observation.sections.len() != 1 || !observation.sections.contains_key(&name) {
            return Err(BackendError::Protocol);
        }
        if number::<u64>(&observation.sections[&name], "online")? != 0 {
            return Err(BackendError::Rejected);
        }
        self.action("unload-pool", &[("name", &name)], false)?;
        if !self.pool_information(Some(&name))?.sections.is_empty() {
            return Err(BackendError::Protocol);
        }
        Ok(())
    }

    /// Install an authenticated responder profile and one already allocated IP.
    /// The caller owns the durable lease, exclusive namespace and data denial.
    /// Successful staging never proves a client association or enables forwarding.
    pub fn stage_ikev2_lease(
        &self,
        lease: &Ikev2LeaseProfile<'_>,
    ) -> Result<StagedIkev2Lease, BackendError> {
        let name = ikev2_access_name(lease.lease_id)?;
        let configuration = certified_ikev2_configuration(lease)?;
        if self
            .connections()?
            .iter()
            .any(|connection| connection == &name)
        {
            return Err(BackendError::Rejected);
        }
        self.reserve_ikev2_address(lease.lease_id, lease.client_address)?;
        let result = (|| {
            self.load_named_configuration(&name, &configuration)?;
            if !self
                .connections()?
                .iter()
                .any(|connection| connection == &name)
            {
                return Err(BackendError::Protocol);
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.close_ikev2_lease(lease.lease_id)?;
            return Err(error);
        }
        Ok(StagedIkev2Lease {
            connection: name,
            assigned_address: lease.client_address,
        })
    }

    /// Withdraw this lease after the caller has revoked its data permits.
    pub fn close_ikev2_lease(&self, lease_id: &str) -> Result<(), BackendError> {
        let name = ikev2_access_name(lease_id)?;
        if self.connections()?.contains(&name) {
            self.unload_connection(&name)?;
        }
        if self.connections()?.contains(&name) {
            return Err(BackendError::Protocol);
        }
        if self.list()?.iter().any(|sa| sa.connection_name == name) {
            self.terminate(&name)?;
        }
        if self.list()?.iter().any(|sa| sa.connection_name == name) {
            return Err(BackendError::Protocol);
        }
        self.release_ikev2_address(lease_id)
    }

    /// Stage a single certificate-bound, passive IKEv1 transport-mode L2TP CHILD.
    /// The caller owns the lease namespace, IPsec policy and data-denial gate.
    pub fn stage_l2tp_lease(&self, lease: &Ikev2LeaseProfile<'_>) -> Result<(), BackendError> {
        let name = l2tp_access_name(lease.lease_id)?;
        let configuration = certified_l2tp_configuration(lease)?;
        if self.connections()?.contains(&name) {
            return Err(BackendError::Rejected);
        }
        let result = (|| {
            self.load_named_configuration(&name, &configuration)?;
            if !self.connections()?.contains(&name) {
                return Err(BackendError::Protocol);
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.close_l2tp_lease(lease.lease_id)?;
            return Err(error);
        }
        Ok(())
    }

    /// The caller must revoke data permits before withdrawing this exact lease name.
    pub fn close_l2tp_lease(&self, lease_id: &str) -> Result<(), BackendError> {
        let name = l2tp_access_name(lease_id)?;
        let mut expected: BTreeSet<_> = self.connections()?.into_iter().collect();
        if expected.remove(&name) {
            self.unload_connection(&name)?;
        }
        // A shared daemon may contain other access or site profiles. Refuse to
        // claim success if any unrelated configuration changed during unload.
        let after: BTreeSet<_> = self.connections()?.into_iter().collect();
        if after != expected {
            return Err(BackendError::Protocol);
        }
        if self.l2tp_has_association(&name)? {
            self.terminate(&name)?;
        }
        if self.l2tp_has_association(&name)? {
            return Err(BackendError::Protocol);
        }
        Ok(())
    }

    fn l2tp_has_association(&self, name: &str) -> Result<bool, BackendError> {
        let mut found = false;
        self.visit_vici_sas(Some(name), |packet| {
            for association in associations(packet)? {
                if association.connection_name != name {
                    return Err(BackendError::Protocol);
                }
                found = true;
            }
            Ok(())
        })?;
        Ok(found)
    }

    pub fn observe_l2tp_lease(
        &self,
        lease: &Ikev2LeaseProfile<'_>,
    ) -> Result<Option<Ikev2LeaseAssociation>, BackendError> {
        let name = l2tp_access_name(lease.lease_id)?;
        let expected = certified_l2tp_configuration(lease)?;
        let mut observed = None;
        self.visit_vici_sas(Some(&name), |packet| {
            for (connection, row) in packet.sections {
                if connection != name {
                    return Err(BackendError::Protocol);
                }
                if required(&row, "state")? != "ESTABLISHED" {
                    continue;
                }
                if !has_installed_child(&row) {
                    continue;
                }
                if observed.is_some() {
                    return Err(BackendError::Protocol);
                }
                observed = Some(match_lease_association(lease, &expected, &row, true)?);
            }
            Ok(())
        })?;
        Ok(observed)
    }

    /// Observe the daemon-side association of a staged lease. A Windows
    /// provider must separately attest its kernel binding before granting data.
    pub fn observe_ikev2_lease(
        &self,
        lease: &Ikev2LeaseProfile<'_>,
    ) -> Result<Option<Ikev2LeaseAssociation>, BackendError> {
        let name = ikev2_access_name(lease.lease_id)?;
        let expected = certified_ikev2_configuration(lease)?;
        let mut observed = None;
        self.visit_vici_sas(Some(&name), |packet| {
            for (connection, row) in packet.sections {
                if connection != name {
                    return Err(BackendError::Protocol);
                }
                if required(&row, "state")? != "ESTABLISHED" {
                    continue;
                }
                if !has_installed_child(&row) {
                    continue;
                }
                if observed.is_some() {
                    return Err(BackendError::Protocol);
                }
                observed = Some(match_ikev2_association(lease, &expected, &row)?);
            }
            Ok(())
        })?;
        Ok(observed)
    }

    /// Arm only the installed CHILD association matching this approved lease.
    pub fn arm_ikev2_lease(
        &self,
        lease: &Ikev2LeaseProfile<'_>,
        generation: u64,
        duration_ms: u32,
    ) -> Result<(), BackendError> {
        if generation == 0 || !(1..=120_000).contains(&duration_ms) {
            return Err(BackendError::InvalidInput);
        }
        let association = self
            .observe_ikev2_lease(lease)?
            .ok_or(BackendError::Rejected)?;
        let fields = [
            ("generation", generation.to_string()),
            ("duration-ms", duration_ms.to_string()),
            (
                "client-ipv4",
                u32::from(association.assigned_address).to_string(),
            ),
            ("reqid", association.request_id.to_string()),
            ("spi-in", association.inbound_spi.to_string()),
            ("spi-out", association.outbound_spi.to_string()),
            ("local-ipv4", u32::from(lease.server_endpoint).to_string()),
            ("peer-ipv4", u32::from(lease.peer_endpoint).to_string()),
        ];
        self.generation_action("kvp-arm-ikev2", &fields, generation)
    }

    pub fn disarm_ikev2_lease(&self, generation: u64) -> Result<(), BackendError> {
        if generation == 0 {
            return Err(BackendError::InvalidInput);
        }
        let fields = [("generation", generation.to_string())];
        self.generation_action("kvp-disarm-ikev2", &fields, generation)
    }

    /// Exercise targeted provisioning against a local daemon. The profiles
    /// are responder-only, restricted to loopback and have no issued identities.
    /// This proves configuration control, without negotiating a tunnel.
    pub fn observe_scoped_access(
        &self,
        nonce: &str,
    ) -> Result<ScopedAccessObservation, BackendError> {
        if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(BackendError::InvalidInput);
        }
        let mut observed = ScopedAccessObservation {
            ikev2_loaded: false,
            ikev2_address_reserved: false,
            l2tp_transport_loaded: false,
            baseline_restored: false,
        };
        let names = [
            format!("kvp-access-probe-{nonce}-ikev2"),
            format!("kvp-access-probe-{nonce}-l2tp"),
        ];
        let baseline: BTreeSet<_> = self.connections()?.into_iter().collect();
        let baseline_pools = self.pool_information(None)?.sections;
        if names.iter().any(|name| baseline.contains(name)) {
            return Err(BackendError::Rejected);
        }
        let pool = ikev2_pool_name(nonce)?;
        if baseline_pools.contains_key(&pool) {
            return Err(BackendError::Rejected);
        }
        let test_address = Ipv4Addr::new(198, 18, 99, 7);
        let mut attempted = Vec::new();
        let change = (|| {
            self.reserve_ikev2_address(nonce, test_address)?;
            observed.ikev2_address_reserved = true;
            let mut expected = baseline.clone();
            for (index, name) in names.iter().enumerate() {
                // A failed acknowledgement may leave the named entry installed.
                attempted.push(name);
                self.load_named_configuration(
                    name,
                    &loopback_profile(name, (index == 0).then_some((pool.as_str(), test_address))),
                )?;
                expected.insert(name.clone());
                let readback: BTreeSet<_> = self.connections()?.into_iter().collect();
                if readback != expected {
                    return Err(BackendError::Protocol);
                }
                if index == 0 {
                    observed.ikev2_loaded = true;
                } else {
                    observed.l2tp_transport_loaded = true;
                }
            }
            Ok(())
        })();

        // Do not stop cleanup at the first failed deletion. Never unload a
        // connection outside the two reserved names or clear daemon state.
        for name in attempted.into_iter().rev() {
            let _ = self.unload_connection(name);
        }
        let pool_released = self.release_ikev2_address(nonce);
        let restored: BTreeSet<_> = self.connections()?.into_iter().collect();
        let restored_pools = self.pool_information(None)?.sections;
        if restored != baseline || !restored_pools.keys().eq(baseline_pools.keys()) {
            return Err(BackendError::Protocol);
        }
        pool_released?;
        change?;
        observed.baseline_restored = true;
        Ok(observed)
    }

    #[cfg(unix)]
    fn load_batch(&self, operation: &str, path: &Path) -> Result<(), BackendError> {
        use std::{
            io::Read,
            process::{Command, Stdio},
            sync::mpsc,
            thread,
        };
        if !path.is_absolute() || !self.uri.starts_with("unix://") || self.uri.len() <= 7 {
            return Err(BackendError::InvalidInput);
        }
        let mut child = Command::new(&self.swanctl)
            .arg(operation)
            .arg("--file")
            .arg(path)
            .arg("--uri")
            .arg(&self.uri)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (tx, rx) = mpsc::channel();
        for (is_stderr, mut stream) in [
            (
                false,
                Box::new(child.stdout.take().ok_or(BackendError::Protocol)?)
                    as Box<dyn Read + Send>,
            ),
            (
                true,
                Box::new(child.stderr.take().ok_or(BackendError::Protocol)?)
                    as Box<dyn Read + Send>,
            ),
        ] {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut data = Vec::new();
                let result = (&mut stream)
                    .take((LIMIT + 1) as u64)
                    .read_to_end(&mut data);
                let _ = tx.send((is_stderr, result.is_ok(), data));
            });
        }
        drop(tx);
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(BackendError::Timeout);
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e.into());
                }
            }
        };
        let mut out = Vec::new();
        for _ in 0..2 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let (is_stderr, ok, bytes) = rx
                .recv_timeout(remaining)
                .map_err(|_| BackendError::Timeout)?;
            if !ok {
                return Err(BackendError::Protocol);
            }
            if bytes.len() > LIMIT {
                return Err(BackendError::LimitExceeded);
            }
            out.push((is_stderr, bytes));
        }
        // Readers run concurrently, so ordering is deliberately not assumed.
        // swanctl prints per-connection unload errors on stderr but may exit 0.
        if !status.success() {
            return Err(BackendError::CommandFailed(status.code()));
        }
        if out.iter().any(|(is_stderr, v)| *is_stderr && !v.is_empty()) {
            return Err(BackendError::Rejected);
        }
        Ok(())
    }
}

#[derive(Default, Debug)]
struct Section {
    values: BTreeMap<String, String>,
    sections: BTreeMap<String, Section>,
    lists: BTreeMap<String, Vec<String>>,
    binary_lists: BTreeMap<String, Vec<Vec<u8>>>,
}

fn ikev2_pool_name(lease_id: &str) -> Result<String, BackendError> {
    if lease_id.len() != 32 || !lease_id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(BackendError::InvalidInput);
    }
    Ok(format!("kvp-lease-{}", lease_id.to_ascii_lowercase()))
}

fn ikev2_access_name(lease_id: &str) -> Result<String, BackendError> {
    Ok(format!("{}-ikev2", ikev2_pool_name(lease_id)?))
}

fn l2tp_access_name(lease_id: &str) -> Result<String, BackendError> {
    Ok(format!("{}-l2tp", ikev2_pool_name(lease_id)?))
}

fn exact_certificate(certificate: &[u8], pin: &str) -> bool {
    certificate.len() >= 32
        && certificate.len() <= 16 * 1024
        && certificate.first() == Some(&0x30)
        && kvp_policy::fingerprint(certificate).eq_ignore_ascii_case(pin)
}

fn certified_ikev2_configuration(lease: &Ikev2LeaseProfile<'_>) -> Result<Section, BackendError> {
    let local_transport = lease.server_endpoint;
    let peer_transport = lease.peer_endpoint;
    let client = lease.client_address;
    let both_loopback = local_transport.is_loopback() && peer_transport.is_loopback();
    if (!both_loopback && !(local_transport.is_private() && peer_transport.is_private()))
        || local_transport == peer_transport
        || client == local_transport
        || client == peer_transport
        || client.octets()[0] == 0
        || client.octets()[0] >= 224
        || client.is_loopback()
        || !identity_ok(lease.server_identity)
        || !identity_ok(lease.peer_identity)
        || lease
            .server_identity
            .eq_ignore_ascii_case(lease.peer_identity)
        || !exact_certificate(lease.server_certificate, lease.server_certificate_sha256)
        || !exact_certificate(lease.peer_certificate, lease.peer_certificate_sha256)
        || lease.server_certificate == lease.peer_certificate
        || lease.protected_prefixes.is_empty()
        // The Windows broker reserves one additional selector for mTLS bootstrap.
        || lease.protected_prefixes.len() > 129
    {
        return Err(BackendError::InvalidInput);
    }
    let mut prefixes = BTreeSet::new();
    for prefix in lease.protected_prefixes {
        let (address, length) = prefix.split_once('/').ok_or(BackendError::InvalidInput)?;
        let address: Ipv4Addr = address.parse().map_err(|_| BackendError::InvalidInput)?;
        let length: u8 = length.parse().map_err(|_| BackendError::InvalidInput)?;
        let parsed =
            kvp_router::Ipv4Prefix::new(address, length).map_err(|_| BackendError::InvalidInput)?;
        if length == 0 || parsed.contains(client) || !prefixes.insert(format!("{address}/{length}"))
        {
            return Err(BackendError::InvalidInput);
        }
    }

    let mut config = Section::default();
    config.values.extend([
        ("version".into(), "2".into()),
        ("mobike".into(), "no".into()),
    ]);
    config.lists.extend([
        ("local_addrs".into(), vec![local_transport.to_string()]),
        ("remote_addrs".into(), vec![peer_transport.to_string()]),
        ("proposals".into(), vec!["aes256-sha256-modp2048".into()]),
        ("pools".into(), vec![ikev2_pool_name(lease.lease_id)?]),
    ]);
    for (side, id, cert) in [
        ("local", lease.server_identity, lease.server_certificate),
        ("remote", lease.peer_identity, lease.peer_certificate),
    ] {
        let mut auth = Section::default();
        auth.values
            .extend([("auth".into(), "pubkey".into()), ("id".into(), id.into())]);
        auth.binary_lists
            .insert("certs".into(), vec![cert.to_vec()]);
        config.sections.insert(side.into(), auth);
    }
    let mut child = Section::default();
    child.values.extend([
        ("mode".into(), "tunnel".into()),
        ("start_action".into(), "none".into()),
    ]);
    child.lists.extend([
        ("local_ts".into(), prefixes.into_iter().collect()),
        ("remote_ts".into(), vec![format!("{client}/32")]),
        ("esp_proposals".into(), vec!["aes256-sha256".into()]),
    ]);
    let mut children = Section::default();
    children.sections.insert("access".into(), child);
    config.sections.insert("children".into(), children);
    Ok(config)
}

fn certified_l2tp_configuration(lease: &Ikev2LeaseProfile<'_>) -> Result<Section, BackendError> {
    // Apply the same identity, certificate, endpoint and lease validation as IKEv2.
    let mut config = certified_ikev2_configuration(lease)?;
    config.values.insert("version".into(), "1".into());
    config.values.remove("mobike");
    config.lists.remove("pools");
    let child = config
        .sections
        .get_mut("children")
        .unwrap()
        .sections
        .get_mut("access")
        .unwrap();
    child.values.insert("mode".into(), "transport".into());
    // Numeric UDP avoids relying on an OS protocol-name database during VICI load.
    child.lists.insert(
        "local_ts".into(),
        vec![format!("{}/32[17/1701]", lease.server_endpoint)],
    );
    child.lists.insert(
        "remote_ts".into(),
        vec![format!("{}/32[17/1701]", lease.peer_endpoint)],
    );
    Ok(config)
}

fn match_ikev2_association(
    lease: &Ikev2LeaseProfile<'_>,
    expected: &Section,
    ike: &Section,
) -> Result<Ikev2LeaseAssociation, BackendError> {
    match_lease_association(lease, expected, ike, false)
}

fn has_installed_child(ike: &Section) -> bool {
    ike.sections.get("child-sas").is_some_and(|children| {
        children.sections.values().any(|child| {
            child
                .values
                .get("state")
                .is_some_and(|state| state == "INSTALLED")
        })
    })
}

fn is_responder(ike: &Section) -> bool {
    // strongSwan 6 vici_query.c emits initiator=yes only for the initiator.
    // In the native responder form require both complete, nonzero IKE SPIs.
    // Explicit "no" is retained for adapters that report the flag on both sides.
    if ike.sections.contains_key("initiator") || ike.lists.contains_key("initiator") {
        return false;
    }
    match ike.values.get("initiator").map(String::as_str) {
        Some("no") => true,
        Some(_) => false,
        None => ["initiator-spi", "responder-spi"].iter().all(|&key| {
            !ike.sections.contains_key(key)
                && !ike.lists.contains_key(key)
                && ike.values.get(key).is_some_and(|value| {
                    value.len() == 16
                        && value.bytes().all(|b| b.is_ascii_hexdigit())
                        && value != "0000000000000000"
                })
        }),
    }
}

fn match_lease_association(
    lease: &Ikev2LeaseProfile<'_>,
    expected: &Section,
    ike: &Section,
    l2tp: bool,
) -> Result<Ikev2LeaseAssociation, BackendError> {
    if required(ike, "version")? != if l2tp { "1" } else { "2" }
        || required(ike, "local-host")? != lease.server_endpoint.to_string()
        || required(ike, "remote-host")? != lease.peer_endpoint.to_string()
        || required(ike, "local-id")?
            != lease
                .server_identity
                .strip_prefix('@')
                .unwrap_or(lease.server_identity)
        || required(ike, "remote-id")?
            != lease
                .peer_identity
                .strip_prefix('@')
                .unwrap_or(lease.peer_identity)
        || !is_responder(ike)
        || (!l2tp
            && ike.lists.get("remote-vips").map(Vec::as_slice)
                != Some(&[lease.client_address.to_string()]))
    {
        return Err(BackendError::Protocol);
    }
    let children = &ike
        .sections
        .get("child-sas")
        .ok_or(BackendError::Protocol)?
        .sections;
    let mut installed = children
        .values()
        .filter(|c| c.values.get("state").is_some_and(|s| s == "INSTALLED"));
    let child = installed.next().ok_or(BackendError::Protocol)?;
    if installed.next().is_some()
        || required(child, "name")? != "access"
        || !required(child, "mode")?.eq_ignore_ascii_case(if l2tp { "transport" } else { "tunnel" })
        || !required(child, "protocol")?.eq_ignore_ascii_case("ESP")
    {
        return Err(BackendError::Protocol);
    }
    let expected_child = &expected.sections["children"].sections["access"];
    for key in ["local-ts", "remote-ts"] {
        let actual = child.lists.get(key).ok_or(BackendError::Protocol)?;
        let expected = &expected_child.lists[&key.replace('-', "_")];
        if actual.len() != expected.len()
            || if l2tp {
                actual.len() != 1
                    || !exact_l2tp_selector(
                        &actual[0],
                        if key == "local-ts" {
                            lease.server_endpoint
                        } else {
                            lease.peer_endpoint
                        },
                    )
            } else {
                actual.iter().collect::<BTreeSet<_>>() != expected.iter().collect()
            }
        {
            return Err(BackendError::Protocol);
        }
    }
    let ike_id = number(ike, "uniqueid")?;
    let request_id = number(child, "reqid")?;
    if ike_id == 0 || request_id == 0 {
        return Err(BackendError::Protocol);
    }
    Ok(Ikev2LeaseAssociation {
        ike_id,
        request_id,
        assigned_address: lease.client_address,
        bytes_in: number(child, "bytes-in")?,
        bytes_out: number(child, "bytes-out")?,
        inbound_spi: spi(child, "spi-in")?,
        outbound_spi: spi(child, "spi-out")?,
    })
}

fn spi(child: &Section, key: &str) -> Result<u32, BackendError> {
    let s = required(child, key)?;
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BackendError::Protocol);
    }
    let n = u32::from_str_radix(s, 16).map_err(|_| BackendError::Protocol)?;
    if n == 0 {
        return Err(BackendError::Protocol);
    }
    Ok(n)
}

fn exact_l2tp_selector(selector: &str, endpoint: Ipv4Addr) -> bool {
    let Some((host, suffix)) = selector.split_once('[') else {
        return false;
    };
    let Some(pair) = suffix.strip_suffix(']') else {
        return false;
    };
    let Some((proto, port)) = pair.split_once('/') else {
        return false;
    };
    let host = host.strip_suffix("/32").unwrap_or(host);
    host.parse::<Ipv4Addr>().ok() == Some(endpoint)
        && matches!(proto, "udp" | "17")
        && matches!(port, "1701" | "l2f" | "l2tp")
}

fn verify_reserved_pool(
    response: &Section,
    name: &str,
    address: Ipv4Addr,
) -> Result<(), BackendError> {
    if response.sections.len() != 1 {
        return Err(BackendError::Protocol);
    }
    let pool = response.sections.get(name).ok_or(BackendError::Protocol)?;
    let base = required(pool, "base")?
        .parse::<Ipv4Addr>()
        .map_err(|_| BackendError::Protocol)?;
    if base != address
        || number::<u64>(pool, "size")? != 1
        || number::<u64>(pool, "online")? != 0
        || number::<u64>(pool, "offline")? != 0
    {
        return Err(BackendError::Protocol);
    }
    Ok(())
}

fn loopback_profile(name: &str, ikev2: Option<(&str, Ipv4Addr)>) -> Section {
    let mut child = Section::default();
    let l2tp = ikev2.is_none();
    let mode = if l2tp { "transport" } else { "tunnel" };
    child.values.extend([
        ("mode".into(), mode.into()),
        ("start_action".into(), "none".into()),
    ]);
    child
        .lists
        .insert("esp_proposals".into(), vec!["aes256-sha256".into()]);
    for (key, address) in [("local_ts", "127.0.0.1"), ("remote_ts", "127.0.0.2")] {
        let selector = if l2tp {
            format!("{address}/32[udp/1701]")
        } else if let ("remote_ts", Some((_, client))) = (key, ikev2) {
            format!("{client}/32")
        } else {
            format!("{address}/32")
        };
        child.lists.insert(key.into(), vec![selector]);
    }

    let mut profile = Section::default();
    profile
        .values
        .insert("version".into(), if l2tp { "1" } else { "2" }.into());
    for (key, values) in [
        ("local_addrs", vec!["127.0.0.1".into()]),
        ("remote_addrs", vec!["127.0.0.2".into()]),
        ("proposals", vec!["aes256-sha256-modp2048".into()]),
    ] {
        profile.lists.insert(key.into(), values);
    }
    for side in ["local", "remote"] {
        let mut auth = Section::default();
        auth.values.extend([
            ("auth".into(), "pubkey".into()),
            ("id".into(), format!("{side}.{name}.invalid")),
        ]);
        profile.sections.insert(side.into(), auth);
    }
    if let Some((pool, _)) = ikev2 {
        profile.lists.insert("pools".into(), vec![pool.into()]);
    }
    let mut children = Section::default();
    children.sections.insert("protected".into(), child);
    profile.sections.insert("children".into(), children);
    profile
}
fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], BackendError> {
    if input.len() < n {
        return Err(BackendError::Protocol);
    }
    let (a, b) = input.split_at(n);
    *input = b;
    Ok(a)
}
fn short(input: &mut &[u8]) -> Result<String, BackendError> {
    let n = take(input, 1)?[0] as usize;
    String::from_utf8(take(input, n)?.to_vec()).map_err(|_| BackendError::Protocol)
}
fn value(input: &mut &[u8]) -> Result<String, BackendError> {
    let n = take(input, 2)?;
    let n = u16::from_be_bytes([n[0], n[1]]) as usize;
    String::from_utf8(take(input, n)?.to_vec()).map_err(|_| BackendError::Protocol)
}
fn parse_section(input: &mut &[u8], depth: usize, nested: bool) -> Result<Section, BackendError> {
    if depth > 16 {
        return Err(BackendError::LimitExceeded);
    }
    let mut s = Section::default();
    while !input.is_empty() {
        match take(input, 1)?[0] {
            1 => {
                let k = short(input)?;
                let v = parse_section(input, depth + 1, true)?;
                if s.sections.insert(k, v).is_some() {
                    return Err(BackendError::Protocol);
                }
            }
            2 if nested => return Ok(s),
            3 => {
                let k = short(input)?;
                let v = value(input)?;
                if s.values.insert(k, v).is_some() {
                    return Err(BackendError::Protocol);
                }
            }
            4 => {
                let name = short(input)?;
                let mut items = Vec::new();
                loop {
                    match take(input, 1)?[0] {
                        5 => items.push(value(input)?),
                        6 => break,
                        _ => return Err(BackendError::Protocol),
                    }
                }
                if s.lists.insert(name, items).is_some() {
                    return Err(BackendError::Protocol);
                }
            }
            _ => return Err(BackendError::Protocol),
        }
    }
    if nested {
        Err(BackendError::Protocol)
    } else {
        Ok(s)
    }
}
fn parse(input: &[u8]) -> Result<Section, BackendError> {
    parse_section(&mut &input[..], 0, false)
}
fn required<'a>(s: &'a Section, k: &str) -> Result<&'a str, BackendError> {
    s.values
        .get(k)
        .map(String::as_str)
        .ok_or(BackendError::Protocol)
}
fn number<T: std::str::FromStr>(s: &Section, k: &str) -> Result<T, BackendError> {
    required(s, k)?.parse().map_err(|_| BackendError::Protocol)
}
fn associations(s: Section) -> Result<Vec<Association>, BackendError> {
    let mut result = Vec::new();
    for (connection_name, ike) in s.sections {
        let state = required(&ike, "state")?;
        let ike_up = match state {
            "ESTABLISHED" | "REKEYING" => true,
            "CREATED" | "CONNECTING" | "DELETING" | "DESTROYING" | "PASSIVE" => false,
            _ => return Err(BackendError::Protocol),
        };
        let uptime_seconds = ike
            .values
            .get("established")
            .map(|v| v.parse().map_err(|_| BackendError::Protocol))
            .transpose()?;
        let mut children = Vec::new();
        if let Some(group) = ike.sections.get("child-sas") {
            for child in group.sections.values() {
                let installed = match required(child, "state")? {
                    "INSTALLED" | "REKEYING" | "REKEYED" => true,
                    "CREATED" | "ROUTED" | "INSTALLING" | "UPDATING" | "DELETING"
                    | "DESTROYING" | "RETRYING" => false,
                    _ => return Err(BackendError::Protocol),
                };
                children.push(ChildAssociation {
                    name: required(child, "name")?.to_owned(),
                    installed,
                    reqid: number(child, "reqid")?,
                    bytes_in: number(child, "bytes-in")?,
                    bytes_out: number(child, "bytes-out")?,
                });
            }
        }
        result.push(Association {
            connection_name,
            ike_up,
            uptime_seconds,
            children,
        });
    }
    Ok(result)
}

#[allow(dead_code)]
struct SiteStatisticsCandidate {
    version: u8,
    ike_unique_id: u64,
    child_unique_id: u64,
    inbound_spi: u32,
    outbound_spi: u32,
    association: Association,
}

// Component-only candidate: the caller must independently prove that the
// VICI socket belongs to the expected daemon generation before exposing it.
// This function does not establish that ownership and is not wired to a CLI.
#[allow(dead_code)]
fn match_site_statistics(
    site: &WindowsSiteProfile,
    packet: Section,
) -> Result<SiteStatisticsCandidate, BackendError> {
    if packet.sections.len() != 1 || !packet.values.is_empty() || !packet.lists.is_empty() {
        return Err(BackendError::Protocol);
    }
    let ike = packet
        .sections
        .get(&site.connection)
        .ok_or(BackendError::Protocol)?;
    fn unique_id(section: &Section) -> Result<u64, BackendError> {
        let value = required(section, "uniqueid")?;
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BackendError::Protocol);
        }
        let id = value.parse::<u64>().map_err(|_| BackendError::Protocol)?;
        if id == 0 {
            return Err(BackendError::Protocol);
        }
        Ok(id)
    }
    let ike_unique_id = unique_id(ike)?;
    if required(ike, "state")? != "ESTABLISHED"
        || required(ike, "version")? != required(&site.configuration, "version")?
        || number::<u64>(ike, "established").is_err()
    {
        return Err(BackendError::Protocol);
    }
    let children = &ike
        .sections
        .get("child-sas")
        .ok_or(BackendError::Protocol)?
        .sections;
    if children.len() != 1 {
        return Err(BackendError::Protocol);
    }
    let child = children.values().next().ok_or(BackendError::Protocol)?;
    let child_unique_id = unique_id(child)?;
    let inbound_spi = spi(child, "spi-in")?;
    let outbound_spi = spi(child, "spi-out")?;
    let configured = site
        .configuration
        .sections
        .get("children")
        .and_then(|s| s.sections.get(&site.child))
        .ok_or(BackendError::Protocol)?;
    if required(child, "name")? != site.child
        || required(child, "state")? != "INSTALLED"
        || !required(child, "mode")?.eq_ignore_ascii_case("tunnel")
        || !required(child, "protocol")?.eq_ignore_ascii_case("esp")
        || number::<u32>(child, "reqid")? == 0
        || number::<u32>(child, "reqid")? != number::<u32>(configured, "reqid")?
    {
        return Err(BackendError::Protocol);
    }
    for (observed, expected) in [("local-ts", "local_ts"), ("remote-ts", "remote_ts")] {
        let actual = child.lists.get(observed).ok_or(BackendError::Protocol)?;
        let wanted = configured
            .lists
            .get(expected)
            .ok_or(BackendError::Protocol)?;
        if actual.len() != 1 || wanted.len() != 1 || actual != wanted {
            return Err(BackendError::Protocol);
        }
    }
    let mut result = associations(packet)?;
    if result.len() != 1 || result[0].children.len() != 1 {
        return Err(BackendError::Protocol);
    }
    Ok(SiteStatisticsCandidate {
        version: 1,
        ike_unique_id,
        child_unique_id,
        inbound_spi,
        outbound_spi,
        association: result.remove(0),
    })
}

#[cfg(any(unix, windows))]
mod vici {
    use super::*;
    use std::io::{Read, Write};

    #[cfg(unix)]
    type LocalStream = std::os::unix::net::UnixStream;
    #[cfg(windows)]
    type LocalStream = socket2::Socket;

    #[cfg(unix)]
    fn connect_local(path: &Path, timeout: Duration) -> Result<LocalStream, BackendError> {
        if !path.is_absolute() || path == Path::new("/") {
            return Err(BackendError::InvalidInput);
        }
        let path = path.to_owned();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let _ = tx.send(LocalStream::connect(path));
        });
        Ok(rx
            .recv_timeout(timeout)
            .map_err(|_| BackendError::Timeout)??)
    }

    #[cfg(windows)]
    fn connect_local(path: &Path, timeout: Duration) -> Result<LocalStream, BackendError> {
        use socket2::{Domain, SockAddr, Type};
        use std::path::{Component, Prefix};

        let mut components = path.components();
        // AF_UNIX on Windows takes a local, UTF-8 filesystem path. Reject
        // device and UNC prefixes before the operating system can resolve them.
        if !matches!(components.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || components.next() != Some(Component::RootDir)
            || !components.all(|part| matches!(part, Component::Normal(_)))
            || path.file_name().is_none()
        {
            return Err(BackendError::InvalidInput);
        }
        let addr = SockAddr::unix(path).map_err(|_| BackendError::InvalidInput)?;
        let stream = LocalStream::new(Domain::UNIX, Type::STREAM, None)?;
        stream.connect_timeout(&addr, timeout)?;
        Ok(stream)
    }

    struct Client {
        stream: LocalStream,
        deadline: Instant,
        total: usize,
    }
    impl Client {
        fn connect(uri: &str) -> Result<Self, BackendError> {
            let path = uri
                .strip_prefix("unix://")
                .filter(|p| !p.is_empty() && !p.contains('\0'))
                .ok_or(BackendError::InvalidInput)?;
            let deadline = Instant::now() + TIMEOUT;
            let stream = connect_local(Path::new(path), TIMEOUT)?;
            Ok(Self {
                stream,
                deadline,
                total: 0,
            })
        }
        fn timeout(&self) -> Result<Duration, BackendError> {
            let d = self.deadline.saturating_duration_since(Instant::now());
            if d.is_zero() {
                Err(BackendError::Timeout)
            } else {
                Ok(d)
            }
        }
        fn read_exact(&mut self, b: &mut [u8]) -> Result<(), BackendError> {
            let mut offset = 0;
            while offset < b.len() {
                self.stream.set_read_timeout(Some(self.timeout()?))?;
                let n = self.stream.read(&mut b[offset..])?;
                if n == 0 {
                    return Err(BackendError::Protocol);
                }
                offset += n;
            }
            Ok(())
        }
        fn send(&mut self, data: &[u8]) -> Result<(), BackendError> {
            if data.is_empty() || data.len() > LIMIT {
                return Err(BackendError::LimitExceeded);
            }
            // Write directly from the request so secrets are not copied into a second frame.
            let header = (data.len() as u32).to_be_bytes();
            for part in [&header[..], data] {
                let mut offset = 0;
                while offset < part.len() {
                    self.stream.set_write_timeout(Some(self.timeout()?))?;
                    let n = self.stream.write(&part[offset..])?;
                    if n == 0 {
                        return Err(BackendError::Protocol);
                    }
                    offset += n;
                }
            }
            Ok(())
        }
        fn recv(&mut self) -> Result<Vec<u8>, BackendError> {
            let mut n = [0; 4];
            self.read_exact(&mut n)?;
            let n = u32::from_be_bytes(n) as usize;
            self.total = self
                .total
                .checked_add(n)
                .ok_or(BackendError::LimitExceeded)?;
            if n == 0 || n > LIMIT || self.total > LIMIT {
                return Err(BackendError::LimitExceeded);
            }
            let mut b = vec![0; n];
            self.read_exact(&mut b)?;
            Ok(b)
        }
    }
    fn named(kind: u8, name: &str) -> Vec<u8> {
        let mut v = vec![kind, name.len() as u8];
        v.extend_from_slice(name.as_bytes());
        v
    }
    // Allocated once, before any secret is appended, and wiped on every exit path.
    struct SensitiveRequest(Vec<u8>);
    impl Drop for SensitiveRequest {
        fn drop(&mut self) {
            for byte in &mut self.0 {
                // Volatile stores plus a compiler fence prevent dead-store removal.
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
    fn checked_size(
        command: &str,
        fields: &[(&str, &[u8])],
        owners: &[&str],
    ) -> Result<usize, BackendError> {
        let mut size = 2 + command.len();
        for (name, value) in fields {
            if name.len() > u8::MAX as usize || value.len() > u16::MAX as usize {
                return Err(BackendError::LimitExceeded);
            }
            size += 1 + 1 + name.len() + 2 + value.len();
        }
        if !owners.is_empty() {
            size += 1 + 1 + 6 + 1;
            for owner in owners {
                if owner.len() > u16::MAX as usize {
                    return Err(BackendError::LimitExceeded);
                }
                size += 1 + 2 + owner.len();
            }
        }
        if size > LIMIT {
            return Err(BackendError::LimitExceeded);
        }
        Ok(size)
    }
    fn binary_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
        out.push(3);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }

    fn encode_list<'a>(
        out: &mut Vec<u8>,
        key: &str,
        values: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<(), BackendError> {
        if !name_ok(key) {
            return Err(BackendError::InvalidInput);
        }
        out.extend(named(4, key));
        for value in values {
            let length = u16::try_from(value.len()).map_err(|_| BackendError::LimitExceeded)?;
            out.push(5);
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(value);
        }
        out.push(6);
        Ok(())
    }

    fn encode_configuration(
        out: &mut Vec<u8>,
        section: &Section,
        depth: usize,
    ) -> Result<(), BackendError> {
        if depth > 16 {
            return Err(BackendError::LimitExceeded);
        }
        for (key, value) in &section.values {
            if !name_ok(key) || value.len() > u16::MAX as usize {
                return Err(BackendError::InvalidInput);
            }
            binary_field(out, key, value.as_bytes());
        }
        for (key, values) in &section.lists {
            encode_list(out, key, values.iter().map(String::as_bytes))?;
        }
        for (key, values) in &section.binary_lists {
            if section.lists.contains_key(key) {
                return Err(BackendError::InvalidInput);
            }
            encode_list(out, key, values.iter().map(Vec::as_slice))?;
        }
        for (key, nested) in &section.sections {
            if !name_ok(key) {
                return Err(BackendError::InvalidInput);
            }
            out.extend(named(1, key));
            encode_configuration(out, nested, depth + 1)?;
            out.push(2);
        }
        if out.len() > LIMIT {
            return Err(BackendError::LimitExceeded);
        }
        Ok(())
    }

    impl StrongSwan {
        pub(super) fn generation_action(
            &self,
            command: &str,
            fields: &[(&str, String)],
            generation: u64,
        ) -> Result<(), BackendError> {
            let mut client = Client::connect(&self.uri)?;
            let mut request = named(0, command);
            for (key, value) in fields {
                binary_field(&mut request, key, value.as_bytes());
            }
            client.send(&request)?;
            let reply = client.recv()?;
            if reply.first() != Some(&1) {
                return Err(BackendError::Protocol);
            }
            let response = parse(&reply[1..])?;
            match required(&response, "success")? {
                "yes" => (),
                "no" => return Err(BackendError::Rejected),
                _ => return Err(BackendError::Protocol),
            }
            if required(&response, "generation")? != generation.to_string() {
                return Err(BackendError::Protocol);
            }
            Ok(())
        }

        pub(super) fn load_named_configuration(
            &self,
            name: &str,
            configuration: &Section,
        ) -> Result<(), BackendError> {
            self.load_configuration_entry("load-conn", name, configuration)
        }

        pub(super) fn load_single_address_pool(
            &self,
            name: &str,
            address: &str,
        ) -> Result<(), BackendError> {
            let mut section = Section::default();
            section.values.insert("addrs".into(), address.into());
            self.load_configuration_entry("load-pool", name, &section)
        }

        fn load_configuration_entry(
            &self,
            command: &str,
            name: &str,
            configuration: &Section,
        ) -> Result<(), BackendError> {
            if !name_ok(name) {
                return Err(BackendError::InvalidInput);
            }
            let mut request = named(0, command);
            request.extend(named(1, name));
            encode_configuration(&mut request, configuration, 1)?;
            request.push(2);
            let mut client = Client::connect(&self.uri)?;
            client.send(&request)?;
            let reply = client.recv()?;
            if reply.first() != Some(&1) {
                return Err(BackendError::Protocol);
            }
            match required(&parse(&reply[1..])?, "success")? {
                "yes" => Ok(()),
                "no" => Err(BackendError::Rejected),
                _ => Err(BackendError::Protocol),
            }
        }

        pub(super) fn pool_information(&self, name: Option<&str>) -> Result<Section, BackendError> {
            let mut request = named(0, "get-pools");
            if let Some(name) = name {
                binary_field(&mut request, "name", name.as_bytes());
            }
            let mut client = Client::connect(&self.uri)?;
            client.send(&request)?;
            let reply = client.recv()?;
            if reply.first() != Some(&1) {
                return Err(BackendError::Protocol);
            }
            let result = parse(&reply[1..])?;
            if !result.values.is_empty() || !result.lists.is_empty() {
                return Err(BackendError::Protocol);
            }
            Ok(result)
        }

        pub(super) fn load_credential(
            &self,
            command: &str,
            fields: &[(&str, &[u8])],
            owners: &[&str],
        ) -> Result<(), BackendError> {
            let size = checked_size(command, fields, owners)?;
            let mut c = Client::connect(&self.uri)?;
            let mut request = SensitiveRequest(Vec::with_capacity(size));
            request.0.push(0);
            request.0.push(command.len() as u8);
            request.0.extend_from_slice(command.as_bytes());
            for (name, value) in fields {
                binary_field(&mut request.0, name, value);
            }
            if !owners.is_empty() {
                request.0.extend_from_slice(&[4, 6]);
                request.0.extend_from_slice(b"owners");
                for owner in owners {
                    request.0.push(5);
                    request
                        .0
                        .extend_from_slice(&(owner.len() as u16).to_be_bytes());
                    request.0.extend_from_slice(owner.as_bytes());
                }
                request.0.push(6);
            }
            debug_assert_eq!(request.0.len(), size);
            c.send(&request.0)?;
            drop(request);
            let reply = c.recv()?;
            if reply.first() != Some(&1) {
                return Err(BackendError::Protocol);
            }
            let response = parse(&reply[1..])?;
            match required(&response, "success")? {
                "yes" => Ok(()),
                "no" => Err(BackendError::Rejected),
                _ => Err(BackendError::Protocol),
            }
        }
        pub(super) fn get_connections(&self) -> Result<Vec<String>, BackendError> {
            self.get_names("get-conns", "conns")
        }
        pub(super) fn get_shared_ids(&self) -> Result<Vec<String>, BackendError> {
            self.get_names("get-shared", "keys")
        }
        fn get_names(&self, command: &str, field: &str) -> Result<Vec<String>, BackendError> {
            let mut c = Client::connect(&self.uri)?;
            c.send(&named(0, command))?;
            let reply = c.recv()?;
            if reply.first() != Some(&1) {
                return Err(BackendError::Protocol);
            }
            let mut response = parse(&reply[1..])?;
            if !response.values.is_empty()
                || !response.sections.is_empty()
                || response.lists.len() != 1
            {
                return Err(BackendError::Protocol);
            }
            let names = response.lists.remove(field).ok_or(BackendError::Protocol)?;
            let unique: std::collections::BTreeSet<_> = names.iter().collect();
            if unique.len() != names.len() || names.iter().any(|n| n.is_empty()) {
                return Err(BackendError::Protocol);
            }
            Ok(names)
        }
        pub(super) fn action(
            &self,
            command: &str,
            args: &[(&str, &str)],
            matched: bool,
        ) -> Result<(), BackendError> {
            let mut c = Client::connect(&self.uri)?;
            let mut req = named(0, command);
            for (key, val) in args {
                req.push(3);
                req.push(key.len() as u8);
                req.extend_from_slice(key.as_bytes());
                req.extend_from_slice(&(val.len() as u16).to_be_bytes());
                req.extend_from_slice(val.as_bytes());
            }
            c.send(&req)?;
            let reply = c.recv()?;
            if reply.first() != Some(&1) {
                return Err(BackendError::Protocol);
            }
            let s = parse(&reply[1..])?;
            if required(&s, "success")? != "yes" {
                return Err(BackendError::Rejected);
            }
            if matched {
                let matches: u64 = number(&s, "matches")?;
                let terminated: u64 = number(&s, "terminated")?;
                if matches == 0 || terminated != matches {
                    return Err(BackendError::Rejected);
                }
            }
            Ok(())
        }
        pub(super) fn list_vici(&self) -> Result<Vec<Association>, BackendError> {
            let mut all = Vec::new();
            self.visit_vici_sas(None, |section| {
                all.extend(associations(section)?);
                Ok(())
            })?;
            Ok(all)
        }

        pub(super) fn visit_vici_sas(
            &self,
            connection: Option<&str>,
            mut visitor: impl FnMut(Section) -> Result<(), BackendError>,
        ) -> Result<(), BackendError> {
            let mut c = Client::connect(&self.uri)?;
            c.send(&named(3, "list-sa"))?;
            if c.recv()?.as_slice() != [5] {
                return Err(BackendError::Protocol);
            }
            let mut request = named(0, "list-sas");
            if let Some(name) = connection {
                binary_field(&mut request, "ike", name.as_bytes());
            }
            c.send(&request)?;
            loop {
                let packet = c.recv()?;
                match packet[0] {
                    1 => {
                        if !packet[1..].is_empty() {
                            let s = parse(&packet[1..])?;
                            if !s.values.is_empty() || !s.sections.is_empty() || !s.lists.is_empty()
                            {
                                return Err(BackendError::Protocol);
                            }
                        }
                        return Ok(());
                    }
                    7 => {
                        let mut rest = &packet[1..];
                        if short(&mut rest)? != "list-sa" {
                            return Err(BackendError::Protocol);
                        }
                        visitor(parse(rest)?)?;
                    }
                    _ => return Err(BackendError::Protocol),
                }
            }
        }
    }
}
#[cfg(not(any(unix, windows)))]
impl StrongSwan {
    fn generation_action(&self, _: &str, _: &[(&str, String)], _: u64) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    fn load_credential(
        &self,
        _: &str,
        _: &[(&str, &[u8])],
        _: Option<&str>,
    ) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    fn get_connections(&self) -> Result<Vec<String>, BackendError> {
        Err(BackendError::Unsupported)
    }
    fn action(&self, _: &str, _: &[(&str, &str)], _: bool) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
    fn list_vici(&self) -> Result<Vec<Association>, BackendError> {
        Err(BackendError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_statistics_candidate_rejects_ambiguous_or_incomplete_fixtures() {
        let document = br#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
        let site = prepare_windows_site(document, false).unwrap();
        let packet = || {
            let mut child = Section::default();
            for (key, value) in [
                ("name", "kvp-fixture-net-1"),
                ("uniqueid", "11"),
                ("state", "INSTALLED"),
                ("mode", "TUNNEL"),
                ("protocol", "ESP"),
                ("reqid", "100"),
                ("spi-in", "12345678"),
                ("spi-out", "87654321"),
                ("bytes-in", "17"),
                ("bytes-out", "42"),
            ] {
                child.values.insert(key.into(), value.into());
            }
            child
                .lists
                .insert("local-ts".into(), vec!["192.0.2.0/24".into()]);
            child
                .lists
                .insert("remote-ts".into(), vec!["198.51.100.0/24".into()]);
            let mut children = Section::default();
            children.sections.insert("child-1".into(), child);
            let mut ike = Section::default();
            for (key, value) in [
                ("state", "ESTABLISHED"),
                ("version", "1"),
                ("uniqueid", "9"),
                ("established", "45"),
            ] {
                ike.values.insert(key.into(), value.into());
            }
            ike.sections.insert("child-sas".into(), children);
            let mut root = Section::default();
            root.sections.insert("kvp-fixture".into(), ike);
            root
        };
        let observed = match_site_statistics(&site, packet()).unwrap();
        assert_eq!(
            (
                observed.ike_unique_id,
                observed.child_unique_id,
                observed.inbound_spi,
                observed.outbound_spi
            ),
            (9, 11, 0x12345678, 0x87654321)
        );
        assert_eq!(
            (
                observed.association.children[0].bytes_in,
                observed.association.children[0].bytes_out
            ),
            (17, 42)
        );
        for scenario in [
            "foreign",
            "neighbor",
            "ike-rekey",
            "child-rekey",
            "duplicate-child",
            "wrong-reqid",
            "narrower",
            "multiple-selectors",
            "missing-counter",
            "bad-counter",
            "zero-spi",
            "missing-ike-id",
            "zero-ike-id",
            "missing-child-id",
            "zero-child-id",
            "invalid-child-id",
            "overflow-child-id",
        ] {
            let mut p = packet();
            if scenario == "foreign" {
                let ike = p.sections.remove("kvp-fixture").unwrap();
                p.sections.insert("foreign".into(), ike);
            }
            if scenario == "neighbor" {
                p.sections.insert("foreign".into(), Section::default());
            }
            if scenario != "foreign" {
                let ike = p.sections.get_mut("kvp-fixture").unwrap();
                if scenario == "ike-rekey" {
                    ike.values.insert("state".into(), "REKEYING".into());
                }
                if scenario == "missing-ike-id" {
                    ike.values.remove("uniqueid");
                }
                if scenario == "zero-ike-id" {
                    ike.values.insert("uniqueid".into(), "0".into());
                }
                let children = &mut ike.sections.get_mut("child-sas").unwrap().sections;
                if scenario == "duplicate-child" {
                    let mut collision = Section::default();
                    collision.values.insert("uniqueid".into(), "11".into());
                    children.insert("child-2".into(), collision);
                }
                let c = children.get_mut("child-1").unwrap();
                match scenario {
                    "child-rekey" => {
                        c.values.insert("state".into(), "REKEYED".into());
                    }
                    "wrong-reqid" => {
                        c.values.insert("reqid".into(), "101".into());
                    }
                    "narrower" => {
                        c.lists
                            .insert("local-ts".into(), vec!["192.0.2.0/25".into()]);
                    }
                    "multiple-selectors" => {
                        c.lists
                            .get_mut("remote-ts")
                            .unwrap()
                            .push("198.51.100.128/25".into());
                    }
                    "missing-counter" => {
                        c.values.remove("bytes-in");
                    }
                    "bad-counter" => {
                        c.values.insert("bytes-out".into(), "-1".into());
                    }
                    "zero-spi" => {
                        c.values.insert("spi-in".into(), "00000000".into());
                    }
                    "missing-child-id" => {
                        c.values.remove("uniqueid");
                    }
                    "zero-child-id" => {
                        c.values.insert("uniqueid".into(), "0".into());
                    }
                    "invalid-child-id" => {
                        c.values.insert("uniqueid".into(), "+11".into());
                    }
                    "overflow-child-id" => {
                        c.values
                            .insert("uniqueid".into(), "18446744073709551616".into());
                    }
                    _ => (),
                }
            }
            assert!(
                match_site_statistics(&site, p).is_err(),
                "accepted {scenario}"
            );
        }
        assert!(match_site_statistics(&site, Section::default()).is_err());
        let mut duplicate_id = Vec::new();
        section(&mut duplicate_id, "child");
        kv(&mut duplicate_id, "uniqueid", "11");
        kv(&mut duplicate_id, "uniqueid", "11");
        duplicate_id.push(2);
        assert!(parse(&duplicate_id).is_err());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn site_statistics_candidate_targeted_vici_events_are_bounded_and_unambiguous() {
        use std::io::{Read, Write};
        for count in [0, 1, 2, 3] {
            let path = std::env::temp_dir().join(format!(
                "kvp-stats-{}-{}-{}.sock",
                std::process::id(),
                count,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            #[cfg(unix)]
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            #[cfg(windows)]
            let listener = {
                use socket2::{Domain, SockAddr, Socket, Type};
                let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
                s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
                s.listen(1).unwrap();
                s
            };
            let worker = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                fn receive(stream: &mut impl Read) -> Vec<u8> {
                    let mut len = [0u8; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut b = vec![0; u32::from_be_bytes(len) as usize];
                    stream.read_exact(&mut b).unwrap();
                    b
                }
                fn send(stream: &mut impl Write, b: &[u8]) {
                    stream.write_all(&(b.len() as u32).to_be_bytes()).unwrap();
                    stream.write_all(b).unwrap();
                }
                assert_eq!(receive(&mut stream), b"\x03\x07list-sa");
                send(&mut stream, &[5]);
                assert_eq!(
                    receive(&mut stream),
                    test_request("list-sas", &[("ike", b"kvp-fixture")], None)
                );
                for _ in 0..if count == 3 { 0 } else { count } {
                    let mut b = b"\x07\x07list-sa".to_vec();
                    section(&mut b, "kvp-fixture");
                    for (k, v) in [
                        ("state", "ESTABLISHED"),
                        ("version", "1"),
                        ("uniqueid", "9"),
                        ("established", "45"),
                    ] {
                        kv(&mut b, k, v);
                    }
                    section(&mut b, "child-sas");
                    section(&mut b, "child-1");
                    for (k, v) in [
                        ("name", "kvp-fixture-net-1"),
                        ("uniqueid", "11"),
                        ("state", "INSTALLED"),
                        ("mode", "TUNNEL"),
                        ("protocol", "ESP"),
                        ("reqid", "100"),
                        ("spi-in", "12345678"),
                        ("spi-out", "87654321"),
                        ("bytes-in", "17"),
                        ("bytes-out", "42"),
                    ] {
                        kv(&mut b, k, v);
                    }
                    for (name, value) in [
                        ("local-ts", "192.0.2.0/24"),
                        ("remote-ts", "198.51.100.0/24"),
                    ] {
                        b.push(4);
                        b.push(name.len() as u8);
                        b.extend_from_slice(name.as_bytes());
                        b.push(5);
                        b.extend_from_slice(&(value.len() as u16).to_be_bytes());
                        b.extend_from_slice(value.as_bytes());
                        b.push(6);
                    }
                    b.extend_from_slice(&[2, 2, 2]);
                    send(&mut stream, &b);
                }
                if count < 2 {
                    send(&mut stream, &[1]);
                }
                if count == 3 {
                    send(&mut stream, b"\x07\x07list-sa\x01\x05bad");
                }
            });
            let document = br#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
            let site = prepare_windows_site(document, false).unwrap();
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
            };
            let result = backend.observe_site_candidate(&site);
            match count {
                0 => assert!(result.unwrap().is_none()),
                1 => {
                    let candidate = result.unwrap().unwrap();
                    assert_eq!(candidate.version, 1);
                    assert_eq!(
                        (
                            candidate.ike_unique_id,
                            candidate.child_unique_id,
                            candidate.inbound_spi,
                            candidate.outbound_spi
                        ),
                        (9, 11, 0x12345678, 0x87654321)
                    );
                    assert_eq!(candidate.association.children[0].bytes_in, 17);
                }
                _ => assert!(result.is_err()),
            }
            worker.join().unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
    fn kv(b: &mut Vec<u8>, k: &str, v: &str) {
        b.push(3);
        b.push(k.len() as u8);
        b.extend_from_slice(k.as_bytes());
        b.extend_from_slice(&(v.len() as u16).to_be_bytes());
        b.extend_from_slice(v.as_bytes());
    }
    fn section(b: &mut Vec<u8>, n: &str) {
        b.push(1);
        b.push(n.len() as u8);
        b.extend_from_slice(n.as_bytes());
    }
    #[test]
    fn vici_sa_values_are_exact() {
        let mut b = vec![];
        section(&mut b, "alpha");
        kv(&mut b, "state", "ESTABLISHED");
        kv(&mut b, "established", "45");
        section(&mut b, "child-sas");
        section(&mut b, "alpha-1");
        for (k, v) in [
            ("name", "child"),
            ("state", "INSTALLED"),
            ("reqid", "12"),
            ("bytes-in", "31"),
            ("bytes-out", "42"),
        ] {
            kv(&mut b, k, v);
        }
        b.extend_from_slice(&[2, 2, 2]);
        let r = associations(parse(&b).unwrap()).unwrap();
        assert_eq!(r[0].uptime_seconds, Some(45));
        assert!(r[0].ike_up && r[0].children[0].installed);
        assert_eq!(
            (
                r[0].children[0].reqid,
                r[0].children[0].bytes_in,
                r[0].children[0].bytes_out
            ),
            (12, 31, 42)
        );
    }
    #[test]
    fn access_probe_profiles_are_loopback_only_and_keep_l2tp_in_transport_mode() {
        let name = "kvp-access-probe-00112233445566778899aabbccddeeff-l2tp";
        for l2tp in [false, true] {
            let test_address = Ipv4Addr::new(198, 18, 99, 7);
            let profile = loopback_profile(name, (!l2tp).then_some(("pool", test_address)));
            assert_eq!(profile.lists["local_addrs"], ["127.0.0.1"]);
            assert_eq!(profile.lists["remote_addrs"], ["127.0.0.2"]);
            assert_eq!(profile.values["version"], if l2tp { "1" } else { "2" });
            assert_eq!(profile.sections["remote"].values["auth"], "pubkey");
            let child = &profile.sections["children"].sections["protected"];
            assert_eq!(child.values["start_action"], "none");
            assert_eq!(
                child.values["mode"],
                if l2tp { "transport" } else { "tunnel" }
            );
            if l2tp {
                assert_eq!(child.lists["local_ts"], ["127.0.0.1/32[udp/1701]"]);
                assert_eq!(child.lists["remote_ts"], ["127.0.0.2/32[udp/1701]"]);
            } else {
                assert_eq!(profile.lists["pools"], ["pool"]);
                assert_eq!(child.lists["remote_ts"], ["198.18.99.7/32"]);
            }
        }
    }
    #[test]
    fn ikev2_reservation_requires_one_unused_address_and_exact_lease_name() {
        let address = Ipv4Addr::new(198, 18, 99, 7);
        let name = ikev2_pool_name("00112233445566778899AABBCCDDEEFF").unwrap();
        assert!(ikev2_pool_name("site-to-site").is_err());
        let mut pool = Section::default();
        pool.values.extend([
            ("base".into(), address.to_string()),
            ("size".into(), "1".into()),
            ("online".into(), "0".into()),
            ("offline".into(), "0".into()),
        ]);
        let mut response = Section::default();
        response.sections.insert(name.clone(), pool);
        assert!(verify_reserved_pool(&response, &name, address).is_ok());
        assert!(verify_reserved_pool(&response, "other", address).is_err());
        assert!(verify_reserved_pool(&response, &name, Ipv4Addr::new(198, 18, 99, 8)).is_err());
        response
            .sections
            .get_mut(&name)
            .unwrap()
            .values
            .insert("online".into(), "1".into());
        assert!(verify_reserved_pool(&response, &name, address).is_err());
    }

    #[test]
    fn ikev2_lease_keeps_exact_certificates_endpoints_and_selectors() {
        let mut server = [0u8; 48];
        let mut peer = [1u8; 48];
        server[0] = 0x30;
        peer[0] = 0x30;
        let server_pin = kvp_policy::fingerprint(&server);
        let peer_pin = kvp_policy::fingerprint(&peer);
        let prefixes = ["10.20.0.0/24".into()];
        let mut lease = Ikev2LeaseProfile {
            lease_id: "00112233445566778899aabbccddeeff",
            server_endpoint: "192.168.20.1".parse().unwrap(),
            peer_endpoint: "192.168.20.2".parse().unwrap(),
            client_address: "10.80.0.9".parse().unwrap(),
            server_identity: "server.example",
            peer_identity: "peer.example",
            server_certificate: &server,
            peer_certificate: &peer,
            server_certificate_sha256: &server_pin,
            peer_certificate_sha256: &peer_pin,
            protected_prefixes: &prefixes,
        };
        let cfg = certified_ikev2_configuration(&lease).unwrap();
        assert_eq!(cfg.lists["local_addrs"], ["192.168.20.1"]);
        assert_eq!(cfg.lists["remote_addrs"], ["192.168.20.2"]);
        assert_eq!(cfg.sections["remote"].binary_lists["certs"], [peer]);
        let child = &cfg.sections["children"].sections["access"];
        assert_eq!(child.lists["local_ts"], ["10.20.0.0/24"]);
        assert_eq!(child.lists["remote_ts"], ["10.80.0.9/32"]);
        let mut observed_child = Section::default();
        observed_child.values.extend([
            ("state".into(), "INSTALLED".into()),
            ("name".into(), "access".into()),
            ("mode".into(), "TUNNEL".into()),
            ("reqid".into(), "93".into()),
            ("bytes-in".into(), "128".into()),
            ("bytes-out".into(), "256".into()),
            ("protocol".into(), "ESP".into()),
            ("spi-in".into(), "0102ABCD".into()),
            ("spi-out".into(), "89abcdef".into()),
        ]);
        observed_child.lists.extend([
            ("local-ts".into(), vec!["10.20.0.0/24".into()]),
            ("remote-ts".into(), vec!["10.80.0.9/32".into()]),
        ]);
        let mut ike = Section::default();
        ike.values.extend([
            ("version".into(), "2".into()),
            ("uniqueid".into(), "11".into()),
            ("local-host".into(), "192.168.20.1".into()),
            ("remote-host".into(), "192.168.20.2".into()),
            ("local-id".into(), "server.example".into()),
            ("remote-id".into(), "peer.example".into()),
            ("initiator".into(), "no".into()),
        ]);
        ike.lists
            .insert("remote-vips".into(), vec!["10.80.0.9".into()]);
        let mut observed_children = Section::default();
        observed_children
            .sections
            .insert("access-1".into(), observed_child);
        ike.sections.insert("child-sas".into(), observed_children);
        // strongSwan 6 sends the initiator flag only on the initiating peer.
        assert!(match_ikev2_association(&lease, &cfg, &ike).is_ok());
        ike.values.remove("initiator");
        assert!(match_ikev2_association(&lease, &cfg, &ike).is_err());
        ike.values
            .insert("initiator-spi".into(), "0000000000000001".into());
        for malformed in ["", "0000000000000000", "0123456789abcdef0", "invalid"] {
            ike.values.insert("responder-spi".into(), malformed.into());
            assert!(match_ikev2_association(&lease, &cfg, &ike).is_err());
        }
        ike.values
            .insert("responder-spi".into(), "0011223344556677".into());
        for initiator in ["yes", "true", "", "unexpected"] {
            ike.values.insert("initiator".into(), initiator.into());
            assert!(match_ikev2_association(&lease, &cfg, &ike).is_err());
        }
        ike.values.remove("initiator");
        ike.lists.insert("initiator".into(), vec!["no".into()]);
        assert!(match_ikev2_association(&lease, &cfg, &ike).is_err());
        ike.lists.remove("initiator");
        let association = match_ikev2_association(&lease, &cfg, &ike).unwrap();
        assert_eq!(
            (
                association.ike_id,
                association.request_id,
                association.bytes_in,
                association.bytes_out
            ),
            (11, 93, 128, 256)
        );
        assert_eq!(
            (association.inbound_spi, association.outbound_spi),
            (0x0102abcd, 0x89abcdef)
        );
        let l2tp = certified_l2tp_configuration(&lease).unwrap();
        assert_eq!(l2tp.values["version"], "1");
        assert!(!l2tp.lists.contains_key("pools"));
        let l2tp_child = &l2tp.sections["children"].sections["access"];
        assert_eq!(l2tp_child.values["mode"], "transport");
        assert_eq!(l2tp_child.values["start_action"], "none");
        assert_eq!(l2tp_child.lists["local_ts"], ["192.168.20.1/32[17/1701]"]);
        assert_eq!(l2tp_child.lists["remote_ts"], ["192.168.20.2/32[17/1701]"]);
        ike.values.insert("version".into(), "1".into());
        let child = ike
            .sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap();
        child.values.insert("mode".into(), "TRANSPORT".into());
        child
            .lists
            .insert("local-ts".into(), vec!["192.168.20.1/32[udp/l2f]".into()]);
        child
            .lists
            .insert("remote-ts".into(), vec!["192.168.20.2/32[udp/1701]".into()]);
        assert_eq!(
            match_lease_association(&lease, &l2tp, &ike, true)
                .unwrap()
                .inbound_spi,
            0x0102abcd
        );
        ike.values
            .insert("remote-id".into(), "other.example".into());
        assert!(match_lease_association(&lease, &l2tp, &ike, true).is_err());
        ike.values.insert("remote-id".into(), "peer.example".into());
        ike.sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap()
            .values
            .insert("protocol".into(), "AH".into());
        assert!(match_lease_association(&lease, &l2tp, &ike, true).is_err());
        ike.sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap()
            .values
            .insert("protocol".into(), "ESP".into());
        for invalid in [
            "192.168.20.2/32[udp/1702]",
            "192.168.20.2/24[udp/1701]",
            "192.168.20.2/32[tcp/1701]",
            "0.0.0.0/0[udp/1701]",
        ] {
            ike.sections
                .get_mut("child-sas")
                .unwrap()
                .sections
                .get_mut("access-1")
                .unwrap()
                .lists
                .insert("remote-ts".into(), vec![invalid.into()]);
            assert!(match_lease_association(&lease, &l2tp, &ike, true).is_err());
        }
        let child = ike
            .sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap();
        child
            .lists
            .insert("remote-ts".into(), vec!["192.168.20.2/32[udp/1701]".into()]);
        for invalid in ["00000000", "123", "0x01020304", "fffffffff", "zzzzzzzz"] {
            child.values.insert("spi-in".into(), invalid.into());
            assert!(spi(child, "spi-in").is_err());
        }
        child.values.insert("spi-in".into(), "0102abcd".into());
        ike.values.insert("initiator".into(), "yes".into());
        assert!(match_lease_association(&lease, &l2tp, &ike, true).is_err());
        ike.values.insert("initiator".into(), "no".into());
        ike.values.insert("version".into(), "2".into());
        ike.sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap()
            .values
            .insert("mode".into(), "TUNNEL".into());
        ike.sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap()
            .lists
            .insert("local-ts".into(), vec!["10.20.0.0/24".into()]);
        ike.sections
            .get_mut("child-sas")
            .unwrap()
            .sections
            .get_mut("access-1")
            .unwrap()
            .lists
            .insert("remote-ts".into(), vec!["10.80.0.9/32".into()]);
        ike.lists
            .insert("remote-vips".into(), vec!["10.80.0.8".into()]);
        assert!(match_ikev2_association(&lease, &cfg, &ike).is_err());
        lease.peer_certificate_sha256 = &server_pin;
        assert!(certified_ikev2_configuration(&lease).is_err());
        lease.peer_certificate_sha256 = &peer_pin;
        lease.peer_endpoint = "203.0.113.2".parse().unwrap();
        assert!(certified_ikev2_configuration(&lease).is_err());
    }
    #[test]
    fn malformed_and_missing_values_fail_closed() {
        assert!(parse(&[1, 1, b'a']).is_err());
        let mut b = vec![];
        section(&mut b, "x");
        kv(&mut b, "state", "ESTABLISHED");
        section(&mut b, "child-sas");
        section(&mut b, "c");
        kv(&mut b, "state", "INSTALLED");
        b.extend_from_slice(&[2, 2, 2]);
        assert!(associations(parse(&b).unwrap()).is_err());
        assert!(!name_ok("--all"));
        assert!(!name_ok("foo*"));
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn vici_unload_is_targeted_and_rejection_is_reported() {
        let request = test_request("unload-conn", &[("name", b"alpha")], None);
        fake_exchange(request, response_success("no"), |backend| {
            assert!(matches!(
                backend.unload_connection("alpha"),
                Err(BackendError::Rejected)
            ));
        });
    }
    #[cfg(any(unix, windows))]
    fn fake_exchange<F>(expected: Vec<u8>, response: Vec<u8>, f: F)
    where
        F: FnOnce(&StrongSwan),
    {
        use std::{
            io::{Read, Write},
            thread,
        };
        let path = std::env::temp_dir().join(format!(
            "kvp-vici-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        #[cfg(windows)]
        let listener = {
            use socket2::{Domain, SockAddr, Socket, Type};
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            socket.listen(1).unwrap();
            socket
        };
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0; 4];
            stream.read_exact(&mut len).unwrap();
            let mut req = vec![0; u32::from_be_bytes(len) as usize];
            stream.read_exact(&mut req).unwrap();
            assert_eq!(req, expected);
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
        });
        let native_path = path.to_string_lossy();
        #[cfg(windows)]
        let native_path = native_path.replace('\\', "/");
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: format!("unix://{native_path}"),
        };
        f(&backend);
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }
    #[cfg(any(unix, windows))]
    fn test_request(command: &str, fields: &[(&str, &[u8])], owner: Option<&str>) -> Vec<u8> {
        let mut r = vec![0, command.len() as u8];
        r.extend_from_slice(command.as_bytes());
        for (name, value) in fields {
            r.extend_from_slice(&[3, name.len() as u8]);
            r.extend_from_slice(name.as_bytes());
            r.extend_from_slice(&(value.len() as u16).to_be_bytes());
            r.extend_from_slice(value);
        }
        if let Some(owner) = owner {
            r.extend_from_slice(b"\x04\x06owners\x05");
            r.extend_from_slice(&(owner.len() as u16).to_be_bytes());
            r.extend_from_slice(owner.as_bytes());
            r.push(6);
        }
        r
    }
    #[cfg(any(unix, windows))]
    fn response_success(success: &str) -> Vec<u8> {
        let mut r = vec![1];
        kv(&mut r, "success", success);
        r
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn generation_commands_require_success_and_exact_echo() {
        let req = test_request("kvp-disarm-ikev2", &[("generation", b"42")], None);
        for (success, echo, accepted) in [
            ("yes", Some("42"), true),
            ("yes", Some("43"), false),
            ("yes", Some("042"), false),
            ("yes", None, false),
            ("no", Some("42"), false),
        ] {
            let mut reply = response_success(success);
            if let Some(echo) = echo {
                kv(&mut reply, "generation", echo);
            }
            fake_exchange(req.clone(), reply, |backend| {
                assert_eq!(backend.disarm_ikev2_lease(42).is_ok(), accepted);
            });
        }
        let fields = [
            ("generation", "7".to_string()),
            ("duration-ms", "120000".to_string()),
        ];
        let req = test_request(
            "kvp-arm-ikev2",
            &[("generation", b"7"), ("duration-ms", b"120000")],
            None,
        );
        let mut reply = response_success("yes");
        kv(&mut reply, "generation", "8");
        fake_exchange(req, reply, |backend| {
            assert!(matches!(
                backend.generation_action("kvp-arm-ikev2", &fields, 7),
                Err(BackendError::Protocol)
            ));
        });
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn arm_observes_installed_child_before_sending_exact_tuple() {
        use std::io::{Read, Write};
        use std::thread;

        fn recv(stream: &mut impl Read) -> Vec<u8> {
            let mut len = [0; 4];
            stream.read_exact(&mut len).unwrap();
            let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
            stream.read_exact(&mut bytes).unwrap();
            bytes
        }
        fn send(stream: &mut impl Write, bytes: &[u8]) {
            stream
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(bytes).unwrap();
        }
        fn list(bytes: &mut Vec<u8>, name: &str, value: &str) {
            bytes.extend_from_slice(&[4, name.len() as u8]);
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(5);
            bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
            bytes.push(6);
        }
        let path = std::env::temp_dir().join(format!(
            "kvp-arm-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        #[cfg(windows)]
        let listener = {
            use socket2::{Domain, SockAddr, Socket, Type};
            let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            s.listen(2).unwrap();
            s
        };
        let id = "00112233445566778899aabbccddeeff";
        let name = ikev2_access_name(id).unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert_eq!(
                recv(&mut stream),
                vec![3, 7, b'l', b'i', b's', b't', b'-', b's', b'a']
            );
            send(&mut stream, &[5]);
            assert_eq!(
                recv(&mut stream),
                test_request("list-sas", &[("ike", name.as_bytes())], None)
            );
            let mut event = vec![7, 7];
            event.extend_from_slice(b"list-sa");
            section(&mut event, &name);
            for (key, value) in [
                ("state", "ESTABLISHED"),
                ("version", "2"),
                ("uniqueid", "11"),
                ("local-host", "192.168.20.1"),
                ("remote-host", "192.168.20.2"),
                ("local-id", "server.example"),
                ("remote-id", "peer.example"),
                ("initiator", "no"),
            ] {
                kv(&mut event, key, value);
            }
            list(&mut event, "remote-vips", "10.80.0.9");
            section(&mut event, "child-sas");
            section(&mut event, "access-1");
            for (key, value) in [
                ("state", "INSTALLED"),
                ("name", "access"),
                ("mode", "TUNNEL"),
                ("protocol", "ESP"),
                ("reqid", "93"),
                ("bytes-in", "1"),
                ("bytes-out", "2"),
                ("spi-in", "0102abcd"),
                ("spi-out", "89abcdef"),
            ] {
                kv(&mut event, key, value);
            }
            list(&mut event, "local-ts", "10.20.0.0/24");
            list(&mut event, "remote-ts", "10.80.0.9/32");
            event.extend_from_slice(&[2, 2, 2]);
            send(&mut stream, &event);
            send(&mut stream, &[1]);
            drop(stream);
            let (mut stream, _) = listener.accept().unwrap();
            assert_eq!(
                recv(&mut stream),
                test_request(
                    "kvp-arm-ikev2",
                    &[
                        ("generation", b"7"),
                        ("duration-ms", b"120000"),
                        ("client-ipv4", b"173015049"),
                        ("reqid", b"93"),
                        ("spi-in", b"16952269"),
                        ("spi-out", b"2309737967"),
                        ("local-ipv4", b"3232240641"),
                        ("peer-ipv4", b"3232240642")
                    ],
                    None
                )
            );
            let mut reply = response_success("yes");
            kv(&mut reply, "generation", "7");
            send(&mut stream, &reply);
        });
        let server = [0x30u8; 48];
        let mut peer = [0x31u8; 48];
        peer[0] = 0x30;
        let server_pin = kvp_policy::fingerprint(&server);
        let peer_pin = kvp_policy::fingerprint(&peer);
        let prefixes = ["10.20.0.0/24".into()];
        let lease = Ikev2LeaseProfile {
            lease_id: id,
            server_endpoint: "192.168.20.1".parse().unwrap(),
            peer_endpoint: "192.168.20.2".parse().unwrap(),
            client_address: "10.80.0.9".parse().unwrap(),
            server_identity: "server.example",
            peer_identity: "peer.example",
            server_certificate: &server,
            peer_certificate: &peer,
            server_certificate_sha256: &server_pin,
            peer_certificate_sha256: &peer_pin,
            protected_prefixes: &prefixes,
        };
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
        };
        assert!(backend.arm_ikev2_lease(&lease, 7, 120000).is_ok());
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn arm_rejects_when_no_child_is_installed() {
        use std::io::{Read, Write};
        let path = std::env::temp_dir().join(format!(
            "kvp-empty-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        #[cfg(windows)]
        let listener = {
            use socket2::{Domain, SockAddr, Socket, Type};
            let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            s.listen(1).unwrap();
            s
        };
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for reply in [&[5u8][..], &[1u8][..]] {
                let mut len = [0; 4];
                stream.read_exact(&mut len).unwrap();
                let mut request = vec![0; u32::from_be_bytes(len) as usize];
                stream.read_exact(&mut request).unwrap();
                stream
                    .write_all(&(reply.len() as u32).to_be_bytes())
                    .unwrap();
                stream.write_all(reply).unwrap();
            }
        });
        let server = [0x30u8; 48];
        let mut peer = [0x31u8; 48];
        peer[0] = 0x30;
        let server_pin = kvp_policy::fingerprint(&server);
        let peer_pin = kvp_policy::fingerprint(&peer);
        let prefixes = ["10.20.0.0/24".into()];
        let lease = Ikev2LeaseProfile {
            lease_id: "00112233445566778899aabbccddeeff",
            server_endpoint: "192.168.20.1".parse().unwrap(),
            peer_endpoint: "192.168.20.2".parse().unwrap(),
            client_address: "10.80.0.9".parse().unwrap(),
            server_identity: "server.example",
            peer_identity: "peer.example",
            server_certificate: &server,
            peer_certificate: &peer,
            server_certificate_sha256: &server_pin,
            peer_certificate_sha256: &peer_pin,
            protected_prefixes: &prefixes,
        };
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
        };
        assert!(matches!(
            backend.arm_ikev2_lease(&lease, 1, 1),
            Err(BackendError::Rejected)
        ));
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn credential_wire_format_and_daemon_rejection() {
        let key = b"synthetic\0\xff";
        let req = test_request(
            "load-shared",
            &[("id", b"psk-1"), ("type", b"IKE"), ("data", key)],
            Some("peer.example"),
        );
        fake_exchange(req, response_success("yes"), |b| {
            assert!(b.load_shared("psk-1", "peer.example", key).is_ok())
        });
        for (ca, flag) in [(true, &b"CA"[..]), (false, &b"NONE"[..])] {
            let req = test_request(
                "load-cert",
                &[("type", b"X509"), ("flag", flag), ("data", b"fake-der")],
                None,
            );
            fake_exchange(req, response_success("yes"), |b| {
                assert!(b.load_x509(b"fake-der", ca).is_ok())
            });
        }
        let req = test_request("load-key", &[("type", b"any"), ("data", key)], None);
        fake_exchange(req, response_success("no"), |b| {
            assert!(matches!(
                b.load_private_key(key),
                Err(BackendError::Rejected)
            ))
        });
        let req = test_request("load-key", &[("type", b"any"), ("data", key)], None);
        fake_exchange(req, vec![1], |b| {
            assert!(matches!(
                b.load_private_key(key),
                Err(BackendError::Protocol)
            ))
        });
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn certificate_loading_rejects_bad_vici_responses_without_global_clear() {
        for (ca, flag) in [(true, &b"CA"[..]), (false, &b"NONE"[..])] {
            let request = test_request(
                "load-cert",
                &[("type", b"X509"), ("flag", flag), ("data", b"fixture-der")],
                None,
            );
            fake_exchange(request.clone(), response_success("no"), |backend| {
                assert!(matches!(
                    backend.load_x509(b"fixture-der", ca),
                    Err(BackendError::Rejected)
                ));
            });
            fake_exchange(request.clone(), vec![1], |backend| {
                assert!(matches!(
                    backend.load_x509(b"fixture-der", ca),
                    Err(BackendError::Protocol)
                ));
            });
            let mut duplicate = response_success("yes");
            kv(&mut duplicate, "success", "yes");
            fake_exchange(request, duplicate, |backend| {
                assert!(matches!(
                    backend.load_x509(b"fixture-der", ca),
                    Err(BackendError::Protocol)
                ));
            });
        }
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: "invalid".into(),
        };
        assert!(matches!(
            backend.load_x509(b"", true),
            Err(BackendError::InvalidInput)
        ));
        assert!(matches!(
            backend.load_private_key(b""),
            Err(BackendError::InvalidInput)
        ));
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn site_psk_owners_are_both_explicit_and_fail_closed() {
        let key = b"synthetic-site-key";
        let mut req = test_request(
            "load-shared",
            &[("id", b"site-fixture"), ("type", b"IKE"), ("data", key)],
            Some("local.example"),
        );
        assert_eq!(req.pop(), Some(6));
        let remote = b"remote.example";
        req.push(5);
        req.extend_from_slice(&(remote.len() as u16).to_be_bytes());
        req.extend_from_slice(remote);
        req.push(6);
        for success in ["yes", "no"] {
            fake_exchange(req.clone(), response_success(success), |backend| {
                let result = backend.load_shared_for_pair(
                    "site-fixture",
                    "local.example",
                    "remote.example",
                    key,
                );
                if success == "yes" {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(SiteStageError::OutcomeUnknown(BackendError::Rejected))
                    ));
                }
            });
        }
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: "unix://invalid".into(),
        };
        for (local, remote) in [
            ("%any", "remote.example"),
            ("local.example", "*.example"),
            ("", "remote.example"),
        ] {
            assert!(matches!(
                backend.load_shared_for_pair("site-fixture", local, remote, key),
                Err(SiteStageError::NotSent(BackendError::InvalidInput))
            ));
        }
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn site_psk_targeted_load_and_unload_preserve_foreign_fixture() {
        use std::io::{Read, Write};
        let path = std::env::temp_dir().join(format!(
            "kvp-site-psk-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        #[cfg(unix)]
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        #[cfg(windows)]
        let listener = {
            use socket2::{Domain, SockAddr, Socket, Type};
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            socket.listen(2).unwrap();
            socket
        };
        let worker = std::thread::spawn(move || {
            let mut secrets =
                BTreeMap::from([("foreign-id".to_string(), "foreign-fixture".to_string())]);
            for step in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut len = [0; 4];
                stream.read_exact(&mut len).unwrap();
                let mut request = vec![0; u32::from_be_bytes(len) as usize];
                stream.read_exact(&mut request).unwrap();
                let command_len = request[1] as usize;
                let command = std::str::from_utf8(&request[2..2 + command_len]).unwrap();
                let fields = parse(&request[2 + command_len..]).unwrap();
                assert_eq!(
                    fields.values.get("id").map(String::as_str),
                    Some("owned-site")
                );
                if step == 0 {
                    assert_eq!(command, "load-shared");
                    assert_eq!(fields.lists["owners"], ["local.example", "remote.example"]);
                    secrets.insert(fields.values["id"].clone(), fields.values["data"].clone());
                } else {
                    assert_eq!(command, "unload-shared");
                    secrets.remove(&fields.values["id"]);
                }
                assert_eq!(
                    secrets.get("foreign-id").map(String::as_str),
                    Some("foreign-fixture")
                );
                let reply = response_success("yes");
                stream
                    .write_all(&(reply.len() as u32).to_be_bytes())
                    .unwrap();
                stream.write_all(&reply).unwrap();
            }
            assert_eq!(secrets.len(), 1);
        });
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
        };
        backend
            .load_shared_for_pair(
                "owned-site",
                "local.example",
                "remote.example",
                b"own-fixture",
            )
            .unwrap();
        backend.unload_shared("owned-site").unwrap();
        worker.join().unwrap();
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn windows_site_profile_is_validated_and_contains_exact_scope() {
        let document = br#"{
            "tunnel_id":"fixture", "local_address":"192.0.2.10", "wan_interface":"wan0",
            "remote_endpoint":"203.0.113.10", "request_id_base":100, "ike_version":"ikev1",
            "authentication":{"type":"pre_shared_key","credential":"fixture-ref"},
            "network":{"mode":"policy_based"}, "local_subnets":["192.0.2.0/24"],
            "remote_subnets":["198.51.100.0/24"], "profile":{"mode":"auto"}
        }"#;
        let profile = prepare_windows_site(document, true).unwrap();
        assert_eq!(profile.connection, "kvp-fixture");
        assert_eq!(profile.child, "kvp-fixture-net-1");
        assert_eq!(profile.configuration.values["version"], "1");
        assert_eq!(profile.configuration.values["local_port"], "4500");
        assert_eq!(profile.configuration.values["remote_port"], "4500");
        assert_eq!(profile.configuration.values["encap"], "yes");
        let custom = String::from_utf8(document.to_vec()).unwrap().replace(
            "\"request_id_base\":100",
            "\"local_ike_port\":55424,\"local_natt_port\":55425,\"request_id_base\":100",
        );
        let custom_nat = prepare_windows_site(custom.as_bytes(), true).unwrap();
        assert_eq!(custom_nat.configuration.values["local_port"], "55425");
        assert_eq!(custom_nat.configuration.values["remote_port"], "4500");
        let custom_ike = prepare_windows_site(custom.as_bytes(), false).unwrap();
        assert_eq!(custom_ike.configuration.values["local_port"], "55424");
        assert!(!custom_ike.configuration.values.contains_key("remote_port"));
        assert_eq!(profile.configuration.lists["local_addrs"], ["192.0.2.10"]);
        assert_eq!(
            profile.configuration.lists["remote_addrs"],
            ["203.0.113.10"]
        );
        let child = &profile.configuration.sections["children"].sections[&profile.child];
        assert_eq!(child.lists["local_ts"], ["192.0.2.0/24"]);
        assert_eq!(child.lists["remote_ts"], ["198.51.100.0/24"]);
        assert_eq!(child.values["reqid"], "100");
        let ikev2 = String::from_utf8(document.to_vec())
            .unwrap()
            .replace("ikev1", "ikev2");
        let v2 = prepare_windows_site(ikev2.as_bytes(), false).unwrap();
        assert_eq!(v2.child, "kvp-fixture-net");
        assert_eq!(v2.configuration.values["version"], "2");
        assert_eq!(v2.configuration.values["mobike"], "no");
        assert!(!v2.configuration.values.contains_key("rand_time"));
        assert_eq!(
            v2.configuration.lists["proposals"],
            ["aes256gcm16-prfsha256-ecp256"]
        );
        let v2_child = &v2.configuration.sections["children"].sections[&v2.child];
        assert_eq!(v2_child.lists["esp_proposals"], ["aes256gcm16-ecp256"]);
        assert_eq!(v2_child.values["rekey_time"], "3240s");
        let manual = r#"{"mode":"manual","ike_cipher":"aes128","ike_integrity":"sha384","ike_group":"modp3072","ike_lifetime_seconds":28800,"esp_cipher":"aes256","esp_integrity":"sha256","esp_pfs_group":"ecp384","esp_lifetime_seconds":3600}"#;
        let v2_manual = ikev2.replace("{\"mode\":\"auto\"}", manual);
        let manual_profile = prepare_windows_site(v2_manual.as_bytes(), false).unwrap();
        assert_eq!(
            manual_profile.configuration.lists["proposals"],
            ["aes128-sha384-prfsha384-modp3072"]
        );
        assert_eq!(
            manual_profile.configuration.sections["children"].sections[&manual_profile.child].lists
                ["esp_proposals"],
            ["aes256-sha256-ecp384"]
        );
        assert!(matches!(
            prepare_windows_site(v2_manual.replace("sha384", "sha1").as_bytes(), false),
            Err(BackendError::InvalidInput)
        ));
        assert!(matches!(
            prepare_windows_site(v2_manual.replace("sha256", "sha384").as_bytes(), false),
            Err(BackendError::Unsupported)
        ));
        let certificate = ikev2.replace("\"request_id_base\":100", "\"local_identity\":\"local.example\",\"remote_identity\":\"peer.example\",\"request_id_base\":100")
            .replace("\"type\":\"pre_shared_key\",\"credential\":\"fixture-ref\"", "\"type\":\"certificate\",\"certificate\":\"fixture.pem\",\"remote_ca\":\"ca.pem\"");
        assert!(matches!(
            prepare_windows_site(certificate.as_bytes(), false),
            Err(BackendError::Unsupported)
        ));
        let extra = String::from_utf8(document.to_vec())
            .unwrap()
            .replace("192.0.2.0/24\"", "192.0.2.0/24\",\"192.0.3.0/24\"");
        assert!(matches!(
            prepare_windows_site(extra.as_bytes(), false),
            Err(BackendError::Unsupported)
        ));
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn windows_site_connection_respects_inventory_and_collision() {
        use std::io::{Read, Write};
        let document = br#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
        for scenario in [
            "success",
            "collision",
            "stale-sa",
            "readback-missing",
            "foreign-removed",
            "rejected",
            "interrupted",
        ] {
            let path = std::env::temp_dir().join(format!(
                "kvp-site-vici-{}-{}-{}.sock",
                std::process::id(),
                scenario,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            #[cfg(unix)]
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            #[cfg(windows)]
            let listener = {
                use socket2::{Domain, SockAddr, Socket, Type};
                let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
                socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
                socket.listen(3).unwrap();
                socket
            };
            let worker = std::thread::spawn(move || {
                let count = if scenario == "collision" {
                    1
                } else if scenario == "stale-sa" {
                    2
                } else if scenario == "rejected" || scenario == "interrupted" {
                    3
                } else {
                    4
                };
                for step in 0..count {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut len = [0; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut request = vec![0; u32::from_be_bytes(len) as usize];
                    stream.read_exact(&mut request).unwrap();
                    if step == 1 {
                        assert_eq!(request, b"\x03\x07list-sa");
                        stream.write_all(&1u32.to_be_bytes()).unwrap();
                        stream.write_all(&[5]).unwrap();
                        stream.read_exact(&mut len).unwrap();
                        let mut list = vec![0; u32::from_be_bytes(len) as usize];
                        stream.read_exact(&mut list).unwrap();
                        assert_eq!(
                            list,
                            test_request("list-sas", &[("ike", b"kvp-fixture")], None)
                        );
                        if scenario == "stale-sa" {
                            let mut event = vec![7, 7];
                            event.extend_from_slice(b"list-sa");
                            section(&mut event, "kvp-fixture");
                            kv(&mut event, "state", "CONNECTING");
                            event.push(2);
                            stream
                                .write_all(&(event.len() as u32).to_be_bytes())
                                .unwrap();
                            stream.write_all(&event).unwrap();
                        }
                        stream.write_all(&1u32.to_be_bytes()).unwrap();
                        stream.write_all(&[1]).unwrap();
                        continue;
                    }
                    let reply = if step == 2 {
                        assert_eq!(&request[..11], b"\x00\x09load-conn");
                        let parsed = parse(&request[11..]).unwrap();
                        assert_eq!(
                            parsed
                                .sections
                                .keys()
                                .map(String::as_str)
                                .collect::<Vec<_>>(),
                            ["kvp-fixture"]
                        );
                        if scenario == "interrupted" {
                            continue;
                        }
                        response_success(if scenario == "rejected" { "no" } else { "yes" })
                    } else {
                        assert_eq!(request, test_request("get-conns", &[], None));
                        let mut reply = vec![1, 4, 5];
                        reply.extend_from_slice(b"conns");
                        let names: &[&str] = if step == 3 && scenario == "foreign-removed" {
                            &["kvp-fixture"]
                        } else if scenario == "collision" || (step == 3 && scenario == "success") {
                            &["foreign", "kvp-fixture"]
                        } else {
                            &["foreign"]
                        };
                        for name in names {
                            reply.push(5);
                            reply.extend_from_slice(&(name.len() as u16).to_be_bytes());
                            reply.extend_from_slice(name.as_bytes());
                        }
                        reply.push(6);
                        reply
                    };
                    stream
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&reply).unwrap();
                }
            });
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
            };
            let profile = prepare_windows_site(document, false).unwrap();
            let result = backend.stage_windows_site_connection(&profile);
            assert_eq!(result.is_ok(), scenario == "success");
            if scenario == "collision" || scenario == "stale-sa" {
                assert!(matches!(
                    result,
                    Err(SiteStageError::NotSent(BackendError::Rejected))
                ));
            }
            if scenario == "rejected" {
                assert!(matches!(
                    result,
                    Err(SiteStageError::OutcomeUnknown(BackendError::Rejected))
                ));
            }
            if scenario == "readback-missing" || scenario == "foreign-removed" {
                assert!(matches!(
                    result,
                    Err(SiteStageError::OutcomeUnknown(BackendError::Protocol))
                ));
            }
            if scenario == "interrupted" {
                assert!(matches!(result, Err(SiteStageError::OutcomeUnknown(_))));
            }
            worker.join().unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn windows_site_withdrawal_is_targeted_and_unconfirmed_on_error() {
        use std::io::{Read, Write};
        let document = br#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
        for scenario in [
            "success",
            "unload-rejected",
            "still-loaded",
            "foreign-lost",
            "foreign-observed",
            "active-sa",
            "terminate-rejected",
        ] {
            let path = std::env::temp_dir().join(format!(
                "kvp-site-withdraw-{}-{}-{}.sock",
                std::process::id(),
                scenario,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            #[cfg(unix)]
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            #[cfg(windows)]
            let listener = {
                use socket2::{Domain, SockAddr, Socket, Type};
                let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
                socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
                socket.listen(3).unwrap();
                socket
            };
            let worker = std::thread::spawn(move || {
                fn receive(stream: &mut impl Read) -> Vec<u8> {
                    let mut len = [0; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut request = vec![0; u32::from_be_bytes(len) as usize];
                    stream.read_exact(&mut request).unwrap();
                    request
                }
                fn send(stream: &mut impl Write, reply: &[u8]) {
                    stream
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(reply).unwrap();
                }
                let count = match scenario {
                    "unload-rejected" => 2,
                    "still-loaded" => 3,
                    "foreign-lost" => 3,
                    "foreign-observed" => 4,
                    "active-sa" => 6,
                    "terminate-rejected" => 5,
                    _ => 5,
                };
                for step in 0..count {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request = receive(&mut stream);
                    match step {
                        0 | 2 => {
                            assert_eq!(request, test_request("get-conns", &[], None));
                            let mut reply = vec![1, 4, 5];
                            reply.extend_from_slice(b"conns");
                            let names: &[&str] = if step == 2 && scenario == "foreign-lost" {
                                &[]
                            } else if step == 0 || scenario == "still-loaded" {
                                &["foreign", "kvp-fixture"]
                            } else {
                                &["foreign"]
                            };
                            for name in names {
                                reply.push(5);
                                reply.extend_from_slice(&(name.len() as u16).to_be_bytes());
                                reply.extend_from_slice(name.as_bytes());
                            }
                            reply.push(6);
                            send(&mut stream, &reply);
                        }
                        1 => {
                            assert_eq!(
                                request,
                                test_request("unload-conn", &[("name", b"kvp-fixture")], None)
                            );
                            send(
                                &mut stream,
                                &response_success(if scenario == "unload-rejected" {
                                    "no"
                                } else {
                                    "yes"
                                }),
                            );
                        }
                        4 if scenario == "active-sa" || scenario == "terminate-rejected" => {
                            assert_eq!(
                                request,
                                test_request(
                                    "terminate",
                                    &[("ike", b"kvp-fixture"), ("timeout", b"15000")],
                                    None
                                )
                            );
                            let mut reply = response_success("yes");
                            kv(&mut reply, "matches", "1");
                            kv(
                                &mut reply,
                                "terminated",
                                if scenario == "active-sa" { "1" } else { "0" },
                            );
                            send(&mut stream, &reply);
                        }
                        _ => {
                            assert_eq!(request, b"\x03\x07list-sa");
                            send(&mut stream, &[5]);
                            assert_eq!(
                                receive(&mut stream),
                                test_request("list-sas", &[("ike", b"kvp-fixture")], None)
                            );
                            if scenario == "foreign-observed"
                                || (step == 3
                                    && (scenario == "active-sa"
                                        || scenario == "terminate-rejected"))
                            {
                                let mut event = vec![7, 7];
                                event.extend_from_slice(b"list-sa");
                                section(
                                    &mut event,
                                    if scenario == "foreign-observed" {
                                        "foreign"
                                    } else {
                                        "kvp-fixture"
                                    },
                                );
                                kv(&mut event, "state", "ESTABLISHED");
                                event.push(2);
                                send(&mut stream, &event);
                                if scenario != "foreign-observed" {
                                    send(&mut stream, &[1]);
                                }
                            } else {
                                send(&mut stream, &[1]);
                            }
                        }
                    }
                }
            });
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
            };
            let result = backend
                .withdraw_windows_site_connection(&prepare_windows_site(document, false).unwrap());
            assert_eq!(
                result.is_ok(),
                scenario == "success" || scenario == "active-sa"
            );
            if scenario == "unload-rejected" || scenario == "terminate-rejected" {
                assert!(matches!(result, Err(BackendError::Rejected)));
            }
            if scenario == "still-loaded"
                || scenario == "foreign-observed"
                || scenario == "foreign-lost"
            {
                assert!(matches!(result, Err(BackendError::Protocol)));
            }
            worker.join().unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn get_connections_requires_list_and_preserves_names() {
        let req = test_request("get-conns", &[], None);
        let mut reply = vec![1, 4, 5];
        reply.extend_from_slice(b"conns");
        for name in ["alpha", "beta"] {
            reply.push(5);
            reply.extend_from_slice(&(name.len() as u16).to_be_bytes());
            reply.extend_from_slice(name.as_bytes());
        }
        reply.push(6);
        fake_exchange(req.clone(), reply, |b| {
            assert_eq!(b.connections().unwrap(), vec!["alpha", "beta"])
        });
        fake_exchange(req, vec![1], |b| {
            assert!(matches!(b.connections(), Err(BackendError::Protocol)))
        });
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn shared_inventory_rejects_malformed_and_duplicate_ids() {
        let req = test_request("get-shared", &[], None);
        let mut reply = vec![1, 4, 4];
        reply.extend_from_slice(b"keys");
        for id in ["foreign", "owned"] {
            reply.push(5);
            reply.extend_from_slice(&(id.len() as u16).to_be_bytes());
            reply.extend_from_slice(id.as_bytes());
        }
        reply.push(6);
        fake_exchange(req.clone(), reply, |backend| {
            assert_eq!(backend.shared_ids().unwrap(), ["foreign", "owned"])
        });
        let mut duplicate = vec![1, 4, 4];
        duplicate.extend_from_slice(b"keys");
        for _ in 0..2 {
            duplicate.push(5);
            duplicate.extend_from_slice(&7u16.to_be_bytes());
            duplicate.extend_from_slice(b"foreign");
        }
        duplicate.push(6);
        fake_exchange(req.clone(), duplicate, |backend| {
            assert!(matches!(backend.shared_ids(), Err(BackendError::Protocol)))
        });
        fake_exchange(req, vec![1], |backend| {
            assert!(matches!(backend.shared_ids(), Err(BackendError::Protocol)))
        });
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn stage_secret_checks_collisions_and_foreign_inventory() {
        use std::io::{Read, Write};
        let document = br#"{"tunnel_id":"fixture","local_address":"192.0.2.10","wan_interface":"wan0","remote_endpoint":"203.0.113.10","request_id_base":100,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-ref"},"network":{"mode":"policy_based"},"local_subnets":["192.0.2.0/24"],"remote_subnets":["198.51.100.0/24"],"profile":{"mode":"auto"}}"#;
        for scenario in ["ok", "collision", "foreign-missing", "rejected"] {
            let path = std::env::temp_dir().join(format!(
                "kvp-stage-psk-{}-{}-{}.sock",
                std::process::id(),
                scenario,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            #[cfg(unix)]
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            #[cfg(windows)]
            let listener = {
                use socket2::{Domain, SockAddr, Socket, Type};
                let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
                s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
                s.listen(3).unwrap();
                s
            };
            let worker = std::thread::spawn(move || {
                let count = if scenario == "collision" {
                    1
                } else if scenario == "rejected" {
                    2
                } else {
                    3
                };
                for step in 0..count {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut len = [0; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut request = vec![0; u32::from_be_bytes(len) as usize];
                    stream.read_exact(&mut request).unwrap();
                    let reply = if step == 1 {
                        let mut expected = test_request(
                            "load-shared",
                            &[("id", b"own"), ("type", b"IKE"), ("data", b"fixture")],
                            Some("192.0.2.10"),
                        );
                        expected.pop();
                        let owner = b"203.0.113.10";
                        expected.push(5);
                        expected.extend_from_slice(&(owner.len() as u16).to_be_bytes());
                        expected.extend_from_slice(owner);
                        expected.push(6);
                        assert_eq!(request, expected);
                        response_success(if scenario == "rejected" { "no" } else { "yes" })
                    } else {
                        assert_eq!(request, test_request("get-shared", &[], None));
                        let mut reply = vec![1, 4, 4];
                        reply.extend_from_slice(b"keys");
                        let ids: &[&str] =
                            if scenario == "collision" || (step == 2 && scenario == "ok") {
                                &["foreign", "own"]
                            } else if step == 2 && scenario == "foreign-missing" {
                                &["own"]
                            } else {
                                &["foreign"]
                            };
                        for id in ids {
                            reply.push(5);
                            reply.extend_from_slice(&(id.len() as u16).to_be_bytes());
                            reply.extend_from_slice(id.as_bytes());
                        }
                        reply.push(6);
                        reply
                    };
                    stream
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&reply).unwrap();
                }
            });
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
            };
            let result = backend.stage_windows_site_secret(
                "own",
                &prepare_windows_site(document, false).unwrap(),
                b"fixture",
            );
            assert_eq!(result.is_ok(), scenario == "ok");
            if scenario == "collision" {
                assert!(matches!(
                    result,
                    Err(SiteStageError::NotSent(BackendError::Rejected))
                ));
            }
            if scenario == "foreign-missing" {
                assert!(matches!(
                    result,
                    Err(SiteStageError::OutcomeUnknown(BackendError::Protocol))
                ));
            }
            if scenario == "rejected" {
                assert!(matches!(
                    result,
                    Err(SiteStageError::OutcomeUnknown(BackendError::Rejected))
                ));
            }
            worker.join().unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
    #[cfg(any(unix, windows))]
    #[test]
    fn withdraw_secret_preserves_foreign_inventory_and_refuses_unconfirmed_results() {
        use std::io::{Read, Write};
        for scenario in [
            "ok",
            "already-absent",
            "foreign-lost",
            "own-remains",
            "rejected",
        ] {
            let path = std::env::temp_dir().join(format!(
                "kvp-withdraw-psk-{}-{}-{}.sock",
                std::process::id(),
                scenario,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            #[cfg(unix)]
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            #[cfg(windows)]
            let listener = {
                use socket2::{Domain, SockAddr, Socket, Type};
                let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
                s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
                s.listen(3).unwrap();
                s
            };
            let worker = std::thread::spawn(move || {
                let count = if scenario == "already-absent" || scenario == "rejected" {
                    2
                } else {
                    3
                };
                for step in 0..count {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut len = [0; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut request = vec![0; u32::from_be_bytes(len) as usize];
                    stream.read_exact(&mut request).unwrap();
                    let reply = if step == 1 && scenario != "already-absent" {
                        assert_eq!(
                            request,
                            test_request("unload-shared", &[("id", b"own")], None)
                        );
                        response_success(if scenario == "rejected" { "no" } else { "yes" })
                    } else {
                        assert_eq!(request, test_request("get-shared", &[], None));
                        let mut reply = vec![1, 4, 4];
                        reply.extend_from_slice(b"keys");
                        let ids: &[&str] = if scenario == "already-absent" {
                            &["foreign"]
                        } else if step == 0 || scenario == "own-remains" {
                            &["foreign", "own"]
                        } else if scenario == "foreign-lost" {
                            &[]
                        } else {
                            &["foreign"]
                        };
                        for id in ids {
                            reply.push(5);
                            reply.extend_from_slice(&(id.len() as u16).to_be_bytes());
                            reply.extend_from_slice(id.as_bytes());
                        }
                        reply.push(6);
                        reply
                    };
                    stream
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&reply).unwrap();
                }
            });
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
            };
            let result = backend.withdraw_windows_site_secret("own");
            assert_eq!(
                result.is_ok(),
                scenario == "ok" || scenario == "already-absent"
            );
            if scenario == "foreign-lost" || scenario == "own-remains" {
                assert!(matches!(result, Err(BackendError::Protocol)));
            }
            if scenario == "rejected" {
                assert!(matches!(result, Err(BackendError::Rejected)));
            }
            worker.join().unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
    #[cfg(windows)]
    #[test]
    fn windows_vici_requires_a_local_absolute_socket_path() {
        for uri in [
            r"tcp://127.0.0.1:4502",
            r"unix://C:socket",
            r"unix://\socket",
            r"unix://\\remote\share\vici.sock",
            r"unix://\\.\pipe\vici.sock",
            r"unix://C:\allowed\..\vici.sock",
            "unix://C:\\vici.sock\0ignored",
        ] {
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: uri.into(),
            };
            assert!(
                matches!(backend.connections(), Err(BackendError::InvalidInput)),
                "{uri}"
            );
        }
    }
    #[cfg(windows)]
    #[test]
    fn windows_cannot_replace_the_daemon_configuration() {
        let backend = StrongSwan {
            swanctl: PathBuf::new(),
            uri: "unix://C:/vici.sock".into(),
        };
        assert!(matches!(
            backend.load_connection(Path::new("C:/vpn.conf")),
            Err(BackendError::Unsupported)
        ));
    }
    #[test]
    fn credentials_reject_unbounded_and_wildcard_inputs() {
        let b = StrongSwan {
            swanctl: PathBuf::new(),
            uri: "invalid".into(),
        };
        assert!(matches!(
            b.load_shared("p", "%any", b"x"),
            Err(BackendError::InvalidInput)
        ));
        assert!(matches!(
            b.load_shared("p", "*.example", b"x"),
            Err(BackendError::InvalidInput)
        ));
        assert!(matches!(
            b.load_shared("p", "peer.example", b""),
            Err(BackendError::InvalidInput)
        ));
        #[cfg(any(unix, windows))]
        assert!(matches!(
            b.load_private_key(&vec![0; 65536]),
            Err(BackendError::LimitExceeded)
        ));
    }

    // Simulate two independently named leases on the same daemon. No IKE daemon,
    // network configuration, or Windows IPsec state is touched by this fixture.
    #[cfg(any(unix, windows))]
    #[test]
    fn l2tp_withdrawal_scopes_inventory_and_sa_queries_to_owned_lease() {
        use std::io::{Read, Write};
        let owned = "kvp-lease-00112233445566778899aabbccddeeff-l2tp";
        let foreign = "kvp-lease-ffeeddccbbaa99887766554433221100-l2tp";
        for scenario in [
            "targeted",
            "foreign-lost",
            "foreign-sa",
            "still-active",
            "terminate-rejected",
        ] {
            let path = std::env::temp_dir().join(format!(
                "kvp-l2tp-withdraw-{}-{}-{}.sock",
                std::process::id(),
                scenario,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            #[cfg(unix)]
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            #[cfg(windows)]
            let listener = {
                use socket2::{Domain, SockAddr, Socket, Type};
                let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
                socket.bind(&SockAddr::unix(&path).unwrap()).unwrap();
                socket.listen(3).unwrap();
                socket
            };
            let worker = std::thread::spawn(move || {
                fn receive(stream: &mut impl Read) -> Vec<u8> {
                    let mut len = [0; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut request = vec![0; u32::from_be_bytes(len) as usize];
                    stream.read_exact(&mut request).unwrap();
                    request
                }
                fn send(stream: &mut impl Write, reply: &[u8]) {
                    stream
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(reply).unwrap();
                }
                let count = match scenario {
                    "foreign-lost" => 3,
                    "foreign-sa" => 4,
                    "terminate-rejected" => 5,
                    _ => 6,
                };
                for step in 0..count {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request = receive(&mut stream);
                    match step {
                        0 | 2 => {
                            assert_eq!(request, test_request("get-conns", &[], None));
                            let mut reply = vec![1, 4, 5];
                            reply.extend_from_slice(b"conns");
                            let names: &[&str] = if step == 0 {
                                &[owned, foreign]
                            } else if scenario == "foreign-lost" {
                                &[]
                            } else {
                                &[foreign]
                            };
                            for name in names {
                                reply.push(5);
                                reply.extend_from_slice(&(name.len() as u16).to_be_bytes());
                                reply.extend_from_slice(name.as_bytes());
                            }
                            reply.push(6);
                            send(&mut stream, &reply);
                        }
                        1 => {
                            assert_eq!(
                                request,
                                test_request("unload-conn", &[("name", owned.as_bytes())], None)
                            );
                            send(&mut stream, &response_success("yes"));
                        }
                        4 => {
                            assert_eq!(
                                request,
                                test_request(
                                    "terminate",
                                    &[("ike", owned.as_bytes()), ("timeout", b"15000")],
                                    None
                                )
                            );
                            let mut reply = response_success("yes");
                            kv(&mut reply, "matches", "1");
                            kv(
                                &mut reply,
                                "terminated",
                                if scenario == "terminate-rejected" {
                                    "0"
                                } else {
                                    "1"
                                },
                            );
                            send(&mut stream, &reply);
                        }
                        _ => {
                            assert_eq!(request, b"\x03\x07list-sa");
                            send(&mut stream, &[5]);
                            assert_eq!(
                                receive(&mut stream),
                                test_request("list-sas", &[("ike", owned.as_bytes())], None)
                            );
                            if step == 3 || scenario == "still-active" {
                                let mut event = vec![7, 7];
                                event.extend_from_slice(b"list-sa");
                                section(
                                    &mut event,
                                    if scenario == "foreign-sa" {
                                        foreign
                                    } else {
                                        owned
                                    },
                                );
                                kv(&mut event, "state", "ESTABLISHED");
                                event.push(2);
                                send(&mut stream, &event);
                            }
                            if scenario != "foreign-sa" {
                                send(&mut stream, &[1]);
                            }
                        }
                    }
                }
            });
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
            };
            let result = backend.close_l2tp_lease("00112233445566778899aabbccddeeff");
            assert_eq!(result.is_ok(), scenario == "targeted", "{scenario}");
            worker.join().unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
}
