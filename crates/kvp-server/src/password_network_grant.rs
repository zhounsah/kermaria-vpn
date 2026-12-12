use base64::{Engine as _, engine::general_purpose::STANDARD};
use kvp_policy::{SubjectBinding, VerifiedPolicy};

pub(crate) async fn issue(broker: &crate::directory_broker::Broker, request: Option<&Request>) -> Result<Option<Vec<u8>>, &'static str> {
    match request {
        Some(request) => broker.issue_password_grant(request).await.map(Some),
        None => Ok(None),
    }
}

pub(crate) fn report_issuance_refusal(key: &crate::Key, reason: &'static str) {
    let mut entry = crate::event_record(crate::AuditMode::Commercial, "password_network_grant_issuance_refused",
        &key.0, &key.1, key.2);
    entry["reason"] = reason.into();
    eprintln!("{entry}");
}

/// Created by the engine from a verified policy and one reserved KVP4 session.
/// Only the nonce is supplied by the authenticated connection.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Request {
    organization: String,
    hub: String,
    subject_hash: String,
    generation: String,
    nonce: String,
    revision: u64,
    port: u32,
    vlan: u16,
    local_ip: std::net::Ipv4Addr,
    gateway_ip: std::net::Ipv4Addr,
    local_mac: String,
    gateway_mac: String,
    pub(crate) expires_at_unix_seconds: u64,
    routes: Vec<String>,
    dns: Vec<kvp_policy::ClientDns>,
}

impl Request {
    #[cfg(all(test, windows))]
    pub(crate) fn wire_fixture() -> Self {
        Self {
            organization: "fixture-org".into(), hub: "fixture-hub".into(),
            subject_hash: STANDARD.encode([1; 32]), generation: STANDARD.encode([2; 16]), nonce: STANDARD.encode([3; 16]),
            revision: 10, port: 11, vlan: 12,
            local_ip: std::net::Ipv4Addr::new(10,80,0,2), gateway_ip: std::net::Ipv4Addr::new(10,80,0,1),
            local_mac: "020001000002".into(), gateway_mac: "020001000001".into(),
            expires_at_unix_seconds: crate::unix_now().unwrap() + 120,
            routes: vec!["10.80.1.2/32".into()],
            dns: vec![kvp_policy::ClientDns { suffix: "fixture.example".into(), servers: vec![std::net::Ipv4Addr::new(10,80,1,2)] }],
        }
    }

    pub(crate) fn for_session(
        policy: &VerifiedPolicy,
        binding: &SubjectBinding,
        admission: &kvp_transport_quic::directory_tls::DirectoryRequest,
        subject_hash: [u8; 32],
        generation: [u8; 16],
        now: u64,
    ) -> Result<Option<Self>, ()> {
        if admission.layer != 3 {
            return if admission.request_network_grant { Err(()) } else { Ok(None) };
        }
        let network = policy.authorize_subject_network(&binding.organization_id, &binding.hub_id,
            binding.port_id, &binding.subject_sid, now).ok();
        if !admission.request_network_grant {
            // An explicit grant cannot be bypassed by sending the legacy byte.
            return if network.is_some() { Err(()) } else { Ok(None) };
        }
        let network = network.ok_or(())?;
        let verified = policy.policy();
        let gateway = verified.router.as_ref().and_then(|router| router.interfaces.iter()
            .find(|interface| interface.hub_id == binding.hub_id && interface.vlan_id == binding.vlan_id))
            .ok_or(())?;
        let local = gateway.neighbors.iter().find(|neighbor| neighbor.mac == binding.source_mac).ok_or(())?;
        let mac = |bytes: [u8; 6]| bytes.iter().map(|value| format!("{value:02x}")).collect();
        Ok(Some(Self {
            organization: binding.organization_id.clone(),
            hub: binding.hub_id.clone(),
            subject_hash: STANDARD.encode(subject_hash),
            generation: STANDARD.encode(generation),
            nonce: STANDARD.encode(admission.nonce),
            revision: verified.revision,
            port: binding.port_id,
            vlan: binding.vlan_id,
            local_ip: local.address,
            gateway_ip: gateway.address,
            local_mac: mac(binding.source_mac),
            gateway_mac: mac(gateway.mac),
            expires_at_unix_seconds: verified.expires_at.min(now.saturating_add(600)),
            routes: network.routes.iter().map(|route| route.prefix.clone()).collect(),
            dns: network.dns.clone(),
        }))
    }
}
