//! Intention d'enrôlement LAB_ONLY. Aucune clé privée n'est acceptée.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollmentRequest {
    pub organization: String,
    pub hub_id: String,
    pub port_id: u32,
    pub vlan_id: u16,
    pub client_id: String,
    pub mac: String,
    pub certificate_thumbprint: String,
    pub certificate_der_base64: String,
    pub acl: Vec<AclRule>,
    pub idempotency_key: String,
    pub reason_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AclRule {
    pub from_port: u32,
    pub to_port: u32,
}

impl EnrollmentRequest {
    pub fn certificate_and_mac(&self) -> Result<(Vec<u8>, [u8; 6]), &'static str> {
        if !super::valid_id(&self.organization)
            || !super::valid_id(&self.hub_id)
            || !super::valid_id(&self.client_id)
            || self.port_id == 0
            || !(1..=4094).contains(&self.vlan_id)
            || !super::control::valid_key(&self.idempotency_key)
            || !super::control::hex_hash(&self.reason_hash)
            || !super::control::hex_hash(&self.certificate_thumbprint)
            || self.certificate_der_base64.len() > 10924
            || self.acl.is_empty()
            || self.acl.len() > 256
        {
            return Err("invalid");
        }
        let bytes = STANDARD
            .decode(&self.certificate_der_base64)
            .map_err(|_| "certificate")?;
        if bytes.is_empty()
            || bytes.len() > 8192
            || STANDARD.encode(&bytes) != self.certificate_der_base64
            || kvp_policy::fingerprint(&bytes) != self.certificate_thumbprint
            || webpki::EndEntityCert::try_from(&rustls::pki_types::CertificateDer::from(
                bytes.as_slice(),
            ))
            .is_err()
        {
            return Err("certificate");
        }
        let parts: Vec<_> = self.mac.split(':').collect();
        if parts.len() != 6
            || parts.iter().any(|s| {
                s.len() != 2
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err("mac");
        }
        let mut mac = [0u8; 6];
        for (out, part) in mac.iter_mut().zip(parts) {
            *out = u8::from_str_radix(part, 16).map_err(|_| "mac")?;
        }
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err("mac");
        }
        Ok((bytes, mac))
    }
}
