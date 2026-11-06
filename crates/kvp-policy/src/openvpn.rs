//! Permission explicite du tunnel point à point LAB, distincte des routes client.
//! La signature et le journal sont ceux de VerifiedPolicy, sans seconde PKI.
use crate::{fingerprint, is_hex_digest, valid_id, Error, Policy, RevisionStore, VerifiedPolicy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenVpnTunnelGrant {
    pub provider_id: String,
    pub hub_id: String,
    pub port_id: u32,
    pub peer_port_id: u32,
    pub certificate_sha256: String,
    pub peer_certificate_sha256: String,
    pub role: u8,
    pub image_sha256: String,
    pub config_sha256: String,
    /// Autorisation du seul sous-réseau connecté du banc ; aucune route/DNS additionnelle.
    pub connected_subnet: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

pub(crate) fn validate(p: &Policy, grants: &[OpenVpnTunnelGrant]) -> Result<(), Error> {
    if grants.len() > 16 {
        return Err(Error::Invalid);
    }
    let mut providers = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    for g in grants {
        if !valid_id(&g.provider_id)
            || !valid_id(&g.hub_id)
            || !providers.insert(&g.provider_id)
            || !nonces.insert(&g.nonce)
            || ![
                &g.certificate_sha256,
                &g.peer_certificate_sha256,
                &g.image_sha256,
                &g.config_sha256,
                &g.nonce,
            ]
            .iter()
            .all(|s| is_hex_digest(s))
            || g.certificate_sha256 == g.peer_certificate_sha256
            || !(1..=2).contains(&g.role)
            || g.connected_subnet != "10.253.125.0/30"
            || g.issued_at < p.issued_at
            || g.expires_at > p.expires_at
            || g.expires_at
                .checked_sub(g.issued_at)
                .is_none_or(|n| n == 0 || n > 90)
            || g.port_id == g.peer_port_id
        {
            return Err(Error::Invalid);
        }
        let own = p
            .bindings
            .iter()
            .find(|b| {
                b.hub_id == g.hub_id
                    && b.port_id == g.port_id
                    && fingerprint(&b.certificate_der) == g.certificate_sha256
            })
            .ok_or(Error::Invalid)?;
        let peer = p
            .bindings
            .iter()
            .find(|b| {
                b.hub_id == g.hub_id
                    && b.port_id == g.peer_port_id
                    && fingerprint(&b.certificate_der) == g.peer_certificate_sha256
            })
            .ok_or(Error::Invalid)?;
        if own.vlan_id != peer.vlan_id
            || [&g.certificate_sha256, &g.peer_certificate_sha256]
                .iter()
                .any(|s| p.revoked_subjects.contains(s))
            || ![(g.port_id, g.peer_port_id), (g.peer_port_id, g.port_id)]
                .iter()
                .all(|(from, to)| {
                    p.rules
                        .iter()
                        .any(|r| r.hub_id == g.hub_id && r.from_port == *from && r.to_port == *to)
                })
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

impl VerifiedPolicy {
    /// Autorisation LAB d'une sélection exacte et des deux certificats courants.
    /// Le DER doit provenir du certificat épinglé réellement utilisé par le backend.
    /// N'atteste ni session du moteur Kermaria ni possession globale des ressources.
    pub fn authorize_openvpn_tunnel(
        &self,
        provider: &str,
        certificate_der: &[u8],
        now: u64,
        store: &RevisionStore,
    ) -> Result<&OpenVpnTunnelGrant, Error> {
        self.check_current(now, store)?;
        let hash = fingerprint(certificate_der);
        let g = self
            .4
            .iter()
            .find(|g| g.provider_id == provider && g.certificate_sha256 == hash)
            .ok_or(Error::Denied)?;
        if now < g.issued_at || now >= g.expires_at {
            return Err(Error::Time);
        }
        self.authorize(&self.0.organization_id, &g.hub_id, certificate_der, now)?;
        let peer = self
            .0
            .bindings
            .iter()
            .find(|b| {
                b.hub_id == g.hub_id
                    && b.port_id == g.peer_port_id
                    && fingerprint(&b.certificate_der) == g.peer_certificate_sha256
            })
            .ok_or(Error::Denied)?;
        self.authorize(
            &self.0.organization_id,
            &g.hub_id,
            &peer.certificate_der,
            now,
        )?;
        Ok(g)
    }
}
