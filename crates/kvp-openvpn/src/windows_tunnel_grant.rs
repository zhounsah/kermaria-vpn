//! Contrat signé du banc Windows privé. L'émetteur LAB n'est pas l'autorité produit.
use ring::{digest, signature};
use serde::{Deserialize, Serialize};
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

pub const IMAGE_HASH: &str = "02d1f147e58de4e12735d9d4614a40d69a87a4874928b962aa235264fa364ea1";

pub fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "LAB_ONLY tunnel grant refused",
    )
}
pub fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| denied())?
        .as_secs())
}
pub fn hash(bytes: &[u8]) -> String {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub scope: String,
    pub organization: String,
    pub permission: String,
    pub role: u8,
    pub vm_id: String,
    pub guest: String,
    pub tap_guid: String,
    pub image_sha256: String,
    pub config_sha256: String,
    pub own_cert_sha256: String,
    pub peer_cert_sha256: String,
    pub issued: u64,
    pub expires: u64,
    pub nonce: String,
    pub dns: Vec<String>,
}

impl Grant {
    pub fn guest(role: u8) -> &'static str {
        if role == 1 {
            "WIN-A23GHFAEL9P"
        } else {
            "KVP-P10-WPF-05"
        }
    }
    pub fn vm(role: u8) -> &'static str {
        if role == 1 {
            "c31f4734-7a60-4851-8925-a4c70175a0e1"
        } else {
            "f3449f28-bf6d-44e1-9041-d376dcfae087"
        }
    }
    pub fn tap(role: u8) -> &'static str {
        if role == 1 {
            "a0bbd388-0265-45b2-a8da-2b2713cb8e20"
        } else {
            "83da4e99-0737-40ee-82a6-44f0dcbe4f7f"
        }
    }
    pub fn validate(&self, time: u64) -> io::Result<()> {
        if self.scope != "KVP_OPENVPN_WINDOWS_TUNNEL_LAB_V1"
            || self.organization != "LAB_ONLY"
            || self.permission != "fixed-private-p2p-no-forwarding"
            || !(1..=2).contains(&self.role)
            || self.vm_id != Self::vm(self.role)
            || self.guest != Self::guest(self.role)
            || self.tap_guid != Self::tap(self.role)
            || self.image_sha256 != IMAGE_HASH
            || self.issued > time
            || self.expires <= time
            || self
                .expires
                .checked_sub(self.issued)
                .is_none_or(|n| n == 0 || n > 90)
            || !self.dns.is_empty()
            || self.own_cert_sha256 == self.peer_cert_sha256
            || [
                &self.nonce,
                &self.config_sha256,
                &self.own_cert_sha256,
                &self.peer_cert_sha256,
            ]
            .iter()
            .any(|s| !hex(s))
        {
            return Err(denied());
        }
        Ok(())
    }
}

/// Ancre fournie par un canal distinct du document ; signature sur les octets exacts.
pub fn authenticate(document: &[u8], sig: &[u8], anchor: &[u8], time: u64) -> io::Result<Grant> {
    if document.is_empty() || document.len() > 4096 || sig.len() != 64 || anchor.len() != 32 {
        return Err(denied());
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, anchor)
        .verify(document, sig)
        .map_err(|_| denied())?;
    let grant: Grant = serde_json::from_slice(document).map_err(|_| denied())?;
    grant.validate(time)?;
    Ok(grant)
}

/// Toute option active est reconstruite. Aucun include, script, push, bridge ou DNS.
pub fn configuration(role: u8, root: &str, peer_hash: &str) -> io::Result<String> {
    if !(1..=2).contains(&role)
        || !hex(peer_hash)
        || root.len() > 2048
        || root
            .bytes()
            .any(|b| !(0x20..=0x7e).contains(&b) || matches!(b, b'\'' | b'"' | b'\\'))
    {
        return Err(denied());
    }
    let (wire, peer, mode, eku) = if role == 1 {
        (
            "198.18.20.1",
            "198.18.20.4",
            "tls-server\ndh none",
            "client",
        )
    } else {
        ("198.18.20.4", "198.18.20.1", "tls-client", "server")
    };
    let pin = peer_hash
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|s| std::str::from_utf8(s).unwrap())
        .collect::<Vec<_>>()
        .join(":");
    Ok(format!("# LAB_ONLY Rust supervised fixed DEV pair\ndev tun\ndev-node '{{{}}}'\nwindows-driver tap-windows6\ndisable-dco\ntopology subnet\nproto udp4\nlocal {wire}\nlport 31285\nremote {peer} 31285\n{mode}\nremote-cert-tls {eku}\nifconfig 10.253.125.{role} 255.255.255.252\nip-win32 dynamic\nroute-noexec\ntls-version-min 1.3\ntls-version-max 1.3\npeer-fingerprint {pin}\ncert '{root}/leaf.pem'\nkey '{root}/leaf.key'\ndata-ciphers AES-256-GCM\nallow-compression no\nscript-security 1\nreneg-sec 0\ntls-exit\nhand-window 20\nping 2\nping-exit 15\nverb 3\nmute 0\nmanagement-log-cache 100\nlog '{root}/runtime.log'\n", Grant::tap(role).to_ascii_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    fn fixture() -> Grant {
        Grant {
            scope: "KVP_OPENVPN_WINDOWS_TUNNEL_LAB_V1".into(),
            organization: "LAB_ONLY".into(),
            permission: "fixed-private-p2p-no-forwarding".into(),
            role: 1,
            vm_id: Grant::vm(1).into(),
            guest: Grant::guest(1).into(),
            tap_guid: Grant::tap(1).into(),
            image_sha256: IMAGE_HASH.into(),
            config_sha256: "aa".repeat(32),
            own_cert_sha256: "bb".repeat(32),
            peer_cert_sha256: "cc".repeat(32),
            issued: 1000,
            expires: 1090,
            nonce: "dd".repeat(32),
            dns: vec![],
        }
    }
    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap()
    }
    #[test]
    fn exact_signature_and_separate_anchor_required() {
        let p = pair();
        let g = fixture();
        let doc = serde_json::to_vec(&g).unwrap();
        let sig = p.sign(&doc);
        assert!(authenticate(&doc, sig.as_ref(), p.public_key().as_ref(), 1001).is_ok());
        assert!(authenticate(&doc, sig.as_ref(), pair().public_key().as_ref(), 1001).is_err());
        let mut changed = doc.clone();
        changed.push(b' ');
        assert!(authenticate(&changed, sig.as_ref(), p.public_key().as_ref(), 1001).is_err());
        for time in [999, 1090, u64::MAX] {
            assert!(authenticate(&doc, sig.as_ref(), p.public_key().as_ref(), time).is_err());
        }
        assert!(authenticate(&doc, &sig.as_ref()[..63], p.public_key().as_ref(), 1001).is_err());
    }
    #[test]
    fn signed_but_out_of_scope_and_ambiguous_documents_refused() {
        let p = pair();
        for (key, value) in [
            ("scope", serde_json::json!("PRODUCT")),
            ("organization", serde_json::json!("Kermaria")),
            ("role", serde_json::json!(0)),
            ("vm_id", serde_json::json!(Grant::vm(2))),
            ("guest", serde_json::json!(Grant::guest(2))),
            ("tap_guid", serde_json::json!(Grant::tap(2))),
            ("permission", serde_json::json!("all")),
            ("expires", serde_json::json!(1091)),
            ("dns", serde_json::json!(["1.1.1.1"])),
            ("nonce", serde_json::json!("A".repeat(64))),
            ("peer_cert_sha256", serde_json::json!("bb".repeat(32))),
            ("image_sha256", serde_json::json!("00".repeat(32))),
        ] {
            let mut value_doc = serde_json::to_value(fixture()).unwrap();
            value_doc[key] = value;
            let doc = serde_json::to_vec(&value_doc).unwrap();
            assert!(
                authenticate(&doc, p.sign(&doc).as_ref(), p.public_key().as_ref(), 1001).is_err(),
                "{key}"
            );
        }
        let doc = serde_json::to_string(&fixture()).unwrap();
        for text in [
            doc.replacen('{', "{\"role\":1,", 1),
            doc.replacen('{', "{\"unknown\":1,", 1),
        ] {
            assert!(authenticate(
                text.as_bytes(),
                p.sign(text.as_bytes()).as_ref(),
                p.public_key().as_ref(),
                1001
            )
            .is_err());
        }
    }
    #[test]
    fn template_excludes_free_options_and_pins_exact_tap() {
        let s = configuration(2, "C:/Users/Lab/new-run", &"aa".repeat(32)).unwrap();
        assert!(s.contains(&Grant::tap(2).to_ascii_uppercase()));
        assert!(s.contains("ifconfig 10.253.125.2 255.255.255.252"));
        for root in ["C:/bad'\nup evil", "C:/bad\"", r"C:\bad"] {
            assert!(configuration(1, root, &"aa".repeat(32)).is_err());
        }
        assert!(configuration(3, "C:/lab", &"aa".repeat(32)).is_err());
    }
}
