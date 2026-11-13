//! Admission native du banc par la politique Kermaria v2. Pas d'autorité produit.
use super::{read, Grant, PinnedFile};
use crate::windows_tunnel_grant::{denied, now};
use base64::{engine::general_purpose::STANDARD, Engine};
use kvp_policy::{openvpn::OpenVpnTunnelGrant, RevisionStore, VerifiedPolicy};
use serde::Deserialize;
use std::{
    ffi::c_void,
    io,
    path::{Path, PathBuf},
    time::Instant,
};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    document: String,
    signature: String,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16)
        -> *mut c_void;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn SetFileInformationByHandle(
        handle: *mut c_void,
        class: u32,
        information: *const c_void,
        size: u32,
    ) -> i32;
}

/// Exclusion de ce contrôleur sur toute la VM et toutes les sessions Windows.
/// Le Job contrôle le backend ; ce mutex n'exclut pas un OpenVPN étranger.
pub(super) struct Owner(*mut c_void);
impl Owner {
    pub(super) fn acquire() -> io::Result<Self> {
        let name: Vec<u16> = "Global\\KermariaOpenVpnFixedDevTunnelV2"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        let code = unsafe { GetLastError() };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let owner = Self(handle);
        // Un objet préexistant est toujours un refus, y compris après abandon.
        if code == 183 {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(owner)
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

pub(super) struct Admission {
    _owner: Owner,
    _secret_pin: PinnedFile,
    _anchor_pin: PinnedFile,
    anchor: Vec<u8>,
    store: RevisionStore,
    path: PathBuf,
    certificate: Vec<u8>,
    selected: OpenVpnTunnelGrant,
    pub(super) binding: crate::engine_binding::PolicyBinding,
    last_time: u64,
    state: PathBuf,
    active: Option<File>,
}

fn load(
    path: &Path,
    anchor: &[u8],
    store: &mut RevisionStore,
    time: u64,
    deadline: Instant,
) -> io::Result<VerifiedPolicy> {
    // Ouvrir et épingler un seul fichier enveloppe : pas de mélange doc/signature.
    let (_pin, bytes) = read(path, 1_500_000, deadline)?;
    let envelope: Envelope = serde_json::from_slice(&bytes).map_err(|_| denied())?;
    let document = STANDARD.decode(&envelope.document).map_err(|_| denied())?;
    let sig = STANDARD.decode(&envelope.signature).map_err(|_| denied())?;
    VerifiedPolicy::verify_and_commit(&document, &sig, anchor, "LAB_ONLY", time, store)
        .map_err(|_| denied())
}

impl Admission {
    pub(super) fn open(
        root: &Path,
        anchor_path: &Path,
        certificate: Vec<u8>,
        deadline: Instant,
    ) -> io::Result<(Self, Grant)> {
        let state = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(denied)?)
            .join("KvpOpenVpnPolicyState");
        Self::open_state(root, anchor_path, certificate, state, deadline)
    }

    fn open_state(
        root: &Path,
        anchor_path: &Path,
        certificate: Vec<u8>,
        state: PathBuf,
        deadline: Instant,
    ) -> io::Result<(Self, Grant)> {
        let owner = Owner::acquire()?;
        let (anchor_pin, anchor) = read(anchor_path, 32, deadline)?;
        if state.join("active").try_exists()? || anchor.len() != 32 {
            return Err(denied());
        }
        let (secret_pin, mut secret) = read(&state.join("journal.secret"), 32, deadline)?;
        if secret.len() != 32 {
            secret.fill(0);
            return Err(denied());
        }
        // Préprovisionné sous ACL DEV : jamais de réinitialisation du journal.
        let store_result =
            RevisionStore::open(&state.join("revisions"), "LAB_ONLY", &anchor, &secret);
        secret.fill(0);
        let mut store = store_result.map_err(|_| denied())?;
        let time = now()?;
        let path = root.join("current-policy.json");
        let policy = load(&path, &anchor, &mut store, time, deadline)?;
        let matches: Vec<_> = ["openvpn-dev-1", "openvpn-dev-2"]
            .iter()
            .filter_map(|id| {
                policy
                    .authorize_openvpn_tunnel(id, &certificate, time, &store)
                    .ok()
            })
            .collect();
        if matches.len() != 1 {
            return Err(denied());
        }
        let selected = matches[0].clone();
        let binding = crate::engine_binding::PolicyBinding {
            organization: policy.policy().organization_id.clone(),
            revision: policy.policy().revision,
            document_sha256: crate::windows_tunnel_grant::hash(policy.document()),
            grant: selected.clone(),
        };
        let grant = Grant {
            scope: "KVP_OPENVPN_WINDOWS_TUNNEL_LAB_V1".into(),
            organization: "LAB_ONLY".into(),
            permission: "fixed-private-p2p-no-forwarding".into(),
            role: selected.role,
            vm_id: Grant::vm(selected.role).into(),
            guest: Grant::guest(selected.role).into(),
            tap_guid: Grant::tap(selected.role).into(),
            image_sha256: selected.image_sha256.clone(),
            config_sha256: selected.config_sha256.clone(),
            own_cert_sha256: selected.certificate_sha256.clone(),
            peer_cert_sha256: selected.peer_certificate_sha256.clone(),
            issued: selected.issued_at,
            expires: selected.expires_at,
            nonce: selected.nonce.clone(),
            dns: vec![],
        };
        grant.validate(time)?;
        Ok((
            Self {
                _owner: owner,
                _secret_pin: secret_pin,
                _anchor_pin: anchor_pin,
                anchor,
                store,
                path,
                certificate,
                selected,
                binding,
                last_time: time,
                state,
                active: None,
            },
            grant,
        ))
    }

    /// Témoin durable avant CreateProcess. Après crash ou teardown incertain,
    /// il reste présent et interdit toute nouvelle admission : pas de reprise déduite.
    pub(super) fn arm(&mut self) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .access_mode(0xC0010000)
            .share_mode(0)
            .custom_flags(0x0020_0000)
            .open(self.state.join("active"))?;
        file.write_all(self.selected.nonce.as_bytes())?;
        file.sync_all()?;
        self.active = Some(file);
        Ok(())
    }

    /// Retirer l'objet exact détenu, seulement après récolte vérifiée du Job.
    pub(super) fn complete(&mut self) -> io::Result<()> {
        if let Some(file) = self.active.as_ref() {
            let delete: u8 = 1;
            if unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle(),
                    4,
                    (&delete as *const u8).cast(),
                    1,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            drop(self.active.take());
        }
        Ok(())
    }

    pub(super) fn check(&mut self, deadline: Instant) -> io::Result<()> {
        let time = now()?;
        if time < self.last_time {
            return Err(denied());
        }
        self.last_time = time;
        let policy = load(&self.path, &self.anchor, &mut self.store, time, deadline)?;
        let current = policy
            .authorize_openvpn_tunnel(
                &self.selected.provider_id,
                &self.certificate,
                time,
                &self.store,
            )
            .map_err(|_| denied())?;
        if current != &self.selected {
            return Err(denied());
        }
        self.binding.revision = policy.policy().revision;
        self.binding.document_sha256 = crate::windows_tunnel_grant::hash(policy.document());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use serde_json::{json, Value};
    use std::time::Duration;

    #[test]
    fn native_owner_child() {
        if std::env::var("KVP_POLICY_OWNER_CHILD").as_deref() == Ok("LAB_ONLY") {
            assert!(matches!(Owner::acquire(), Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        }
    }

    #[test]
    fn windows_owner_is_exclusive_and_released_on_drop() {
        let owner = Owner::acquire().unwrap();
        assert!(matches!(Owner::acquire(), Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_community_held::tunnel::policy::tests::native_owner_child",
            ])
            .env("KVP_POLICY_OWNER_CHILD", "LAB_ONLY")
            .output()
            .unwrap();
        assert!(output.status.success());
        drop(owner);
        assert!(Owner::acquire().is_ok());
        native_policy_files_and_crash_marker();
    }

    fn publish(path: &Path, doc: &Value, pair: &Ed25519KeyPair) {
        let bytes = serde_json::to_vec(doc).unwrap();
        let envelope = json!({"document": STANDARD.encode(&bytes),
            "signature":STANDARD.encode(pair.sign(&bytes).as_ref())});
        std::fs::write(path, serde_json::to_vec(&envelope).unwrap()).unwrap();
    }

    fn native_policy_files_and_crash_marker() {
        // Fichiers/verrous/API Windows réels ; certificats, signer et politique fixtures.
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let root = std::env::temp_dir().join(format!(
            "kvp-policy-state-{}-{}",
            std::process::id(),
            now().unwrap()
        ));
        std::fs::create_dir(&root).unwrap();
        let anchor = root.join("anchor.pub");
        let path = root.join("current-policy.json");
        std::fs::write(&anchor, pair.public_key().as_ref()).unwrap();
        std::fs::write(root.join("journal.secret"), [7; 32]).unwrap();
        std::fs::write(root.join("revisions"), []).unwrap();
        let time = now().unwrap();
        let mut doc = json!({"version":2,"lab_only":true,"organization_id":"LAB_ONLY","revision":1,
            "issued_at":time-1,"expires_at":time+60,"max_sessions":2,"queue_capacity":4,
            "bindings":[{"certificate_der":[1],"organization_id":"LAB_ONLY","hub_id":"dev","port_id":1,"vlan_id":125,"source_mac":[2,0,0,0,0,1]},
                {"certificate_der":[2],"organization_id":"LAB_ONLY","hub_id":"dev","port_id":2,"vlan_id":125,"source_mac":[2,0,0,0,0,2]}],
            "rules":[{"organization_id":"LAB_ONLY","hub_id":"dev","from_port":1,"to_port":2},
                {"organization_id":"LAB_ONLY","hub_id":"dev","from_port":2,"to_port":1}],
            "revoked_subjects":[],"openvpn_tunnels":[{"provider_id":"openvpn-dev-1","hub_id":"dev","port_id":1,"peer_port_id":2,
                "certificate_sha256":kvp_policy::fingerprint(&[1]),"peer_certificate_sha256":kvp_policy::fingerprint(&[2]),
                "role":1,"image_sha256":crate::windows_tunnel_grant::IMAGE_HASH,"config_sha256":"aa".repeat(32),
                "connected_subnet":"10.253.125.0/30","nonce":"bb".repeat(32),"issued_at":time-1,"expires_at":time+60}]});
        publish(&path, &doc, &pair);
        let deadline = Instant::now() + Duration::from_secs(10);
        std::fs::write(root.join("journal.secret"), [7; 31]).unwrap();
        assert!(
            matches!(Admission::open_state(&root, &anchor, vec![1], root.clone(), deadline),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        std::fs::write(root.join("journal.secret"), [7; 32]).unwrap();
        let (mut a, _) =
            Admission::open_state(&root, &anchor, vec![1], root.clone(), deadline).unwrap();
        a.check(deadline).unwrap();
        a.arm().unwrap();
        assert!(root.join("active").exists());
        a.complete().unwrap();
        assert!(!root.join("active").exists());
        // Job natif + témoin réel : un ACK moteur faux doit laisser la reprise
        // fermée même si le processus a été effectivement récolté.
        let mut engine = crate::engine_binding::tests::TestAuthority::new(a.binding.clone());
        let service = engine.state.clone();
        let mut binding =
            crate::engine_binding::Binding::open(&mut engine, a.binding.clone(), deadline).unwrap();
        a.arm().unwrap();
        let child = crate::windows_community_held::native::Process::binding_test_child().unwrap();
        binding
            .advance(
                crate::engine_binding::Stage::Suspended,
                child
                    .binding_identity(&std::env::current_exe().unwrap())
                    .unwrap(),
                None,
                deadline,
            )
            .unwrap();
        child.resume().unwrap();
        let mut controller = super::super::Admission {
            policy: Some(a),
            engine: Some(binding),
        };
        service.borrow_mut().revoked = true;
        assert!(controller.check(deadline).is_err());
        service.borrow_mut().bad_ack = true;
        assert!(controller.stop_and_record(&child).is_err());
        assert!(child.live().is_err());
        assert!(root.join("active").exists());
        drop(controller);
        assert!(Admission::open_state(&root, &anchor, vec![1], root.clone(), deadline).is_err());
        // Retrait du seul témoin synthétique créé par ce test, après ses assertions.
        // Le contrôleur ne possède aucune voie équivalente de récupération.
        std::fs::remove_file(root.join("active")).unwrap();
        let (a, _) =
            Admission::open_state(&root, &anchor, vec![1], root.clone(), deadline).unwrap();
        // Raccordement réel au lecteur de politique/au journal Windows ; seul
        // le service moteur est doublé. Le digest porte les octets signés exacts.
        let mut engine = crate::engine_binding::tests::TestAuthority::new(a.binding.clone());
        assert_eq!(
            a.binding.document_sha256,
            crate::windows_tunnel_grant::hash(&serde_json::to_vec(&doc).unwrap())
        );
        let binding =
            crate::engine_binding::Binding::open(&mut engine, a.binding.clone(), deadline).unwrap();
        let mut controller = super::super::Admission {
            policy: Some(a),
            engine: Some(binding),
        };
        controller.check(deadline).unwrap();
        // Révocation publiée dans le vrai fichier, sans redémarrer Admission.
        doc["revision"] = json!(2);
        doc["openvpn_tunnels"] = json!([]);
        doc["revoked_subjects"] = json!([kvp_policy::fingerprint(&[2])]);
        publish(&path, &doc, &pair);
        assert_eq!(
            controller.check(deadline).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(controller);
        // Nouveau grant signé, puis simulation d'une sortie sans complete().
        doc["revision"] = json!(3);
        doc["revoked_subjects"] = json!([]);
        let mut grant = json!({"provider_id":"openvpn-dev-1","hub_id":"dev","port_id":1,"peer_port_id":2,
            "certificate_sha256":kvp_policy::fingerprint(&[1]),"peer_certificate_sha256":kvp_policy::fingerprint(&[2]),
            "role":1,"image_sha256":crate::windows_tunnel_grant::IMAGE_HASH,"config_sha256":"aa".repeat(32),
            "connected_subnet":"10.253.125.0/30","nonce":"cc".repeat(32),"issued_at":time-1,"expires_at":time+60});
        doc["openvpn_tunnels"] = json!([grant.take()]);
        publish(&path, &doc, &pair);
        let (mut a, _) =
            Admission::open_state(&root, &anchor, vec![1], root.clone(), deadline).unwrap();
        a.arm().unwrap();
        drop(a);
        assert!(root.join("active").exists());
        assert!(Admission::open_state(&root, &anchor, vec![1], root.clone(), deadline).is_err());
        // Seulement les fichiers exacts créés par ce test dans son répertoire neuf.
        for name in [
            "active",
            "anchor.pub",
            "journal.secret",
            "revisions",
            "current-policy.json",
        ] {
            std::fs::remove_file(root.join(name)).unwrap();
        }
        std::fs::remove_dir(root).unwrap();
    }
}
