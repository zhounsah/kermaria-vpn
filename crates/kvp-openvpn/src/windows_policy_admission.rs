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
        let owner = Owner::acquire()?;
        let (anchor_pin, anchor) = read(anchor_path, 32, deadline)?;
        let state = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or_else(denied)?)
            .join("KvpOpenVpnPolicyState");
        let (secret_pin, mut secret) = read(&state.join("journal.secret"), 32, deadline)?;
        if state.join("active").try_exists()? {
            return Err(denied());
        }
        if anchor.len() != 32 || secret.len() != 32 {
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_owner_is_exclusive_and_released_on_drop() {
        let owner = Owner::acquire().unwrap();
        assert!(matches!(Owner::acquire(), Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
        drop(owner);
        assert!(Owner::acquire().is_ok());
    }
}
