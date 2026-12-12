//! Mot de passe éphémère management dans une nouvelle ressource à DACL protégée.
//! Aucun chemin ni contenu n'est journalisé. Nettoyage seulement des deux noms détenus.
use crate::windows_community_process::wide;
use ring::rand::{SecureRandom, SystemRandom};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Instant;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateDirectoryW(name: *const u16, attributes: *const SecurityAttributes) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

pub(super) struct Password {
    pub(super) path: PathBuf,
    bytes: [u8; 65],
    file: Option<File>,
    directory: Option<File>,
    root: PathBuf,
    parents: Vec<File>,
}
impl Password {
    pub(super) fn create(deadline: Instant) -> io::Result<Self> {
        crate::windows_image::check_deadline(deadline)?;
        let mut random = [0u8; 48];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("OS randomness unavailable"))?;
        let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let root = std::env::temp_dir().join(format!("kvp-community-held-{}", hex(&random[..16])));
        let path = root.join("management-password");
        // OWNER RIGHTS, SYSTEM uniquement ; héritage des fichiers/répertoires.
        // Attributs appliqués par CreateDirectoryW, pas de fenêtre Set-Acl après création.
        let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        struct Descriptor(*mut c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
        let descriptor = Descriptor(descriptor);
        let attributes = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: descriptor.0,
            inherit: 0,
        };
        if unsafe { CreateDirectoryW(wide(&root).as_ptr(), &attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut password = Self {
            path,
            root,
            bytes: [0; 65],
            file: None,
            directory: None,
            parents: Vec::new(),
        };
        password.directory = Some(
            OpenOptions::new()
                .access_mode(0x81)
                .share_mode(3)
                .custom_flags(0x0220_0000)
                .open(&password.root)?,
        );
        // Validation des ancêtres via PinnedFile après écriture ; pas de reparse accepté.
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(1)
            .open(&password.path)?;
        password.bytes[..64].copy_from_slice(hex(&random[16..]).as_bytes());
        password.bytes[64] = b'\n';
        random.fill(0);
        file.write_all(&password.bytes)?;
        file.sync_all()?;
        password.file = Some(file);
        // Le handle écrivain détenu empêche volontairement un second PinnedFile.
        // Ancêtres contrôlés séparément par ouverture sans suivi, avant lancement.
        let mut ancestors = Vec::new();
        let paths: Vec<_> = password.root.ancestors().collect();
        for path in paths.into_iter().rev() {
            let directory = OpenOptions::new()
                .access_mode(0x81)
                .share_mode(3)
                .custom_flags(0x0220_0000)
                .open(path)?;
            use std::os::windows::fs::MetadataExt;
            if directory.metadata()?.file_attributes() & 0x400 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "reparse secret parent",
                ));
            }
            ancestors.push(directory);
        }
        // Les parents sont déjà non remplaçables par notre compte jusqu'au lancement ;
        // conserver aussi ces handles dans le gardien pour couvrir toute la session.
        password.parents = ancestors;
        crate::windows_image::check_deadline(deadline)?;
        Ok(password)
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(super) fn remove(&mut self) -> io::Result<()> {
        self.file.take();
        if self.path.exists() {
            std::fs::remove_file(&self.path)?;
        }
        self.directory.take();
        self.parents.clear();
        if self.root.exists() {
            std::fs::remove_dir(&self.root)?;
        }
        self.bytes.fill(0);
        Ok(())
    }
}
impl Drop for Password {
    fn drop(&mut self) {
        let _ = self.remove();
        for byte in &mut self.bytes {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetFileSecurityW(
            path: *const u16,
            information: u32,
            descriptor: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *const c_void,
            revision: u32,
            information: u32,
            text: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
    }
    fn dacl(path: &std::path::Path) -> String {
        let mut buffer = vec![0usize; 8192];
        let mut needed = 0;
        assert_ne!(
            unsafe {
                GetFileSecurityW(
                    wide(path).as_ptr(),
                    4,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * std::mem::size_of::<usize>()) as u32,
                    &mut needed,
                )
            },
            0
        );
        let mut text = std::ptr::null_mut();
        let mut length = 0;
        assert_ne!(
            unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    buffer.as_ptr().cast(),
                    1,
                    4,
                    &mut text,
                    &mut length,
                )
            },
            0
        );
        let result = unsafe {
            String::from_utf16_lossy(std::slice::from_raw_parts(text, length as usize - 1))
        };
        unsafe {
            LocalFree(text.cast());
        }
        result
    }
    #[test]
    fn native_secret_dacl_has_only_system_and_owner_and_unwind_removes_it() {
        let password =
            Password::create(Instant::now() + std::time::Duration::from_secs(5)).unwrap();
        let root = password.root.clone();
        for path in [&password.root, &password.path] {
            let acl = dacl(path);
            assert_eq!(acl.matches("(A;").count(), 2);
            assert!(acl.contains(";;;SY)"));
            assert!(acl.contains(";;;OW)"));
        }
        assert!(dacl(&root).starts_with("D:P"));
        assert!(std::panic::catch_unwind(|| {
            let _guard = password;
            panic!("LAB_ONLY unwind");
        })
        .is_err());
        assert!(!root.exists());
    }
}
