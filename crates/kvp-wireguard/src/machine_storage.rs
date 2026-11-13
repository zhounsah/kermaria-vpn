//! LAB_ONLY: machine-storage capability gate for the WireGuard replay journal.
//!
//! A machine DPAPI blob can be decrypted by any local user who can read it.
//! A file ACL alone does not establish safe traversal or identity of every
//! parent directory, nor protect against replacement between checks. Until a
//! handle-based protected-path implementation and its native tests exist, this
//! capability must remain unavailable. DPAPI does not provide an external
//! monotonic anchor and does not protect against a full machine snapshot.
use crate::proof::GuardError;

/// Fail closed until protection of the entire path and object lifetimes is
/// demonstrated. This does not open a file, decrypt a blob, or configure a VPN.
pub fn require_machine_storage() -> Result<(), GuardError> {
    Err(GuardError)
}

// Conservative exact allowlist for the native handle inspection prototype. It
// cannot itself authorize use: handles, parents and replacement must be bound.
#[cfg(any(windows, test))]
fn accepts_sddl(s: &str) -> bool {
    matches!(
        s,
        "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
            | "O:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)"
            | "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)"
            | "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"
    )
}

#[cfg(windows)]
#[allow(dead_code)]
mod native {
    use super::accepts_sddl;
    use std::{ffi::c_void, fs::File, os::windows::io::AsRawHandle, ptr};
    type Handle = *mut c_void;
    #[repr(C)]
    struct Blob {
        size: u32,
        data: *mut u8,
    }
    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            input: *const Blob,
            description: *const u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const Blob,
            description: *mut *mut u16,
            entropy: *const Blob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn GetSecurityInfo(
            handle: Handle,
            kind: u32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *const c_void,
            revision: u32,
            info: u32,
            text: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }
    struct Local(*mut c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    /// Secret bytes are neither printable nor cloneable and are cleared on drop.
    pub(super) struct Secret([u8; 32]);
    impl Drop for Secret {
        fn drop(&mut self) {
            for b in &mut self.0 {
                unsafe {
                    ptr::write_volatile(b, 0);
                }
            }
        }
    }
    fn clear(bytes: &mut [u8]) {
        for b in bytes {
            unsafe {
                ptr::write_volatile(b, 0);
            }
        }
    }
    const UI_FORBIDDEN: u32 = 1;
    const LOCAL_MACHINE: u32 = 4;
    const MAX_BLOB: usize = 16_384;

    // These primitives do not authorize file I/O or expose a production path.
    pub(super) fn protect(key: &[u8; 32]) -> Result<Vec<u8>, ()> {
        if *key == [0; 32] {
            return Err(());
        }
        let input = Blob {
            size: 32,
            data: key.as_ptr() as *mut u8,
        };
        let mut output = Blob {
            size: 0,
            data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                UI_FORBIDDEN | LOCAL_MACHINE,
                &mut output,
            )
        };
        let _memory = Local(output.data.cast());
        if ok == 0 || output.data.is_null() || output.size == 0 || output.size as usize > MAX_BLOB {
            return Err(());
        }
        Ok(unsafe { std::slice::from_raw_parts(output.data, output.size as usize) }.to_vec())
    }
    pub(super) fn unprotect(encoded: &[u8]) -> Result<Secret, ()> {
        if encoded.is_empty() || encoded.len() > MAX_BLOB {
            return Err(());
        }
        let input = Blob {
            size: encoded.len() as u32,
            data: encoded.as_ptr() as *mut u8,
        };
        let mut output = Blob {
            size: 0,
            data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                UI_FORBIDDEN,
                &mut output,
            )
        };
        let _memory = Local(output.data.cast());
        if output.data.is_null() {
            return Err(());
        }
        if output.size as usize > MAX_BLOB {
            return Err(());
        }
        let bytes = unsafe { std::slice::from_raw_parts_mut(output.data, output.size as usize) };
        let mut key = [0; 32];
        if ok != 0 && bytes.len() == 32 {
            key.copy_from_slice(bytes);
        }
        clear(bytes);
        if ok == 0 || output.size != 32 || key == [0; 32] {
            clear(&mut key);
            return Err(());
        }
        Ok(Secret(key))
    }
    /// Inspect only this already-open handle; a successful result is never a
    /// proof that its path, ancestors or identity are safe for journal use.
    pub(super) fn inspect_handle(file: &File) -> Result<(), ()> {
        use std::os::windows::fs::MetadataExt;
        if file.metadata().map_err(|_| ())?.file_attributes() & 0x400 != 0 {
            return Err(());
        }
        let mut sd = ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                1,
                5,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_memory = Local(sd);
        if status != 0 || sd.is_null() {
            return Err(());
        }
        let mut text = ptr::null_mut();
        let mut length = 0u32;
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 5, &mut text, &mut length)
        };
        let _text_memory = Local(text.cast());
        if ok == 0 || text.is_null() || length == 0 || length > 4096 {
            return Err(());
        }
        let chars = unsafe { std::slice::from_raw_parts(text, length as usize) };
        let chars = chars.strip_suffix(&[0]).unwrap_or(chars);
        let s = String::from_utf16(chars).map_err(|_| ())?;
        if accepts_sddl(&s) {
            Ok(())
        } else {
            Err(())
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn machine_dpapi_roundtrip_and_corruption() {
            let input = [71; 32];
            let mut blob = protect(&input).unwrap();
            assert!(unprotect(&blob).is_ok());
            // These bytes are a synthetic fixture, not an operational key.
            assert_eq!(unprotect(&blob).unwrap().0, input);
            let last = blob.len() - 1;
            blob[last] ^= 0x80;
            assert!(unprotect(&blob).is_err());
            assert!(unprotect(&[]).is_err());
            assert!(protect(&[0; 32]).is_err());
        }
        #[test]
        fn native_acl_inspection_on_held_file_does_not_enable_store() {
            let path = std::env::temp_dir().join(format!("kvp-wg-acl-test-{}", std::process::id()));
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            // The temporary directory's inherited ACL is environment-dependent.
            let _inspection = inspect_handle(&file);
            assert!(super::super::require_machine_storage().is_err());
            drop(file);
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_untrusted_or_incomplete_acl_forms() {
        assert!(accepts_sddl("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"));
        for s in [
            "",
            "O:SYD:",
            "O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)",
            "O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)",
            "O:SYD:P(A;;FA;;;WD)",
            "O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)",
        ] {
            assert!(!accepts_sddl(s));
        }
        assert!(require_machine_storage().is_err());
    }
}
