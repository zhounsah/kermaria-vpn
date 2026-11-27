//! Windows CurrentUser issuer custody. This is not an HSM: the key is available
//! in process memory to the caller and DPAPI does not protect against code
//! running as the same user, a local administrator, or a compromised OS.
//! `ring` does not expose mutable access to its generated PKCS#8 Document or
//! Ed25519KeyPair internals; their erasure cannot be guaranteed by this module.
//!
//! The directory must already exist. We accept only local, absolute drive paths,
//! hold every directory open without delete sharing, reject reparse points and
//! hard-linked files, and inspect security descriptors on the held handles.
//! Ancestors may also trust the local Administrators group and TrustedInstaller;
//! other principals must not have effective delete, delete-child, ownership or
//! DACL-changing rights. Creating unrelated children is permitted. The immediate parent and
//! file additionally permit allow ACEs only for those two SIDs. Unknown ACEs,
//! null DACLs and inherited/complex arrangements we cannot prove safe are
//! rejected. This deliberately rejects many normal Windows installations.
//! The caller must provision and maintain the directory; we never alter its ACL.

use std::path::Path;

/// Run a checkpoint transaction in an explicitly provisioned private directory.
/// All paths inside this directory are fixed by the implementation.
pub(super) fn with_checkpoint_store<T>(
    root: &Path,
    action: impl FnOnce(&str, &[u8], &[u8], &[u8]) -> Result<(Option<Vec<u8>>, T), super::Error>,
) -> Result<T, super::Error> {
    platform::with_checkpoint_store(root, action)
}

pub fn create(path: &Path, approval: &super::ApprovedAction) -> Result<Vec<u8>, super::Error> {
    if !matches!(approval.operation(), super::Operation::CreateIssuer) {
        return Err(super::Error::Approval);
    }
    approval.ensure_current()?;
    platform::create(path, approval)
}

/// Read-only preflight before the caller creates a public-key output. Creation
/// repeats these checks while holding the protected directory handles.
pub fn validate_new_issuer_storage(path: &Path, approval: &super::ApprovedAction) -> Result<(), super::Error> {
    if !matches!(approval.operation(), super::Operation::CreateIssuer) { return Err(super::Error::Approval); }
    approval.ensure_current()?;
    platform::validate_new_issuer_storage(path, approval)
}

pub fn with_key<T>(
    path: &Path,
    approval: &super::ApprovedAction,
    use_key: impl FnOnce(&ring::signature::Ed25519KeyPair) -> Result<T, super::Error>,
) -> Result<T, super::Error> {
    if matches!(approval.operation(), super::Operation::CreateIssuer) {
        return Err(super::Error::Approval);
    }
    let expected = approval.public_key_sha256().ok_or(super::Error::Approval)?;
    approval.ensure_current()?;
    platform::with_key(path, expected, approval, use_key)
}

/// Serialize a publication transaction using an existing protected lock file.
/// Every publisher must use the same path and hold it through enumeration,
/// signing and publication. This is not an independent rollback checkpoint.
pub fn with_publication_store<T>(
    lock_path: &Path,
    approval: &super::ApprovedAction,
    action: impl FnOnce() -> Result<T, super::Error>,
) -> Result<T, super::Error> {
    if !matches!(
        approval.operation(),
        super::Operation::Genesis | super::Operation::Advance | super::Operation::RecoverExpired
    ) {
        return Err(super::Error::Approval);
    }
    approval.ensure_current()?;
    platform::with_publication_store(lock_path, approval, action)
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;
    pub fn with_checkpoint_store<T>(_: &Path, _: impl FnOnce(&str, &[u8], &[u8], &[u8]) -> Result<(Option<Vec<u8>>, T), super::super::Error>) -> Result<T, super::super::Error> {
        Err(super::super::Error::Storage)
    }
    pub fn validate_new_issuer_storage(_: &Path, _: &super::super::ApprovedAction) -> Result<(), super::super::Error> {
        Err(super::super::Error::Storage)
    }
    pub fn create(
        _: &Path,
        _: &super::super::ApprovedAction,
    ) -> Result<Vec<u8>, super::super::Error> {
        Err(super::super::Error::Storage)
    }
    pub fn with_key<T>(
        _: &Path,
        _: &str,
        _: &super::super::ApprovedAction,
        _: impl FnOnce(&ring::signature::Ed25519KeyPair) -> Result<T, super::super::Error>,
    ) -> Result<T, super::super::Error> {
        Err(super::super::Error::Storage)
    }
    pub fn with_publication_store<T>(
        _: &Path,
        _: &super::super::ApprovedAction,
        _: impl FnOnce() -> Result<T, super::super::Error>,
    ) -> Result<T, super::super::Error> {
        Err(super::super::Error::Storage)
    }
}

#[cfg(windows)]
mod platform {
    use super::super::Error;
    use ring::{
        digest,
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };
    use std::{
        ffi::c_void,
        fs::{File, OpenOptions},
        io::{Read, Write},
        mem::{size_of, zeroed},
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle}},
        path::{Component, Path, PathBuf},
        ptr,
    };

    type Handle = *mut c_void;
    const INVALID: Handle = -1isize as Handle;
    const READ_CONTROL: u32 = 0x0002_0000;
    const ATTRIBUTES: u32 = 0x80;
    const OPEN_REPARSE: u32 = 0x0020_0000;
    const BACKUP: u32 = 0x0200_0000;
    const REPARSE: u32 = 0x400;
    const DIRECTORY: u32 = 0x10;
    // Ancestors may permit unrelated child creation, but not deletion or
    // replacement of a path component, or alteration of its owner/DACL.
    const ANCESTOR_DANGEROUS: u32 = 0x500D_0040;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    const ENTROPY: &[u8] = b"KERMARIA-PROD-ISSUER-1";
    const MAX_BLOB: u64 = 16 * 1024;

    #[repr(C)]
    struct Blob {
        len: u32,
        data: *mut u8,
    }
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit_handle: i32,
    }
    #[repr(C)]
    struct Acl {
        revision: u8,
        pad: u8,
        size: u16,
        count: u16,
        pad2: u16,
    }
    #[repr(C)]
    struct AceHeader {
        kind: u8,
        flags: u8,
        size: u16,
    }
    #[repr(C)]
    struct FileInfo {
        attributes: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
        #[cfg(test)]
        fn CreateDirectoryW(path: *const u16, security: *const c_void) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(ptr: *mut c_void) -> *mut c_void;
        fn GetCurrentProcess() -> Handle;
        fn GetCurrentThread() -> Handle;
        fn GetLastError() -> u32;
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetFileInformationByHandle(handle: Handle, info: *mut FileInfo) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn OpenThreadToken(
            thread: Handle,
            access: u32,
            open_as_self: i32,
            token: *mut Handle,
        ) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            length: u32,
            needed: *mut u32,
        ) -> i32;
        fn CreateWellKnownSid(
            kind: u32,
            domain: *mut c_void,
            sid: *mut c_void,
            size: *mut u32,
        ) -> i32;
        fn EqualSid(a: *const c_void, b: *const c_void) -> i32;
        fn GetSecurityInfo(
            handle: Handle,
            object: u32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut Acl,
            sacl: *mut *mut Acl,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            sd: *const c_void,
            control: *mut u16,
            revision: *mut u32,
        ) -> i32;
        fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> i32;
        fn IsValidSid(sid: *const c_void) -> i32;
        fn GetLengthSid(sid: *const c_void) -> u32;
        fn ConvertStringSidToSidW(string: *const u16, sid: *mut *mut c_void) -> i32;
        fn ConvertSidToStringSidW(sid: *const c_void, string: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(string: *const u16, revision: u32, descriptor: *mut *mut c_void, size: *mut u32) -> i32;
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

    struct OwnedHandle(Handle);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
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
    // Wipe DPAPI's returned plaintext before LocalFree, including on errors.
    struct DpapiOutput {
        blob: Blob,
        secret: bool,
    }
    impl Drop for DpapiOutput {
        fn drop(&mut self) {
            unsafe {
                if !self.blob.data.is_null() {
                    if self.secret {
                        for i in 0..self.blob.len as usize {
                            ptr::write_volatile(self.blob.data.add(i), 0);
                        }
                    }
                    LocalFree(self.blob.data.cast());
                }
            }
        }
    }
    impl DpapiOutput {
        fn bytes(&self) -> &[u8] {
            unsafe { std::slice::from_raw_parts(self.blob.data, self.blob.len as usize) }
        }
    }

    struct Identity {
        token_user: Vec<usize>,
        system: Vec<usize>,
        administrators: Vec<usize>,
        trusted_installer: Local,
    }
    impl Identity {
        fn current() -> Result<Self, Error> {
            unsafe {
                // Do not silently use process identity during thread impersonation.
                let mut thread = ptr::null_mut();
                if OpenThreadToken(GetCurrentThread(), 8, 1, &mut thread) != 0 {
                    CloseHandle(thread);
                    return Err(Error::Storage);
                }
                if GetLastError() != 1008 {
                    return Err(Error::Storage);
                } // ERROR_NO_TOKEN
                let mut raw = ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), 8, &mut raw) == 0 {
                    return Err(Error::Storage);
                }
                let token = OwnedHandle(raw);
                let mut needed = 0;
                GetTokenInformation(token.0, 1, ptr::null_mut(), 0, &mut needed);
                if needed == 0 || needed > 65536 {
                    return Err(Error::Storage);
                }
                let mut token_user =
                    vec![0usize; (needed as usize + size_of::<usize>() - 1) / size_of::<usize>()];
                if GetTokenInformation(
                    token.0,
                    1,
                    token_user.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                ) == 0
                {
                    return Err(Error::Storage);
                }
                let mut system = vec![0usize; 16];
                let mut size = (system.len() * size_of::<usize>()) as u32;
                if CreateWellKnownSid(22, ptr::null_mut(), system.as_mut_ptr().cast(), &mut size)
                    == 0
                {
                    return Err(Error::Storage);
                } // WinLocalSystemSid
                let mut administrators = vec![0usize; 16];
                let mut size = (administrators.len() * size_of::<usize>()) as u32;
                if CreateWellKnownSid(
                    26,
                    ptr::null_mut(),
                    administrators.as_mut_ptr().cast(),
                    &mut size,
                ) == 0
                {
                    return Err(Error::Storage);
                }
                // The service SID is stable and independent of machine/domain names.
                let trusted_sid: Vec<u16> =
                    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
                        .encode_utf16()
                        .chain(Some(0))
                        .collect();
                let mut trusted = ptr::null_mut();
                if ConvertStringSidToSidW(trusted_sid.as_ptr(), &mut trusted) == 0 {
                    return Err(Error::Storage);
                }
                Ok(Self {
                    token_user,
                    system,
                    administrators,
                    trusted_installer: Local(trusted),
                })
            }
        }
        fn user(&self) -> *const c_void {
            unsafe { *(self.token_user.as_ptr() as *const *const c_void) }
        }
        fn user_sid_string(&self) -> Result<String, Error> {
            unsafe {
                let mut string: *mut u16 = ptr::null_mut();
                if ConvertSidToStringSidW(self.user(), &mut string) == 0 || string.is_null() {
                    return Err(Error::Storage);
                }
                let _allocation = Local(string.cast());
                // SECURITY_MAX_SID_SIZE bounds a canonical SID's string form.
                let mut len = 0usize;
                while len < 256 && *string.add(len) != 0 {
                    len += 1;
                }
                if len == 256 {
                    return Err(Error::Storage);
                }
                String::from_utf16(std::slice::from_raw_parts(string, len)).map_err(|_| Error::Storage)
            }
        }
        fn require_custodian(&self, approved: &str) -> Result<(), Error> {
            if self.user_sid_string()? != approved { return Err(Error::Approval); }
            Ok(())
        }
        fn private_descriptor(&self) -> Result<Local, Error> {
            let sid = self.user_sid_string()?;
            let sddl: Vec<u16> = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)").encode_utf16().chain(Some(0)).collect();
            let mut descriptor = ptr::null_mut();
            if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, ptr::null_mut()) } == 0 || descriptor.is_null() {
                return Err(Error::Storage);
            }
            Ok(Local(descriptor))
        }
        fn trusted(&self, sid: *const c_void) -> bool {
            unsafe {
                !sid.is_null()
                    && (EqualSid(sid, self.user()) != 0
                        || EqualSid(sid, self.system.as_ptr().cast()) != 0)
            }
        }
        fn trusted_ancestor(&self, sid: *const c_void) -> bool {
            unsafe {
                self.trusted(sid)
                    || (!sid.is_null()
                        && (EqualSid(sid, self.administrators.as_ptr().cast()) != 0
                            || EqualSid(sid, self.trusted_installer.0) != 0))
            }
        }
    }

    fn validate(handle: Handle, id: &Identity, directory: bool, strict: bool) -> Result<(), Error> {
        unsafe {
            let mut info: FileInfo = zeroed();
            if GetFileInformationByHandle(handle, &mut info) == 0
                || info.attributes & REPARSE != 0
                || (info.attributes & DIRECTORY != 0) != directory
                || (!directory && info.links != 1)
            {
                return Err(Error::Storage);
            }
            let mut owner = ptr::null_mut();
            let mut dacl: *mut Acl = ptr::null_mut();
            let mut sd = ptr::null_mut();
            if GetSecurityInfo(
                handle,
                1,
                5,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            ) != 0
            {
                return Err(Error::Storage);
            }
            let _sd = Local(sd);
            if sd.is_null()
                || dacl.is_null()
                || !(if strict {
                    id.trusted(owner)
                } else {
                    id.trusted_ancestor(owner)
                })
            {
                return Err(Error::Storage);
            }
            let mut control = 0u16;
            let mut revision = 0u32;
            if GetSecurityDescriptorControl(sd, &mut control, &mut revision) == 0
                || (strict && directory && control & 0x1000 == 0)
            {
                return Err(Error::Storage);
            }
            for index in 0..(*dacl).count as u32 {
                let mut ace: *mut c_void = ptr::null_mut();
                if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
                    return Err(Error::Storage);
                }
                let header = &*(ace as *const AceHeader);
                if header.size < size_of::<AceHeader>() as u16 {
                    return Err(Error::Storage);
                }
                // This ACE has no effect on the ancestor itself. Descendant
                // descriptors, including inherited ACEs, are checked in turn.
                if !strict && header.flags & INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                // Accept ordinary allow ACEs only; refuse conditional/object/deny ACEs.
                if header.kind != 0 || header.size < 16 {
                    return Err(Error::Storage);
                }
                let mask = ptr::read_unaligned((ace as *const u8).add(4) as *const u32);
                let sid = (ace as *const u8).add(8) as *const c_void;
                if IsValidSid(sid) == 0 || GetLengthSid(sid) as usize > header.size as usize - 8 {
                    return Err(Error::Storage);
                }
                let trusted = if strict {
                    id.trusted(sid)
                } else {
                    id.trusted_ancestor(sid)
                };
                if forbidden_allow(strict, trusted, mask) {
                    return Err(Error::Storage);
                }
            }
            Ok(())
        }
    }

    fn forbidden_allow(strict: bool, trusted: bool, mask: u32) -> bool {
        !trusted && (strict || mask & ANCESTOR_DANGEROUS != 0)
    }

    #[cfg(test)]
    #[test]
    fn ancestor_mask_allows_sibling_creation_but_blocks_path_mutation() {
        for mask in [0x2, 0x4, 0x8000_0000, 0x2000_0000] {
            assert!(!forbidden_allow(false, false, mask));
            assert!(forbidden_allow(true, false, mask));
        }
        for mask in [0x40, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000, 0x4000_0000] {
            assert!(forbidden_allow(false, false, mask));
            assert!(!forbidden_allow(false, true, mask));
        }
    }

    fn directories(path: &Path, id: &Identity) -> Result<Vec<OwnedHandle>, Error> {
        let mut parts = path.components();
        let prefix = match parts.next() {
            Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)) => p,
            _ => return Err(Error::Storage),
        };
        if !matches!(parts.next(), Some(Component::RootDir)) {
            return Err(Error::Storage);
        }
        let names: Vec<_> = parts
            .map(|p| match p {
                Component::Normal(n) if safe_name(n) => Ok(n),
                _ => Err(Error::Storage),
            })
            .collect::<Result<_, _>>()?;
        if names.is_empty() {
            return Err(Error::Storage);
        }
        let mut current = PathBuf::from(prefix.as_os_str());
        current.push("\\");
        let root: Vec<u16> = current.as_os_str().encode_wide().chain(Some(0)).collect();
        // A drive-letter path can still refer to a remote mapped drive.
        if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
            return Err(Error::Storage);
        }
        let mut handles = Vec::new();
        for i in 0..names.len() {
            let wide: Vec<u16> = current.as_os_str().encode_wide().chain(Some(0)).collect();
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    READ_CONTROL | ATTRIBUTES,
                    3,
                    ptr::null(),
                    3,
                    OPEN_REPARSE | BACKUP,
                    ptr::null_mut(),
                )
            };
            if raw == INVALID {
                return Err(Error::Storage);
            }
            let handle = OwnedHandle(raw);
            validate(handle.0, id, true, i + 1 == names.len())?;
            handles.push(handle);
            current.push(names[i]);
        }
        Ok(handles)
    }

    fn safe_name(name: &std::ffi::OsStr) -> bool {
        let Some(name) = name.to_str() else {
            return false;
        };
        if name.is_empty()
            || name.ends_with(['.', ' '])
            || name
                .chars()
                .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
        {
            return false;
        }
        let base = name
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        if matches!(
            base.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) {
            return false;
        }
        for prefix in ["COM", "LPT"] {
            if let Some(suffix) = base.strip_prefix(prefix) {
                if matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                ) {
                    return false;
                }
            }
        }
        true
    }

    fn file(path: &Path, id: &Identity, create: bool) -> Result<File, Error> {
        let file = if create {
            // LocalSystem can have Administrators as its default token owner.
            // Supply an explicit owner and protected DACL at creation, before
            // any key exists, rather than accepting or repairing a broad file.
            let descriptor = id.private_descriptor()?;
            let attributes = SecurityAttributes { length: size_of::<SecurityAttributes>() as u32, descriptor: descriptor.0, inherit_handle: 0 };
            let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let raw = unsafe { CreateFileW(name.as_ptr(), 0xC000_0000, 0, (&attributes as *const SecurityAttributes).cast(), 1, OPEN_REPARSE, ptr::null_mut()) };
            if raw == INVALID { return Err(Error::Storage); }
            unsafe { File::from_raw_handle(raw) }
        } else {
            OpenOptions::new().read(true).share_mode(0).custom_flags(OPEN_REPARSE).open(path).map_err(|_| Error::Storage)?
        };
        // Keep validation on the exclusive handle before generating or loading
        // any key. Existing files and directory ACLs are never changed here.
        validate(file.as_raw_handle().cast(), id, false, true)?;
        Ok(file)
    }

    pub fn with_checkpoint_store<T>(
        root: &Path,
        action: impl FnOnce(&str, &[u8], &[u8], &[u8]) -> Result<(Option<Vec<u8>>, T), Error>,
    ) -> Result<T, Error> {
        let id = Identity::current()?;
        let lock_path = root.join("custodian.lock");
        let _directories = directories(&lock_path, &id)?;
        checkpoint_store_locked(root, &id, action)
    }

    fn checkpoint_store_locked<T>(
        root: &Path,
        id: &Identity,
        action: impl FnOnce(&str, &[u8], &[u8], &[u8]) -> Result<(Option<Vec<u8>>, T), Error>,
    ) -> Result<T, Error> {
        use ring::rand::SecureRandom;
        let lock_path = root.join("custodian.lock");
        let _lock = file(&lock_path, &id, false)?;
        let read_private = |name: &str, limit: u64| -> Result<Vec<u8>, Error> {
            let mut input = file(&root.join(name), &id, false)?;
            let mut bytes = Vec::new();
            (&mut input).take(limit + 1).read_to_end(&mut bytes).map_err(|_| Error::Storage)?;
            if bytes.is_empty() || bytes.len() as u64 > limit { return Err(Error::Storage); }
            Ok(bytes)
        };
        let config = read_private("custodian.json", 4096)?;
        let trust = read_private("trust.json", 65536)?;
        let checkpoint = read_private("checkpoint.json", 4096)?;
        let (replacement, result) = action(&id.user_sid_string()?, &config, &trust, &checkpoint)?;
        if let Some(bytes) = replacement {
            let mut nonce = [0u8; 16];
            SystemRandom::new().fill(&mut nonce).map_err(|_| Error::Storage)?;
            let name = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let temporary = root.join(format!("checkpoint-{name}.tmp"));
            let mut output = file(&temporary, &id, true)?;
            output.write_all(&bytes).and_then(|_| output.sync_all()).map_err(|_| Error::Storage)?;
            drop(output);
            let source: Vec<u16> = temporary.as_os_str().encode_wide().chain(Some(0)).collect();
            let target: Vec<u16> = root.join("checkpoint.json").as_os_str().encode_wide().chain(Some(0)).collect();
            // The flushed replacement has a private explicit DACL. WRITE_THROUGH
            // asks Windows to complete the move before reporting success.
            if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), 0x1 | 0x8) } == 0 {
                return Err(Error::Storage);
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    #[test]
    fn checkpoint_store_excludes_concurrent_writers_and_replaces_complete_file() {
        use std::sync::{Arc, Barrier};
        let id = Identity::current().unwrap();
        let root = std::env::temp_dir().join(format!("kvp-checkpoint-fixture-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let descriptor = id.private_descriptor().unwrap();
        let attributes = SecurityAttributes { length: size_of::<SecurityAttributes>() as u32, descriptor: descriptor.0, inherit_handle: 0 };
        let name: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
        assert_ne!(unsafe { CreateDirectoryW(name.as_ptr(), (&attributes as *const SecurityAttributes).cast()) }, 0);
        for (name, contents) in [("custodian.lock", b"lock".as_slice()), ("custodian.json", b"config"), ("trust.json", b"trust"), ("checkpoint.json", b"old")] {
            let mut output = file(&root.join(name), &id, true).unwrap();
            output.write_all(contents).unwrap();
            output.sync_all().unwrap();
        }
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let (worker_root, worker_entered, worker_release) = (root.clone(), entered.clone(), release.clone());
        let worker = std::thread::spawn(move || checkpoint_store_locked(&worker_root, &Identity::current().unwrap(), |_, _, _, checkpoint| {
            assert_eq!(checkpoint, b"old");
            worker_entered.wait();
            worker_release.wait();
            Ok((Some(b"new complete checkpoint".to_vec()), ()))
        }));
        entered.wait();
        assert!(checkpoint_store_locked(&root, &id, |_, _, _, _| Ok((None, ()))).is_err());
        release.wait();
        worker.join().unwrap().unwrap();
        assert_eq!(checkpoint_store_locked(&root, &id, |_, _, _, checkpoint| Ok((None, checkpoint.to_vec()))).unwrap(), b"new complete checkpoint");
        std::fs::remove_file(root.join("trust.json")).unwrap();
        assert!(checkpoint_store_locked(&root, &id, |_, _, _, _| Ok((None, ()))).is_err());
        for name in ["custodian.lock", "custodian.json", "checkpoint.json"] { std::fs::remove_file(root.join(name)).unwrap(); }
        std::fs::remove_dir(root).unwrap();
    }

    #[cfg(test)]
    #[test]
    fn newly_created_file_has_exact_custodian_owner_and_private_dacl() {
        let id = Identity::current().unwrap();
        let name = format!("kvp-custody-acl-fixture-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("empty-private-file");
        let held = file(&path, &id, true).unwrap();
        assert!(file(&path, &id, true).is_err());
        validate(held.as_raw_handle().cast(), &id, false, true).unwrap();
        unsafe {
            let mut owner = ptr::null_mut();
            let mut dacl = ptr::null_mut();
            let mut descriptor = ptr::null_mut();
            assert_eq!(GetSecurityInfo(held.as_raw_handle().cast(), 1, 5, &mut owner, ptr::null_mut(), &mut dacl, ptr::null_mut(), &mut descriptor), 0);
            let _descriptor = Local(descriptor);
            assert_ne!(EqualSid(owner, id.user()), 0);
            let mut control = 0;
            let mut revision = 0;
            assert_ne!(GetSecurityDescriptorControl(descriptor, &mut control, &mut revision), 0);
            assert_ne!(control & 0x1000, 0);
        }
        assert_eq!(held.metadata().unwrap().len(), 0);
        drop(held);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    pub fn validate_new_issuer_storage(path: &Path, approval: &super::super::ApprovedAction) -> Result<(), Error> {
        let id = Identity::current()?;
        id.require_custodian(approval.custodian())?;
        let _held = directories(path, &id)?;
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(Error::Storage),
        }
    }
    fn crypt(input: &[u8], decrypt: bool) -> Result<DpapiOutput, Error> {
        let len = u32::try_from(input.len()).map_err(|_| Error::Storage)?;
        let input = Blob {
            len,
            data: input.as_ptr() as *mut u8,
        };
        let entropy = Blob {
            len: ENTROPY.len() as u32,
            data: ENTROPY.as_ptr() as *mut u8,
        };
        let mut result = DpapiOutput {
            blob: Blob {
                len: 0,
                data: ptr::null_mut(),
            },
            secret: decrypt,
        };
        let ok = unsafe {
            if decrypt {
                CryptUnprotectData(
                    &input,
                    ptr::null_mut(),
                    &entropy,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut result.blob,
                )
            } else {
                CryptProtectData(
                    &input,
                    ptr::null(),
                    &entropy,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    1,
                    &mut result.blob,
                )
            }
        };
        if ok == 0
            || result.blob.data.is_null()
            || result.blob.len == 0
            || u64::from(result.blob.len) > MAX_BLOB
        {
            return Err(Error::Storage);
        }
        Ok(result)
    }

    pub fn create(path: &Path, approval: &super::super::ApprovedAction) -> Result<Vec<u8>, Error> {
        let id = Identity::current()?;
        id.require_custodian(approval.custodian())?;
        let _held = directories(path, &id)?;
        // A failure after create_new leaves an unusable file, intentionally not
        // deleted here: an operator must investigate before retrying.
        let mut file = file(path, &id, true)?;
        approval.ensure_current()?;
        let pkcs8 =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| Error::Signature)?;
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| Error::Signature)?;
        let public = key.public_key().as_ref().to_vec();
        approval.ensure_issuer_allowed(&public)?;
        approval.ensure_current()?;
        let encrypted = crypt(pkcs8.as_ref(), false)?;
        file.write_all(encrypted.bytes())
            .and_then(|_| file.sync_all())
            .map_err(|_| Error::Storage)?;
        Ok(public)
    }
    pub fn with_key<T>(
        path: &Path,
        expected: &str,
        approval: &super::super::ApprovedAction,
        use_key: impl FnOnce(&Ed25519KeyPair) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let id = Identity::current()?;
        id.require_custodian(approval.custodian())?;
        let _held = directories(path, &id)?;
        let mut file = file(path, &id, false)?;
        if file.metadata().map_err(|_| Error::Storage)?.len() > MAX_BLOB {
            return Err(Error::Storage);
        }
        let mut encrypted = Vec::new();
        (&mut file)
            .take(MAX_BLOB + 1)
            .read_to_end(&mut encrypted)
            .map_err(|_| Error::Storage)?;
        if encrypted.is_empty() || encrypted.len() as u64 > MAX_BLOB {
            return Err(Error::Storage);
        }
        approval.ensure_current()?;
        let plaintext = crypt(&encrypted, true)?;
        let key = Ed25519KeyPair::from_pkcs8(plaintext.bytes()).map_err(|_| Error::Signature)?;
        let actual: String = digest::digest(&digest::SHA256, key.public_key().as_ref())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if expected != actual {
            return Err(Error::Trust);
        }
        approval.ensure_current()?;
        use_key(&key)
    }

    pub fn with_publication_store<T>(
        path: &Path,
        approval: &super::super::ApprovedAction,
        action: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        let id = Identity::current()?;
        id.require_custodian(approval.custodian())?;
        let _held_directories = directories(path, &id)?;
        // Open existing only, validate the held file, and retain share_mode(0)
        // through the callback. The caller must never remove or replace it.
        let _held_lock = file(path, &id, false)?;
        approval.ensure_current()?;
        action()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fingerprint,
        production::{ApprovedAction, Error, Operation},
    };
    use std::cell::Cell;
    const HISTORICAL_REVOKED_SUBJECT: &str = "f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0";

    fn approval(operation: Operation) -> ApprovedAction {
        let document = serde_json::json!({
            "version": 2, "mode": "PRODUCTION_NEW_INSTALLATION",
            "operation": operation, "authority_id": "issuer", "organization_id": "org",
            "owner": "owner", "custodian": "custodian", "approved_at": 100,
            "expires_at": 200, "policy_sha256": "1".repeat(64),
            "profile_sha256": "2".repeat(64),
            "public_key_sha256": if operation == Operation::Genesis { Some("3".repeat(64)) } else { None },
            "base_checkpoint": null, "revocation_review_sha256": "4".repeat(64),
            "excluded_authority_sha256": [], "required_revoked_subjects": [HISTORICAL_REVOKED_SUBJECT]
        });
        let bytes = serde_json::to_vec(&document).unwrap();
        ApprovedAction::parse(&bytes, &fingerprint(&bytes), operation, 150).unwrap()
    }

    #[test]
    fn create_rejects_genesis_before_storage_or_key_operations() {
        let approval = approval(Operation::Genesis);
        assert!(matches!(
            create(Path::new(""), &approval),
            Err(Error::Approval)
        ));
    }

    #[test]
    fn with_key_rejects_create_before_storage_or_callback() {
        let approval = approval(Operation::CreateIssuer);
        let called = Cell::new(false);
        let result = with_key(Path::new(""), &approval, |_| {
            called.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(Error::Approval)));
        assert!(!called.get());
    }

    #[test]
    fn publication_store_rejects_create_before_storage_or_callback() {
        let approval = approval(Operation::CreateIssuer);
        let called = Cell::new(false);
        let result = with_publication_store(Path::new(""), &approval, || {
            called.set(true);
            Ok(())
        });
        assert!(matches!(result, Err(Error::Approval)));
        assert!(!called.get());
    }
}
