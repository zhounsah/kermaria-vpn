//! Read-only verification of protected production files. No ACLs are modified.
//! Handles remain open without delete sharing until the entire check completes.
use std::{path::Path, time::Duration};

pub(super) struct RequiredFile<'a> {
    pub path: &'a Path,
    pub confidential: bool,
}

pub(super) fn verify(files: &[RequiredFile<'_>], deadline: Duration) -> Result<(), &'static str> {
    platform::verify(files, deadline)
}

#[cfg(not(windows))]
mod platform {
    use super::*;
    pub(super) fn verify(_: &[RequiredFile<'_>], _: Duration) -> Result<(), &'static str> {
        Err("protected path verification requires Windows")
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        ffi::{c_void, OsStr},
        mem::size_of,
        os::windows::ffi::OsStrExt,
        path::{Component, PathBuf, Prefix},
        ptr,
        time::Instant,
    };

    type Handle = *mut c_void;
    const FAILURE: &str = "commercial protected-path verification failed";
    const TIMEOUT: &str = "protected path verification timed out";
    const INVALID_HANDLE: Handle = -1isize as Handle;
    const MAX_DEPTH: usize = 128;
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    // FileSystemRights.Write includes write data, append, write EA and attributes.
    const WRITE: u32 = 0x116;
    const DELETE: u32 = 0x10000;
    const DELETE_CHILD: u32 = 0x40;
    const WRITE_DAC: u32 = 0x40000;
    const WRITE_OWNER: u32 = 0x80000;
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;

    #[repr(C)]
    struct Acl {
        revision: u8,
        reserved: u8,
        size: u16,
        count: u16,
        reserved2: u16,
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
    unsafe extern "system" {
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
        fn GetDriveTypeW(root: *const u16) -> u32;
        fn GetFileInformationByHandle(handle: Handle, info: *mut FileInfo) -> i32;
        fn GetFileType(handle: Handle) -> u32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: Handle,
            kind: u32,
            information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut Acl,
            sacl: *mut *mut Acl,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> i32;
        fn IsValidAcl(acl: *const Acl) -> i32;
        fn IsValidSecurityDescriptor(descriptor: *const c_void) -> i32;
        fn IsValidSid(sid: *const c_void) -> i32;
        fn GetLengthSid(sid: *const c_void) -> u32;
        fn EqualSid(a: *const c_void, b: *const c_void) -> i32;
        fn ConvertStringSidToSidW(string: *const u16, sid: *mut *mut c_void) -> i32;
    }
    struct Held(Handle);
    impl Drop for Held {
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
    struct Identities {
        system: Local,
        admins: Local,
        installer: Local,
    }
    fn sid(s: &str) -> Result<Local, &'static str> {
        let wide: Vec<u16> = s.encode_utf16().chain(Some(0)).collect();
        let mut out = ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut out) } == 0 || out.is_null() {
            return Err(FAILURE);
        }
        Ok(Local(out))
    }
    impl Identities {
        fn new() -> Result<Self, &'static str> {
            Ok(Self {
                system: sid("S-1-5-18")?,
                admins: sid("S-1-5-32-544")?,
                installer: sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")?,
            })
        }
        unsafe fn trusted(&self, value: *const c_void, ancestor: bool) -> bool {
            unsafe {
                EqualSid(value, self.system.0) != 0
                    || EqualSid(value, self.admins.0) != 0
                    || (ancestor && EqualSid(value, self.installer.0) != 0)
            }
        }
    }
    fn check_time(start: Instant, limit: Duration) -> Result<(), &'static str> {
        if start.elapsed() >= limit {
            Err(TIMEOUT)
        } else {
            Ok(())
        }
    }
    fn safe_name(name: &OsStr) -> bool {
        let Some(s) = name.to_str() else {
            return false;
        };
        if s.is_empty()
            || s.ends_with(['.', ' '])
            || s.chars()
                .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
        {
            return false;
        }
        let base = s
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
            if let Some(n) = base.strip_prefix(prefix) {
                if matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                ) {
                    return false;
                }
            }
        }
        true
    }
    // Generic rights are expanded with the file object generic mapping. In
    // particular GENERIC_WRITE does not grant DELETE_CHILD on ancestors.
    fn dangerous(mut access: u32, ancestor: bool, confidential: bool) -> bool {
        if access & GENERIC_ALL != 0 {
            access |= 0x001f_01ff;
        }
        if access & GENERIC_READ != 0 {
            access |= 0x0012_0089;
        }
        if access & GENERIC_WRITE != 0 {
            access |= 0x0012_0116;
        }
        if access & GENERIC_EXECUTE != 0 {
            access |= 0x0012_00a0;
        }
        let mask = DELETE
            | DELETE_CHILD
            | WRITE_DAC
            | WRITE_OWNER
            | if ancestor { 0 } else { WRITE }
            | if confidential { 0x9 } else { 0 };
        access & mask != 0
    }
    fn open(
        path: &Path,
        directory: bool,
        start: Instant,
        limit: Duration,
    ) -> Result<Held, &'static str> {
        check_time(start, limit)?;
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let h = unsafe {
            CreateFileW(
                name.as_ptr(),
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                3,
                ptr::null(),
                3,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE || h.is_null() {
            return Err(FAILURE);
        }
        let held = Held(h);
        check_time(start, limit)?;
        let mut info: FileInfo = unsafe { std::mem::zeroed() };
        if unsafe { GetFileType(h) } != 1
            || unsafe { GetFileInformationByHandle(h, &mut info) } == 0
            || info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        {
            return Err(FAILURE);
        }
        check_time(start, limit)?;
        Ok(held)
    }
    fn validate(
        handle: Handle,
        id: &Identities,
        ancestor: bool,
        confidential: bool,
        start: Instant,
        limit: Duration,
    ) -> Result<(), &'static str> {
        check_time(start, limit)?;
        let mut owner = ptr::null_mut();
        let mut acl: *mut Acl = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                handle,
                1,
                5,
                &mut owner,
                ptr::null_mut(),
                &mut acl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        let _descriptor = Local(descriptor);
        if status != 0 || descriptor.is_null() || owner.is_null() || acl.is_null() {
            return Err(FAILURE);
        }
        check_time(start, limit)?;
        unsafe {
            if IsValidSecurityDescriptor(descriptor) == 0
                || IsValidAcl(acl) == 0
                || IsValidSid(owner) == 0
                || !id.trusted(owner, ancestor)
            {
                return Err(FAILURE);
            }
            let begin = acl as usize;
            let size = (*acl).size as usize;
            let end = begin.checked_add(size).ok_or(FAILURE)?;
            if size < size_of::<Acl>() {
                return Err(FAILURE);
            }
            for i in 0..u32::from((*acl).count) {
                check_time(start, limit)?;
                let mut raw = ptr::null_mut();
                if GetAce(acl, i, &mut raw) == 0 {
                    return Err(FAILURE);
                }
                let at = raw as usize;
                if at < begin + size_of::<Acl>()
                    || at
                        .checked_add(size_of::<AceHeader>())
                        .filter(|&x| x <= end)
                        .is_none()
                {
                    return Err(FAILURE);
                }
                let header = ptr::read_unaligned(raw as *const AceHeader);
                let ace_end = at
                    .checked_add(header.size as usize)
                    .filter(|&x| x <= end)
                    .ok_or(FAILURE)?;
                if (header.size as usize) < size_of::<AceHeader>() {
                    return Err(FAILURE);
                }
                if header.flags & INHERIT_ONLY_ACE != 0 {
                    continue;
                }
                // An ordinary deny ACE cannot grant access. Other ACE types are
                // rejected: object/callback/conditional grants need extra parsing.
                if header.kind == 1 {
                    continue;
                }
                if header.kind != 0 || header.size < 16 {
                    return Err(FAILURE);
                }
                let bytes = raw as *const u8;
                let access = ptr::read_unaligned(bytes.add(4) as *const u32);
                let sid_ptr = bytes.add(8);
                let available = ace_end - (at + 8);
                if available < 8 {
                    return Err(FAILURE);
                }
                let count = *sid_ptr.add(1) as usize;
                let sid_len = 8usize
                    .checked_add(count.checked_mul(4).ok_or(FAILURE)?)
                    .ok_or(FAILURE)?;
                if count > 15
                    || sid_len > available
                    || IsValidSid(sid_ptr.cast()) == 0
                    || GetLengthSid(sid_ptr.cast()) as usize != sid_len
                {
                    return Err(FAILURE);
                }
                if dangerous(access, ancestor, confidential)
                    && !id.trusted(sid_ptr.cast(), ancestor)
                {
                    return Err(FAILURE);
                }
            }
        }
        check_time(start, limit)
    }
    pub(super) fn verify(files: &[RequiredFile<'_>], limit: Duration) -> Result<(), &'static str> {
        let start = Instant::now();
        check_time(start, limit)?;
        let id = Identities::new()?;
        let mut handles = Vec::new();
        for file in files {
            check_time(start, limit)?;
            // Inspect raw spelling before Components normalizes dot segments.
            let raw: Vec<u16> = file.path.as_os_str().encode_wide().collect();
            if raw.len() < 4
                || !((raw[0] >= 65 && raw[0] <= 90) || (raw[0] >= 97 && raw[0] <= 122))
                || raw[1] != b':' as u16
                || raw[2] != b'\\' as u16
                || raw[3..]
                    .split(|&c| c == b'\\' as u16 || c == b'/' as u16)
                    .any(|part| {
                        part.is_empty()
                            || part == [b'.' as u16]
                            || part == [b'.' as u16, b'.' as u16]
                    })
            {
                return Err(FAILURE);
            }
            let mut components = file.path.components();
            let prefix = match components.next() {
                Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => p,
                _ => return Err(FAILURE),
            };
            if !matches!(components.next(), Some(Component::RootDir)) {
                return Err(FAILURE);
            }
            let names: Vec<_> = components
                .map(|c| match c {
                    Component::Normal(n) if safe_name(n) => Ok(n),
                    _ => Err(FAILURE),
                })
                .collect::<Result<_, _>>()?;
            if names.is_empty() || names.len() > MAX_DEPTH {
                return Err(FAILURE);
            }
            let mut current = PathBuf::from(prefix.as_os_str());
            current.push("\\");
            let root: Vec<u16> = current.as_os_str().encode_wide().chain(Some(0)).collect();
            check_time(start, limit)?;
            if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
                return Err(FAILURE);
            }
            // Open and validate top-down so a verified ancestor cannot be renamed
            // while later descendants are resolved.
            for index in 0..=names.len() {
                if index > 0 {
                    current.push(names[index - 1]);
                }
                let is_file = index == names.len();
                let ancestor = index + 1 < names.len();
                let held = open(&current, !is_file, start, limit)?;
                validate(
                    held.0,
                    &id,
                    ancestor,
                    is_file && file.confidential,
                    start,
                    limit,
                )?;
                handles.push(held);
            }
        }
        check_time(start, limit)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        #[ignore = "requires explicitly provisioned native read-only fixtures"]
        #[rustfmt::skip]
        fn native_fixture_matrix() {
            let input = std::env::var("KVP_NATIVE_GUARD_CASES").expect("KVP_NATIVE_GUARD_CASES is required");
            let value: serde_json::Value = serde_json::from_str(&input).expect("invalid fixture JSON");
            let cases = value.as_array().expect("fixture matrix must be an array");
            assert!(!cases.is_empty(), "fixture matrix must not be empty");
            for case in cases {
                let path = case.get("path").and_then(|v| v.as_str()).expect("case path required");
                let confidential = case.get("confidential").and_then(|v| v.as_bool()).expect("case confidential required");
                let expected = case.get("expected").and_then(|v| v.as_bool()).expect("case expected required");
                let files = [RequiredFile { path: Path::new(path), confidential }];
                let accepted = super::verify(&files, Duration::from_millis(1500)).is_ok();
                eprintln!("{}", serde_json::json!({"path": path, "accepted": accepted}));
                assert!(accepted == expected, "native fixture result mismatch");
            }
        }
        #[test]
        fn access_masks_follow_file_mapping() {
            for m in [
                0x2,
                0x4,
                0x10,
                0x100,
                DELETE,
                DELETE_CHILD,
                WRITE_DAC,
                WRITE_OWNER,
                GENERIC_WRITE,
                GENERIC_ALL,
            ] {
                assert!(dangerous(m, false, false), "{m:x}");
            }
            for m in [
                0x2,
                0x4,
                0x10,
                0x100,
                GENERIC_WRITE,
                GENERIC_READ,
                GENERIC_EXECUTE,
            ] {
                assert!(!dangerous(m, true, false), "{m:x}");
            }
            for m in [DELETE, DELETE_CHILD, WRITE_DAC, WRITE_OWNER, GENERIC_ALL] {
                assert!(dangerous(m, true, false));
            }
            for m in [1, 8, GENERIC_READ, GENERIC_ALL] {
                assert!(dangerous(m, false, true));
            }
            assert!(!dangerous(GENERIC_READ, false, false));
        }
        #[test]
        fn path_components_reject_aliases() {
            for s in [
                "..",
                "NUL",
                "CON.txt",
                "foo:stream",
                "trailing.",
                "trailing ",
                "COM¹",
            ] {
                assert!(!safe_name(OsStr::new(s)), "{s}");
            }
            assert!(safe_name(OsStr::new("policy.json")));
        }
    }
}
