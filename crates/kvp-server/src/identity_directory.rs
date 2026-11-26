//! An optional, strictly deny-only restriction on an already authorized certificate.
use serde::Deserialize;
use base64::Engine as _;
use std::{collections::{BTreeMap, BTreeSet}, fs::OpenOptions, io::{self, Read}, path::Path};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Directory {
    schema_version: u32,
    revision: u64,
    groups: Vec<Group>,
    users: Vec<User>,
    #[serde(skip)]
    allowed: BTreeSet<(String, String, String)>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Group { id: String, organization_id: String, hub_id: String, name: String, enabled: bool }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct User { id: String, organization_id: String, hub_id: String, display_name: String, certificate_sha256: String, group_ids: Vec<String>, enabled: bool,
    #[serde(default, rename = "certificateDerBase64")]
    certificate_der_base64: Option<String>,
}

fn scope_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn label(value: &str) -> bool {
    !value.trim().is_empty() && value.encode_utf16().count() <= 256 && !value.chars().any(char::is_control)
}
fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "invalid identity directory") }

impl Directory {
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() { return Err(invalid()); }
        let bytes = read_protected(path)?;
        let mut directory: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        directory.validate()?;
        Ok(directory)
    }
    fn validate(&mut self) -> io::Result<()> {
        if self.schema_version != 1 || self.groups.len() > 4096 || self.users.len() > 4096 { return Err(invalid()); }
        let _ = self.revision;
        let mut groups = BTreeMap::new();
        for g in &self.groups {
            if !super::valid_id(&g.id) || !scope_id(&g.organization_id) || !scope_id(&g.hub_id) || !label(&g.name)
                || groups.insert((&g.organization_id, &g.hub_id, &g.id), g.enabled).is_some() { return Err(invalid()); }
        }
        let mut users = BTreeSet::new();
        let mut certificates = BTreeSet::new();
        for u in &self.users {
            // This optional public material is never an admission authority. The
            // signed fingerprint and enabled state remain the only inputs here.
            if let Some(encoded) = &u.certificate_der_base64 {
                if encoded.is_empty() || encoded.len() > 10924 { return Err(invalid()); }
                let der = base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|_| invalid())?;
                if der.is_empty() || der.len() > 8192 || base64::engine::general_purpose::STANDARD.encode(&der) != *encoded { return Err(invalid()); }
            }
            if !super::valid_id(&u.id) || !scope_id(&u.organization_id) || !scope_id(&u.hub_id) || !label(&u.display_name)
                || u.certificate_sha256.len() != 64 || !u.certificate_sha256.bytes().all(|b| b.is_ascii_hexdigit()) || u.group_ids.len() > 4096
                || !users.insert((&u.organization_id, &u.hub_id, &u.id))
                || !certificates.insert((&u.organization_id, &u.hub_id, u.certificate_sha256.to_ascii_lowercase())) { return Err(invalid()); }
            let mut membership = BTreeSet::new();
            let mut enabled = u.enabled;
            for id in &u.group_ids {
                if !super::valid_id(id) || !membership.insert(id) { return Err(invalid()); }
                enabled &= *groups.get(&(&u.organization_id, &u.hub_id, id)).ok_or_else(invalid)?;
            }
            if enabled { self.allowed.insert((u.organization_id.clone(), u.hub_id.clone(), u.certificate_sha256.to_ascii_lowercase())); }
        }
        Ok(())
    }
    pub(crate) fn permits(&self, org: &str, hub: &str, certificate: &[u8; 32]) -> bool {
        let fingerprint: String = certificate.iter().map(|b| format!("{b:02x}")).collect();
        self.allowed.contains(&(org.to_owned(), hub.to_owned(), fingerprint))
    }
}

#[cfg(test)]
mod compatibility_tests {
    use super::*;
    use serde_json::json;

    fn document() -> serde_json::Value {
        json!({"schemaVersion":1,"revision":0,"groups":[],"users":[{
            "id":"user", "organizationId":"org", "hubId":"hub", "displayName":"User",
            "certificateSha256":"01".repeat(32), "groupIds":[], "enabled":true
        }]})
    }
    fn parse(value: serde_json::Value) -> io::Result<Directory> {
        let mut directory: Directory = serde_json::from_value(value).map_err(|_| invalid())?;
        directory.validate()?;
        Ok(directory)
    }
    #[test]
    fn first_certificate_import_preserves_existing_deny_only_decisions() {
        let old = document();
        let mut imported = old.clone();
        imported["users"][0]["certificateDerBase64"] = json!(base64::engine::general_purpose::STANDARD.encode([42; 32]));
        for value in [old, imported.clone()] {
            let d = parse(value).unwrap();
            assert!(d.permits("org", "hub", &[1; 32]));
            assert!(!d.permits("org", "other", &[1; 32]));
            assert!(!d.permits("org", "hub", &[42; 32]));
        }
        imported["users"][0]["enabled"] = json!(false);
        assert!(!parse(imported).unwrap().permits("org", "hub", &[1; 32]));
    }
    #[test]
    fn optional_certificate_encoding_is_bounded_and_historical_json_works() {
        assert!(parse(document()).is_ok());
        for (bytes, valid) in [(8192, true), (8193, false)] {
            let mut value = document();
            value["users"][0]["certificateDerBase64"] = json!(base64::engine::general_purpose::STANDARD.encode(vec![7; bytes]));
            assert_eq!(parse(value).is_ok(), valid);
        }
        for encoded in ["", "not base64", "AB=="] {
            let mut value = document();
            value["users"][0]["certificateDerBase64"] = json!(encoded);
            assert!(parse(value).is_err());
        }
    }
}

fn read_bounded(mut file: std::fs::File) -> io::Result<Vec<u8>> {
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_BYTES { return Err(invalid()); }
        let mut bytes = Vec::new();
        (&mut file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES { return Err(invalid()); }
        Ok(bytes)
}

#[cfg(windows)]
fn read_protected(path: &Path) -> io::Result<Vec<u8>> {
    use std::{ffi::c_void, mem::size_of, os::windows::{ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}, io::AsRawHandle}, path::{Component, PathBuf, Prefix}, ptr};
    type Handle = *mut c_void;
    #[repr(C)] struct Acl { revision: u8, pad: u8, size: u16, count: u16, pad2: u16 }
    #[repr(C)] struct Header { kind: u8, flags: u8, size: u16 }
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn CreateFileW(path: *const u16, access: u32, share: u32, security: *const c_void, disposition: u32, flags: u32, template: Handle) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn GetDriveTypeW(root: *const u16) -> u32;
    }
    #[link(name="advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(handle: Handle, object: u32, info: u32, owner: *mut *mut c_void, group: *mut *mut c_void, dacl: *mut *mut Acl, sacl: *mut *mut Acl, descriptor: *mut *mut c_void) -> u32;
        fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut c_void) -> i32;
        fn IsValidSid(sid: *const c_void) -> i32;
        fn IsValidAcl(acl: *const Acl) -> i32;
        fn IsValidSecurityDescriptor(descriptor: *const c_void) -> i32;
        fn GetLengthSid(sid: *const c_void) -> u32;
        fn EqualSid(a: *const c_void, b: *const c_void) -> i32;
        fn ConvertStringSidToSidW(string: *const u16, sid: *mut *mut c_void) -> i32;
    }
    struct Owned(Handle);
    impl Drop for Owned { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }
    struct Local(*mut c_void);
    impl Drop for Local { fn drop(&mut self) { if !self.0.is_null() { unsafe { LocalFree(self.0); } } } }
    fn sid(value: &str) -> io::Result<Local> {
        let wide: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
        let mut result = ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut result) } == 0 || result.is_null() { return Err(invalid()); }
        Ok(Local(result))
    }
    fn inspect(handle: Handle, strict: bool, trusted: &[Local]) -> io::Result<()> {
        unsafe {
            let mut owner = ptr::null_mut(); let mut acl = ptr::null_mut(); let mut descriptor = ptr::null_mut();
            if GetSecurityInfo(handle, 1, 5, &mut owner, ptr::null_mut(), &mut acl, ptr::null_mut(), &mut descriptor) != 0 { return Err(invalid()); }
            let _descriptor = Local(descriptor);
            let allowed = |s: *const c_void| !s.is_null() && trusted.iter().take(if strict { 2 } else { 3 }).any(|t| EqualSid(s, t.0) != 0);
            if descriptor.is_null() || IsValidSecurityDescriptor(descriptor) == 0 || acl.is_null() || IsValidAcl(acl) == 0 || !allowed(owner) { return Err(invalid()); }
            let acl_start=acl as usize;
            let acl_end=acl_start.checked_add((*acl).size as usize).ok_or_else(invalid)?;
            for index in 0..(*acl).count as u32 {
                let mut ace = ptr::null_mut();
                if GetAce(acl, index, &mut ace) == 0 || ace.is_null() { return Err(invalid()); }
                let ace_start=ace as usize;
                if ace_start<acl_start+size_of::<Acl>() || ace_start.checked_add(size_of::<Header>()).is_none_or(|end|end>acl_end) { return Err(invalid()); }
                let header = &*(ace as *const Header);
                if header.size < size_of::<Header>() as u16 || ace_start.checked_add(header.size as usize).is_none_or(|end|end>acl_end) { return Err(invalid()); }
                if header.flags & 0x08 != 0 { continue; }
                // Reject unfamiliar ACE types rather than guessing their effect.
                if header.kind != 0 && header.kind != 1 || header.size < 16 { return Err(invalid()); }
                let mask = ptr::read_unaligned((ace as *const u8).add(4) as *const u32);
                let ace_sid = (ace as *const u8).add(8) as *const c_void;
                let sid_length=8usize+4usize*ptr::read((ace_sid as *const u8).add(1)) as usize;
                if sid_length>header.size as usize-8 { return Err(invalid()); }
                if IsValidSid(ace_sid) == 0 || GetLengthSid(ace_sid) as usize > header.size as usize - 8 { return Err(invalid()); }
                let dangerous = if strict { 0x500d_0156 } else { 0x500d_0040 };
                if header.kind == 0 && mask & dangerous != 0 && !allowed(ace_sid) { return Err(invalid()); }
            }
            Ok(())
        }
    }
    let trusted = [sid("S-1-5-18")?, sid("S-1-5-32-544")?, sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")?];
    let mut components = path.components();
    let prefix = match components.next() { Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => p, _ => return Err(invalid()) };
    if !matches!(components.next(), Some(Component::RootDir)) { return Err(invalid()); }
    let names: Vec<_> = components.map(|c| match c { Component::Normal(n) if !n.to_string_lossy().contains(':') && !n.to_string_lossy().ends_with(['.', ' ']) => Ok(n), _ => Err(invalid()) }).collect::<io::Result<_>>()?;
    if names.is_empty() { return Err(invalid()); }
    let mut current = PathBuf::from(prefix.as_os_str()); current.push("\\");
    let root: Vec<u16> = current.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 { return Err(invalid()); }
    let mut handles = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let wide: Vec<u16> = current.as_os_str().encode_wide().chain(Some(0)).collect();
        let raw = unsafe { CreateFileW(wide.as_ptr(), 0x0002_0080, 3, ptr::null(), 3, 0x0220_0000, ptr::null_mut()) };
        if raw == -1isize as Handle { return Err(io::Error::last_os_error()); }
        let handle = Owned(raw);
        let meta = std::fs::symlink_metadata(&current)?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 { return Err(invalid()); }
        inspect(handle.0, index + 1 == names.len(), &trusted)?;
        handles.push(handle); current.push(name);
    }
    // Permit atomic replacement while retaining this immutable, ACL-checked snapshot.
    let file = OpenOptions::new().read(true).share_mode(5).custom_flags(0x0020_0000).open(&current)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & 0x400 != 0 { return Err(invalid()); }
    inspect(file.as_raw_handle().cast(), true, &trusted)?;
    // Ancestor handles remain open until the file has been opened and inspected.
    let bytes = read_bounded(file)?;
    drop(handles);
    Ok(bytes)
}

#[cfg(not(windows))]
fn read_protected(path: &Path) -> io::Result<Vec<u8>> {
    let _ = path;
    Err(io::Error::new(io::ErrorKind::Unsupported,"protected identity directory requires Windows"))
}
