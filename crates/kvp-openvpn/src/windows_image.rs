//! Épinglage local et diagnostic Authenticode ; aucune autorité de lancement.
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::ops::{Deref, DerefMut};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::Instant;

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

pub(crate) fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = [0u16; 32768];
    let size = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if size == 0 || size as usize >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let path = String::from_utf16(&buffer[..size as usize])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Windows system directory"))?;
    Ok(PathBuf::from(path))
}

pub(crate) fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "LAB_ONLY preflight timeout",
        ))
    } else {
        Ok(())
    }
}

/// Les ancêtres sont ouverts depuis la racine, sans suivi de reparse point,
/// avant le composant suivant. Leur partage permet les écritures ordinaires
/// mais refuse suppression/renommage ; la feuille refuse aussi l'écriture.
/// Pas de garantie face à un administrateur hostile ou un mapping préexistant.
pub(crate) struct PinnedFile {
    file: File,
    _parents: Vec<File>,
}

impl Deref for PinnedFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}
impl DerefMut for PinnedFile {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

impl PinnedFile {
    pub(crate) fn open(path: &Path, max: u64, deadline: Instant) -> io::Result<Self> {
        check_deadline(deadline)?;
        let mut parts = path.components();
        if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || parts.next() != Some(Component::RootDir)
            || parts.any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(denied("conventional absolute local path required"));
        }
        // components() normalise certains points : valider aussi l'orthographe
        // originale, les alias Win32 et les noms DOS avant toute ouverture.
        let text = path
            .as_os_str()
            .to_str()
            .ok_or_else(|| denied("invalid local path"))?;
        if text.encode_utf16().count() > 4096 || text.contains('\0') {
            return Err(denied("invalid local path"));
        }
        for name in text[3..].split(['\\', '/']) {
            let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.ends_with(['.', ' '])
                || name.contains(':')
                || matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                )
                || stem
                    .strip_prefix("COM")
                    .or_else(|| stem.strip_prefix("LPT"))
                    .is_some_and(|n| {
                        matches!(
                            n,
                            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                        )
                    })
            {
                return Err(denied("ambiguous local path refused"));
            }
        }
        let parent = path
            .parent()
            .ok_or_else(|| denied("file parent required"))?;
        let ancestors: Vec<_> = parent.ancestors().collect();
        if ancestors.len() > 64 {
            return Err(denied("too many path components"));
        }
        let mut parents = Vec::with_capacity(ancestors.len());
        for ancestor in ancestors.into_iter().rev() {
            check_deadline(deadline)?;
            let directory = OpenOptions::new()
                // READ_ATTRIBUTES seul n'active pas toutes les vérifications
                // de partage Windows ; LIST_DIRECTORY impose l'accès lecture.
                .access_mode(0x81) // FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY
                .share_mode(3) // READ | WRITE, jamais DELETE
                .custom_flags(0x0220_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                .open(ancestor)?;
            let meta = directory.metadata()?;
            if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
                return Err(denied("reparse or non-directory ancestor refused"));
            }
            parents.push(directory);
        }
        check_deadline(deadline)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.file_attributes() & 0x400 != 0
            || meta.len() == 0
            || meta.len() > max
        {
            return Err(denied("invalid preflight file type or size"));
        }
        check_deadline(deadline)?;
        Ok(Self {
            file,
            _parents: parents,
        })
    }
}

pub(crate) fn read_bounded(file: &mut File, max: usize, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 16 * 1024];
    loop {
        check_deadline(deadline)?;
        let remaining = (max + 1 - bytes.len()).min(chunk.len());
        let n = file.read(&mut chunk[..remaining])?;
        if n == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&chunk[..n]);
        if bytes.len() > max {
            return Err(denied("preflight file grew beyond size limit"));
        }
    }
}

/// Validation minimale d'image PE32+ AMD64 exécutable, pas d'analyse d'imports.
pub(crate) fn require_amd64_executable(bytes: &[u8]) -> io::Result<()> {
    let invalid = || denied("AMD64 PE executable required");
    if bytes.get(..2) != Some(b"MZ") {
        return Err(invalid());
    }
    let offset =
        u32::from_le_bytes(bytes.get(60..64).ok_or_else(invalid)?.try_into().unwrap()) as usize;
    let header = bytes
        .get(offset..)
        .and_then(|b| b.get(..26))
        .ok_or_else(invalid)?;
    if offset < 64
        || &header[..4] != b"PE\0\0"
        || header[4..6] != [0x64, 0x86]
        || header[24..26] != [0x0b, 0x02]
        || u16::from_le_bytes([header[20], header[21]]) < 112
        || u16::from_le_bytes([header[22], header[23]]) & 0x2002 != 2
        || offset
            .checked_add(24 + u16::from_le_bytes([header[20], header[21]]) as usize)
            .is_none_or(|end| end > bytes.len())
    {
        return Err(invalid());
    }
    Ok(())
}

#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
#[repr(C)]
struct TrustFile {
    size: u32,
    path: *const u16,
    file: *mut c_void,
    subject: *const Guid,
}
#[repr(C)]
struct TrustData {
    size: u32,
    policy: *mut c_void,
    sip: *mut c_void,
    ui: u32,
    revocation: u32,
    choice: u32,
    file: *const TrustFile,
    action: u32,
    state: *mut c_void,
    url: *const u16,
    flags: u32,
    context: u32,
    settings: *mut c_void,
}
// Import Windows généré par rustc : n'impose pas au linker GNU de mêler les
// bibliothèques CRT de son sysroot à celles de Rust pour trouver libwintrust.a.
#[link(name = "wintrust", kind = "raw-dylib")]
unsafe extern "system" {
    fn WinVerifyTrust(window: *mut c_void, action: *const Guid, data: *mut TrustData) -> i32;
}

/// Authenticode embarqué, cache local uniquement, révocation de chaîne hors
/// racine demandée. Seul zéro est accepté ; cache absent/erreur reste un refus.
/// Le fournisseur OS est synchrone : échéance coopérative avant/après, pas
/// d'annulation stricte. Aucune validation de l'éditeur ou des DLL n'en découle.
pub(crate) fn cached_authenticode(
    file: &PinnedFile,
    path: &Path,
    deadline: Instant,
) -> io::Result<i32> {
    check_deadline(deadline)?;
    let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let action = Guid {
        a: 0x00aac56b,
        b: 0xcd44,
        c: 0x11d0,
        d: [0x8c, 0xc2, 0, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };
    let info = TrustFile {
        size: std::mem::size_of::<TrustFile>() as u32,
        path: wide.as_ptr(),
        file: file.as_raw_handle(),
        subject: std::ptr::null(),
    };
    // SAFETY: les champs optionnels WinTrust acceptent NULL/zéro.
    let mut data: TrustData = unsafe { std::mem::zeroed() };
    data.size = std::mem::size_of::<TrustData>() as u32;
    data.ui = 2; // WTD_UI_NONE
    data.revocation = 1; // WTD_REVOKE_WHOLECHAIN
    data.choice = 1; // WTD_CHOICE_FILE
    data.file = &info;
    data.action = 1; // WTD_STATEACTION_VERIFY

    // CACHE_ONLY_URL_RETRIEVAL | REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | DISABLE_MD2_MD4
    data.flags = 0x1080 | 0x2000;
    // SAFETY: toutes les structures et le handle restent vivants jusqu'à CLOSE.
    let status = unsafe { WinVerifyTrust(-1isize as *mut _, &action, &mut data) };
    data.action = 2; // CLOSE est obligatoire même après un VERIFY refusé.
    let close = unsafe { WinVerifyTrust(-1isize as *mut _, &action, &mut data) };
    check_deadline(deadline)?;
    if close != 0 {
        return Err(io::Error::other("WinTrust state close failed"));
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pe_fixture() -> Vec<u8> {
        let mut bytes = vec![0; 256];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&112u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes
    }

    #[test]
    fn pe_decoder_rejects_truncation_machine_dll_and_bad_offsets() {
        let original = pe_fixture();
        require_amd64_executable(&original).unwrap();
        for length in [0, 1, 63, 64, 89, 199] {
            assert!(require_amd64_executable(&original[..length]).is_err());
        }
        for (offset, value) in [
            (0, 0),
            (64, 0),
            (68, 0),
            (88, 0),
            (84, 0),
            (86, 0),
            (87, 0x20),
        ] {
            let mut bytes = original.clone();
            bytes[offset] = value;
            assert!(require_amd64_executable(&bytes).is_err());
        }
        let mut bytes = original;
        bytes[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(require_amd64_executable(&bytes).is_err());
    }

    #[test]
    fn native_unsigned_test_image_is_not_authenticode_authority() {
        let path = std::env::current_exe().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let image = PinnedFile::open(&path, 128 * 1024 * 1024, deadline).unwrap();
        assert_ne!(cached_authenticode(&image, &path, deadline).unwrap(), 0);
        // Le délai déjà expiré est refusé, sans nouvel appel au fournisseur.
        assert_eq!(
            cached_authenticode(&image, &path, Instant::now())
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    #[ignore = "opt-in read-only verification of an existing embedded-signed Windows image"]
    fn native_cached_signed_image_policy() {
        assert_eq!(
            std::env::var("KVP_OPENVPN_IMAGE_LAB").as_deref(),
            Ok("LAB_ONLY")
        );
        let path = std::path::PathBuf::from(
            std::env::var_os("KVP_OPENVPN_SIGNED_IMAGE")
                .expect("existing signed Windows image required"),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let image = PinnedFile::open(&path, 128 * 1024 * 1024, deadline).unwrap();
        let status = cached_authenticode(&image, &path, deadline).unwrap();
        println!(
            "LAB_ONLY native_authenticode_status=0x{:08x} process_launched=false",
            status as u32
        );
        assert_eq!(status, 0, "cached policy did not accept the existing image");
    }
}
