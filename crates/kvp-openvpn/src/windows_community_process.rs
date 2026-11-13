//! Primitives privées du banc Community : création atomique, arrêt et identité.
use crate::windows_job::KillJob;
use std::ffi::c_void;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
const JOB_LIST: usize = 0x0002_000d; // ProcThreadAttributeValue(13, FALSE, TRUE, FALSE)
const CREATE_FLAGS: u32 = 0x0808_0004; // NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | SUSPENDED

#[repr(C)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    x: u32,
    y: u32,
    x_size: u32,
    y_size: u32,
    x_chars: u32,
    y_chars: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved_size: u16,
    reserved_bytes: *mut u8,
    stdin: *mut c_void,
    stdout: *mut c_void,
    stderr: *mut c_void,
}
#[repr(C)]
struct StartupInfoEx {
    startup: StartupInfo,
    attributes: *mut c_void,
}
#[repr(C)]
struct ProcessInfo {
    process: *mut c_void,
    thread: *mut c_void,
    pid: u32,
    tid: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn InitializeProcThreadAttributeList(
        list: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(list: *mut c_void);
    fn CreateProcessW(
        application: *const u16,
        command: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfoEx,
        info: *mut ProcessInfo,
    ) -> i32;
    fn IsProcessInJob(process: *mut c_void, job: *mut c_void, result: *mut i32) -> i32;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
}

/// Stockage aligné pour la liste opaque ; Delete précède la libération du Vec.
struct Attributes(Vec<usize>);
impl Attributes {
    fn new() -> io::Result<Self> {
        let mut size = 0;
        let first =
            unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 2, 0, &mut size) };
        let error = io::Error::last_os_error();
        if first != 0 || error.raw_os_error() != Some(122) || size == 0 || size > 65536 {
            return Err(io::Error::other("unexpected attribute list sizing result"));
        }
        let mut storage = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 2, 0, &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(storage))
    }
    fn pointer(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn GetProcessTimes(
        process: *mut c_void,
        created: *mut u64,
        exited: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn QueryInformationJobObject(
        job: *mut c_void,
        class: i32,
        data: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
    fn TerminateJobObject(job: *mut c_void, code: u32) -> i32;
    fn GetComputerNameW(buffer: *mut u16, size: *mut u32) -> i32;
}

pub(super) fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

pub(super) fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = [0u16; 32768];
    let size = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if size == 0 || size as usize >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(
        &buffer[..size as usize],
    )))
}

pub(super) fn require_dev() -> io::Result<()> {
    let mut buffer = [0u16; 256];
    let mut length = buffer.len() as u32;
    if unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut length) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if String::from_utf16_lossy(&buffer[..length as usize]) != "WIN-A23GHFAEL9P" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DEV guest required",
        ));
    }
    Ok(())
}

/// Handle processus conservé : le PID ne peut pas être recyclé pendant le contrôle.
/// Drop ferme le Job même en unwind ; stop observe aussi zéro membre actif.
pub(super) struct Process {
    job: KillJob,
    handle: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
    creation: u64,
}
impl Process {
    pub(super) fn spawn(
        job: KillJob,
        image: &Path,
        command: &str,
        system: &Path,
    ) -> io::Result<Self> {
        let jobs = [job.as_raw_handle()];
        // NO_REMOTE | NO_LOW_LABEL | PREFER_SYSTEM32. Aucune désactivation de protection.
        let mitigation: u64 = (1u64 << 52) | (1u64 << 56) | (1u64 << 60);
        let mut attributes = Attributes::new()?;
        for (attribute, value, size) in [
            (
                JOB_LIST,
                jobs.as_ptr().cast::<c_void>(),
                std::mem::size_of_val(&jobs),
            ),
            (0x0002_0007, (&mitigation as *const u64).cast(), 8),
        ] {
            if unsafe {
                UpdateProcThreadAttribute(
                    attributes.pointer(),
                    0,
                    attribute,
                    value,
                    size,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let app = wide(image);
        let cwd = wide(system);
        let mut command: Vec<u16> = command.encode_utf16().chain(Some(0)).collect();
        let root = system
            .parent()
            .ok_or_else(|| io::Error::other("system directory required"))?;
        // Aucun PATH, OPENSSL_CONF, plugin ou variable héritée de l'appelant.
        let environment = format!(
            "OPENSSL_CONF=NUL\0PATH={}\0SystemRoot={}\0\0",
            system.display(),
            root.display()
        );
        let environment: Vec<u16> = environment.encode_utf16().collect();
        // SAFETY: ABI Win32, structures nulles, taille EX, stockage vivant jusqu'au retour.
        let mut startup: StartupInfoEx = unsafe { std::mem::zeroed() };
        startup.startup.size = std::mem::size_of::<StartupInfoEx>() as u32;
        startup.attributes = attributes.pointer();
        let mut info: ProcessInfo = unsafe { std::mem::zeroed() };
        if unsafe {
            CreateProcessW(
                app.as_ptr(),
                command.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_FLAGS | 0x400,
                environment.as_ptr().cast(),
                cwd.as_ptr(),
                &startup,
                &mut info,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut child = Self {
            job,
            // SAFETY: deux nouveaux handles du seul CreateProcessW réussi.
            handle: unsafe { OwnedHandle::from_raw_handle(info.process) },
            thread: unsafe { OwnedHandle::from_raw_handle(info.thread) },
            pid: info.pid,
            creation: 0,
        };
        let mut member = 0;
        if unsafe {
            IsProcessInJob(
                child.handle.as_raw_handle(),
                child.job.as_raw_handle(),
                &mut member,
            )
        } == 0
            || member != 1
        {
            return Err(io::Error::other("atomic job membership missing"));
        }
        child.creation = child.creation_time()?;
        child.identity(image)?;
        Ok(child)
    }
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }
    pub(super) fn binding_identity(
        &self,
        image: &Path,
    ) -> io::Result<crate::engine_binding::ProcessIdentity> {
        self.identity(image)?;
        Ok(crate::engine_binding::ProcessIdentity {
            pid: self.pid,
            creation_time: self.creation,
        })
    }

    #[cfg(test)]
    pub(super) fn binding_test_child() -> io::Result<Self> {
        let image = std::env::current_exe()?;
        let command = format!("\"{}\" --exact windows_community_held::native::binding_tests::binding_child_waits --ignored --nocapture", image.display());
        Self::spawn(KillJob::new()?, &image, &command, &system_directory()?)
    }
    fn creation_time(&self) -> io::Result<u64> {
        let (mut created, mut exited, mut kernel, mut user) = (0, 0, 0, 0);
        if unsafe {
            GetProcessTimes(
                self.handle.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(created)
    }
    pub(super) fn live(&self) -> io::Result<()> {
        if unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) } != 258 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "owned backend exited",
            ));
        }
        Ok(())
    }
    pub(super) fn identity(&self, image: &Path) -> io::Result<()> {
        self.live()?;
        let mut buffer = [0u16; 32768];
        let mut size = buffer.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                self.handle.as_raw_handle(),
                0,
                buffer.as_mut_ptr(),
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let observed = String::from_utf16_lossy(&buffer[..size as usize]);
        if !observed.eq_ignore_ascii_case(&image.to_string_lossy())
            || self.creation_time()? != self.creation
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owned process identity changed",
            ));
        }
        Ok(())
    }
    pub(super) fn resume(&self) -> io::Result<()> {
        if unsafe { ResumeThread(self.thread.as_raw_handle()) } != 1 {
            return Err(io::Error::other("unexpected suspend count"));
        }
        Ok(())
    }
    pub(super) fn stop(&self) -> io::Result<()> {
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 3000) } != 0 {
            return Err(io::Error::other("backend exit not observed"));
        }
        // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION : quatre LARGE_INTEGER puis
        // TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses.
        #[repr(C)]
        #[derive(Default)]
        struct Accounting {
            times: [i64; 4],
            faults: u32,
            total: u32,
            active: u32,
            terminated: u32,
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let mut info = Accounting::default();
            if unsafe {
                QueryInformationJobObject(
                    self.job.as_raw_handle(),
                    1,
                    (&mut info as *mut Accounting).cast(),
                    std::mem::size_of::<Accounting>() as u32,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if info.active == 0 {
                return Ok(());
            }
            if std::time::Instant::now() >= until {
                return Err(io::Error::other("job still has active processes"));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
#[repr(C)]
struct ModuleEntry {
    size: u32,
    module_id: u32,
    pid: u32,
    global_usage: u32,
    process_usage: u32,
    base: *mut u8,
    image_size: u32,
    module: *mut c_void,
    name: [u16; 256],
    path: [u16; 260],
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Module32FirstW(snapshot: *mut c_void, entry: *mut ModuleEntry) -> i32;
    fn Module32NextW(snapshot: *mut c_void, entry: *mut ModuleEntry) -> i32;
}
impl Process {
    /// Vérifie aussi les dépendances effectivement mappées, avant le secret puis
    /// après HOLD. Le système Windows installé est l'ancre OS de ce banc privé.
    pub(super) fn modules(
        &self,
        image: &Path,
        system: &Path,
        libraries: &[(&str, &str)],
    ) -> io::Result<()> {
        self.identity(image)?;
        let mut snapshot = None;
        for _ in 0..3 {
            let raw = unsafe { CreateToolhelp32Snapshot(0x18, self.pid) };
            if raw as isize != -1 {
                // SAFETY: nouveau handle snapshot, non héritable.
                snapshot = Some(unsafe { OwnedHandle::from_raw_handle(raw) });
                break;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(24) {
                return Err(error);
            }
        }
        let snapshot = snapshot.ok_or_else(|| io::Error::other("module snapshot unstable"))?;
        // SAFETY: structure Win32 entièrement initialisée ; taille native fixée.
        let mut entry: ModuleEntry = unsafe { std::mem::zeroed() };
        entry.size = std::mem::size_of::<ModuleEntry>() as u32;
        if unsafe { Module32FirstW(snapshot.as_raw_handle(), &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut saw_image = false;
        for index in 0..128 {
            let length = entry
                .path
                .iter()
                .position(|v| *v == 0)
                .ok_or_else(|| io::Error::other("module path truncated"))?;
            let path = PathBuf::from(String::from_utf16_lossy(&entry.path[..length]));
            let same = |a: &Path, b: &Path| a.as_os_str().eq_ignore_ascii_case(b.as_os_str());
            if same(&path, image) {
                saw_image = true;
            } else {
                let parent = path
                    .parent()
                    .ok_or_else(|| io::Error::other("module parent missing"))?;
                let app_library = same(parent, image.parent().unwrap())
                    && path.file_name().is_some_and(|name| {
                        libraries.iter().any(|(n, _)| name.eq_ignore_ascii_case(n))
                    });
                if !same(parent, system) && !app_library {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "module outside pinned/OS directories",
                    ));
                }
            }
            if unsafe { Module32NextW(snapshot.as_raw_handle(), &mut entry) } == 0 {
                if io::Error::last_os_error().raw_os_error() != Some(18) {
                    return Err(io::Error::last_os_error());
                }
                if !saw_image {
                    return Err(io::Error::other("image missing from module snapshot"));
                }
                return self.identity(image);
            }
            if index == 127 {
                return Err(io::Error::other("too many loaded modules"));
            }
        }
        unreachable!()
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use crate::engine_binding::{
        tests::{fixture, TestAuthority},
        Binding, Stage,
    };
    use std::time::{Duration, Instant};

    #[test]
    #[ignore = "processus de test interne lancé seulement par le test de Job"]
    fn binding_child_waits() {
        std::thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn service_revocation_stops_exact_owned_process_and_records_teardown() {
        // Vraies API Windows/handles/Job ; enfant Rust et service mTLS doubles.
        // Aucun Community, certificat, HOLD, TLS ni tunnel n'est prétendu ici.
        let image = std::env::current_exe().unwrap();
        let policy = fixture();
        let mut authority = TestAuthority::new(policy.clone());
        let state = authority.state.clone();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut binding = Binding::open(&mut authority, policy, deadline).unwrap();
        let child = Process::binding_test_child().unwrap();
        let identity = child.binding_identity(&image).unwrap();
        binding
            .advance(Stage::Suspended, identity, None, deadline)
            .unwrap();
        child.resume().unwrap();
        assert!(child.live().is_ok());
        state.borrow_mut().revoked = true;
        assert!(binding.check(deadline).is_err());
        // Même primitive que le contrôleur : wait handle et zéro membre du Job.
        child.stop().unwrap();
        assert!(child.live().is_err());
        binding.complete(deadline).unwrap();
        let state = state.borrow();
        assert_eq!(state.teardowns, 1);
        assert!(state.requests.last().unwrap().process == Some(identity));
        assert!(state.requests.last().unwrap().stage == Stage::Teardown);
    }
}
