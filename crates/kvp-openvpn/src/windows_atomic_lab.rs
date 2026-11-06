//! Banc atomique compilé uniquement dans le binaire test-backend, jamais dans
//! la bibliothèque produit. La seule image lançable est l'image courante du
//! faux backend Cargo, gardée ouverte sans partage écriture/suppression.
//! Aucun chemin, argument libre, management ou identifiant VPN accepté.
#![cfg(all(windows, feature = "test-backend"))]

#[path = "windows_job.rs"]
mod windows_job;
use windows_job::KillJob;

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::time::Duration;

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
    fn GetCurrentProcess() -> *mut c_void;
    fn GetProcessHandleCount(process: *mut c_void, count: *mut u32) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
}

/// Stockage aligné pour la liste opaque ; Delete précède la libération du Vec.
struct Attributes(Vec<usize>);
impl Attributes {
    fn new() -> io::Result<Self> {
        let mut size = 0;
        let first =
            unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size) };
        let error = io::Error::last_os_error();
        if first != 0 || error.raw_os_error() != Some(122) || size == 0 || size > 65536 {
            return Err(io::Error::other("unexpected attribute list sizing result"));
        }
        let mut storage = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut size)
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

struct PinnedSelf {
    path: PathBuf,
    _file: File,
}
impl PinnedSelf {
    fn open() -> io::Result<Self> {
        let path = std::env::current_exe()?;
        if path.file_name().and_then(|n| n.to_str()) != Some("kvp-openvpn-fake-backend.exe") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "only the Cargo fake backend is allowed",
            ));
        }
        for ancestor in path.ancestors() {
            if std::fs::symlink_metadata(ancestor)?.file_attributes() & 0x400 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "reparse path refused",
                ));
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("fake image is not a regular file"));
        }
        Ok(Self { path, _file: file })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Attribute,
    Create,
}

struct ContainedChild {
    // Ordre de drop : ferme d'abord le dernier handle Job, puis les handles enfant.
    job: KillJob,
    process: OwnedHandle,
    thread: OwnedHandle,
    pid: u32,
}
impl ContainedChild {
    fn spawn(image: &PinnedSelf, port: u16, fault: Fault) -> io::Result<Self> {
        let job = KillJob::new()?;
        // La valeur référencée doit vivre jusqu'à DeleteProcThreadAttributeList.
        // Déclarée avant attributes, elle sera détruite après cette liste.
        let jobs = [if fault == Fault::Create {
            std::ptr::null_mut()
        } else {
            job.as_raw_handle()
        }];
        let mut attributes = Attributes::new()?;
        let size = if fault == Fault::Attribute {
            0
        } else {
            std::mem::size_of_val(&jobs)
        };
        if unsafe {
            UpdateProcThreadAttribute(
                attributes.pointer(),
                0,
                JOB_LIST,
                jobs.as_ptr().cast(),
                size,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let app: Vec<u16> = image
            .path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        // argv[0] constant, lpApplicationName absolu explicite : ni PATH ni shell.
        // Seul un port numérique pour le banc d'observation, pas de management.
        let mut command: Vec<u16> = format!("kvp-openvpn-fake-backend --lab-job-tree {port}")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: structures Win32 C initialisées à zéro ; cb est la taille EX.
        let mut startup: StartupInfoEx = unsafe { std::mem::zeroed() };
        startup.startup.size = std::mem::size_of::<StartupInfoEx>() as u32;
        startup.attributes = attributes.pointer();
        let mut info: ProcessInfo = unsafe { std::mem::zeroed() };
        // L'appartenance au Job fait partie de CreateProcessW : aucun Assign
        // après création, aucun repli sans liste, aucun breakaway, héritage FALSE.
        if unsafe {
            CreateProcessW(
                app.as_ptr(),
                command.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_FLAGS,
                std::ptr::null(),
                std::ptr::null(),
                &startup,
                &mut info,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let child = Self {
            job,
            // SAFETY: les deux handles viennent d'un CreateProcessW réussi.
            process: unsafe { OwnedHandle::from_raw_handle(info.process) },
            thread: unsafe { OwnedHandle::from_raw_handle(info.thread) },
            pid: info.pid,
        };
        let mut contained = 0;
        if unsafe {
            IsProcessInJob(
                child.process.as_raw_handle(),
                child.job.as_raw_handle(),
                &mut contained,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if contained == 0 {
            return Err(io::Error::other("atomic job membership missing"));
        }
        Ok(child)
    }
    fn resume(&self, inject_error: bool) -> io::Result<()> {
        // Un handle processus n'est pas un handle thread : échec OS réel,
        // injecté uniquement dans le faux backend pour exercer le rollback.
        let handle = if inject_error {
            self.process.as_raw_handle()
        } else {
            self.thread.as_raw_handle()
        };
        let previous = unsafe { ResumeThread(handle) };
        if previous == u32::MAX {
            return Err(io::Error::last_os_error());
        }
        if previous != 1 {
            return Err(io::Error::other("unexpected suspend count"));
        }
        Ok(())
    }
    fn rollback(self) -> io::Result<()> {
        let Self {
            job,
            process,
            thread,
            pid: _,
        } = self;
        drop(job);
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 3000) } != 0 {
            return Err(io::Error::other("job cleanup not observed"));
        }
        drop(thread);
        Ok(())
    }
}

fn handles() -> io::Result<u32> {
    let mut count = 0;
    if unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(count)
}

fn command(input: &mut BufReader<TcpStream>) -> io::Result<String> {
    let mut line = String::new();
    // Banc local seulement ; lecture bornée, délai configuré sur le flux.
    if std::io::Read::take(input, 33).read_line(&mut line)? == 0
        || line.len() > 32
        || !line.ends_with('\n')
    {
        return Err(io::Error::other("invalid LAB_ONLY control line"));
    }
    Ok(line)
}

/// Pas d'API bibliothèque : point d'entrée privé du seul binaire test-backend.
pub(super) fn run(lab_only: &str, port: u16, scenario: &str) -> io::Result<()> {
    if lab_only != "LAB_ONLY"
        || ![
            "suspended",
            "running",
            "drop",
            "panic",
            "resume-error",
            "rollback",
        ]
        .contains(&scenario)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid LAB_ONLY scenario",
        ));
    }
    let image = PinnedSelf::open()?;
    let mut output = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    output.set_write_timeout(Some(Duration::from_secs(5)))?;
    output.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut input = BufReader::new(output.try_clone()?);
    writeln!(output, "READY {}", std::process::id())?;
    if command(&mut input)? != "create\n" {
        return Err(io::Error::other("creation not requested"));
    }
    if scenario == "rollback" {
        let cold = handles()?;
        let mut before = cold;
        let mut attribute_error = 0;
        let mut create_error = 0;
        // Une paire prépare les initialisations paresseuses de CreateProcessW.
        // Ensuite 32 paires doivent garder un nombre de handles strictement stable.
        for attempt in 0..33 {
            if attempt == 1 {
                before = handles()?;
            }
            for (fault, code) in [
                (Fault::Attribute, &mut attribute_error),
                (Fault::Create, &mut create_error),
            ] {
                match ContainedChild::spawn(&image, port, fault) {
                    Ok(child) => {
                        child.rollback()?;
                        return Err(io::Error::other("fault did not fail closed"));
                    }
                    Err(error) => {
                        *code = error
                            .raw_os_error()
                            .ok_or_else(|| io::Error::other("expected native failure"))?
                    }
                }
            }
        }
        let after = handles()?;
        writeln!(
            output,
            "ROLLBACK {cold} {before} {after} {attribute_error} {create_error}"
        )?;
        return Ok(());
    }
    let child = ContainedChild::spawn(&image, port, Fault::None)?;
    writeln!(output, "CREATED {} IN_JOB", child.pid)?;
    // Barrière observable immédiatement après création, avant toute reprise.
    if command(&mut input)? != "continue\n" {
        return Err(io::Error::other("continuation not requested"));
    }
    match scenario {
        "panic" => panic!("LAB_ONLY injected unwind after atomic creation"),
        "drop" => child.rollback()?,
        "resume-error" => {
            let error = child.resume(true).expect_err("wrong handle type must fail");
            let code = error
                .raw_os_error()
                .ok_or_else(|| io::Error::other("expected native resume failure"))?;
            child.rollback()?;
            writeln!(output, "RESUME_ERROR {code}")?;
        }
        "running" => {
            child.resume(false)?;
            writeln!(output, "RUNNING")?;
            let check = command(&mut input)?;
            let pid: u32 = check
                .strip_prefix("check ")
                .and_then(|s| s.trim_end().parse().ok())
                .ok_or_else(|| io::Error::other("descendant check required"))?;
            let raw = unsafe { OpenProcess(0x1000, 0, pid) }; // QUERY_LIMITED_INFORMATION
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: nouveau handle détenu uniquement pendant cette observation.
            let descendant = unsafe { OwnedHandle::from_raw_handle(raw) };
            let mut member = 0;
            if unsafe {
                IsProcessInJob(
                    descendant.as_raw_handle(),
                    child.job.as_raw_handle(),
                    &mut member,
                )
            } == 0
                || member == 0
            {
                return Err(io::Error::other("descendant not in the same job"));
            }
            writeln!(output, "MEMBER {pid}")?;
            if command(&mut input)? != "stop\n" {
                return Err(io::Error::other("stop not requested"));
            }
            child.rollback()?;
        }
        "suspended" => child.rollback()?,
        _ => unreachable!(),
    }
    writeln!(output, "STOPPED")?;
    // Le banc vérifie les enfants morts pendant que le propriétaire vit encore.
    if command(&mut input)? != "finish\n" {
        return Err(io::Error::other("finish not requested"));
    }
    Ok(())
}
