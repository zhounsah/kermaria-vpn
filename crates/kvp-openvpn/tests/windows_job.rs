#![cfg(all(windows, feature = "test-backend"))]
// Même implémentation privée qu'en production ; seul ce banc expose le handle.
#[path = "../src/windows_job.rs"]
mod implementation;
use implementation::KillJob;
use std::ffi::c_void;
use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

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
struct ProcessInfo {
    process: *mut c_void,
    thread: *mut c_void,
    pid: u32,
    tid: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        application: *const u16,
        command: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInfo,
    ) -> i32;
    fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    fn ResumeThread(thread: *mut c_void) -> u32;
    fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetHandleInformation(handle: *mut c_void, flags: *mut u32) -> i32;
}

struct Child {
    process: OwnedHandle,
    thread: OwnedHandle,
}
impl Child {
    fn suspended(mode: &str) -> Self {
        let exe = std::path::Path::new(env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend"));
        let app: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        // Chemin Cargo contrôlé, modes constants du banc ; jamais une API produit.
        assert!(!exe.to_string_lossy().contains('"'));
        let mut command: Vec<u16> = format!("\"{}\" {mode}", exe.display())
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut startup: StartupInfo = unsafe { std::mem::zeroed() };
        startup.size = std::mem::size_of::<StartupInfo>() as u32;
        let mut info: ProcessInfo = unsafe { std::mem::zeroed() };
        assert_ne!(
            unsafe {
                CreateProcessW(
                    app.as_ptr(),
                    command.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    0x0800_0004,
                    std::ptr::null(),
                    std::ptr::null(),
                    &startup,
                    &mut info,
                )
            },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        Self {
            process: unsafe { OwnedHandle::from_raw_handle(info.process) },
            thread: unsafe { OwnedHandle::from_raw_handle(info.thread) },
        }
    }
    fn attach_and_resume(&self, job: &KillJob) {
        assert_ne!(
            unsafe { AssignProcessToJobObject(job.handle(), self.process.as_raw_handle()) },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        assert_eq!(unsafe { ResumeThread(self.thread.as_raw_handle()) }, 1);
    }
    fn stopped(&self) {
        assert_eq!(
            unsafe { WaitForSingleObject(self.process.as_raw_handle(), 2000) },
            0
        );
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        // Filet de sécurité du banc si une assertion échoue avant attachement.
        unsafe {
            TerminateProcess(self.process.as_raw_handle(), 1);
            WaitForSingleObject(self.process.as_raw_handle(), 2000);
        }
    }
}

#[test]
fn suspended_child_dies_on_last_job_close_without_running() {
    let job = KillJob::new().unwrap();
    let mut flags = u32::MAX;
    assert_ne!(unsafe { GetHandleInformation(job.handle(), &mut flags) }, 0);
    assert_eq!(flags & 1, 0, "job must not be inheritable");
    let child = Child::suspended("--lab-idle");
    assert_ne!(
        unsafe { AssignProcessToJobObject(job.handle(), child.process.as_raw_handle()) },
        0
    );
    drop(job);
    child.stopped();
}

#[test]
fn last_job_close_kills_fake_parent_and_descendant() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let job = KillJob::new().unwrap();
    let child = Child::suspended(&format!(
        "--lab-job-tree {}",
        listener.local_addr().unwrap().port()
    ));
    child.attach_and_resume(&job);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("fake descendant did not connect: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut pid = [0; 4];
    stream.read_exact(&mut pid).unwrap();
    let raw = unsafe { OpenProcess(0x0010_0000, 0, u32::from_le_bytes(pid)) };
    assert!(!raw.is_null());
    let descendant = unsafe { OwnedHandle::from_raw_handle(raw) };
    assert_eq!(
        unsafe { WaitForSingleObject(descendant.as_raw_handle(), 0) },
        258
    );
    drop(job);
    child.stopped();
    assert_eq!(
        unsafe { WaitForSingleObject(descendant.as_raw_handle(), 2000) },
        0
    );
}
