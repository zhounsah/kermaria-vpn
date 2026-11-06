#![cfg(all(windows, feature = "test-backend"))]
// Même KillJob que le prévol et le faux superviseur.
#[path = "../src/windows_job.rs"]
mod implementation;
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetHandleInformation(handle: *mut c_void, flags: *mut u32) -> i32;
}
struct Process(OwnedHandle);
impl Process {
    fn open(pid: u32) -> Self {
        let raw = unsafe { OpenProcess(0x0010_0000, 0, pid) };
        assert!(!raw.is_null(), "{}", std::io::Error::last_os_error());
        Self(unsafe { OwnedHandle::from_raw_handle(raw) })
    }
    fn alive(&self) {
        assert_eq!(
            unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) },
            258
        );
    }
    fn stopped(&self) {
        assert_eq!(
            unsafe { WaitForSingleObject(self.0.as_raw_handle(), 3000) },
            0
        );
    }
}
struct Supervisor {
    child: Child,
    _image: File,
}
impl Supervisor {
    fn spawn(lab: &str, port: u16, scenario: &str) -> Self {
        // Aucun chemin en entrée : seulement l'artefact Cargo de ce banc.
        let exe = env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend");
        let image = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(exe)
            .unwrap();
        let child = Command::new(exe)
            .args(["--lab-atomic", lab, &port.to_string(), scenario])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        Self {
            child,
            _image: image,
        }
    }
    fn terminate(&mut self) {
        // TerminateProcess via Child::kill : aucun unwind du propriétaire.
        self.child.kill().unwrap();
        assert!(!self.child.wait().unwrap().success());
    }
    fn exited(&mut self, success: bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert_eq!(status.success(), success);
                return;
            }
            assert!(Instant::now() < deadline, "supervisor did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Supervisor {
    fn drop(&mut self) {
        // Filet d'échec du banc : tuer le propriétaire ferme son Job. Aucun
        // kill manuel des enfants n'établit les assertions de succès.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn listener() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}
fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("fake backend did not connect: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}
fn line(stream: &mut BufReader<TcpStream>) -> String {
    let mut line = String::new();
    Read::take(stream, 129).read_line(&mut line).unwrap();
    assert!(
        line.len() <= 128 && line.ends_with('\n'),
        "invalid observation"
    );
    line
}
fn send(stream: &mut BufReader<TcpStream>, command: &str) {
    stream.get_mut().write_all(command.as_bytes()).unwrap();
}
fn start(scenario: &str) -> (Supervisor, TcpListener, BufReader<TcpStream>) {
    let listener = listener();
    let supervisor = Supervisor::spawn("LAB_ONLY", listener.local_addr().unwrap().port(), scenario);
    let mut stream = BufReader::new(accept(&listener));
    assert_eq!(
        line(&mut stream),
        format!("READY {}\n", supervisor.child.id())
    );
    (supervisor, listener, stream)
}
fn create(stream: &mut BufReader<TcpStream>) -> Process {
    send(stream, "create\n");
    let created = line(stream);
    let fields: Vec<_> = created.split_whitespace().collect();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0], "CREATED");
    assert_eq!(fields[2], "IN_JOB"); // IsProcessInJob exact, avant ResumeThread
    let process = Process::open(fields[1].parse().unwrap());
    process.alive();
    process
}
#[test]
fn atomic_suspended_child_dies_when_supervisor_is_terminated() {
    let (mut supervisor, listener, mut stream) = start("suspended");
    let child = create(&mut stream);
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    supervisor.terminate();
    child.stopped();
}
#[test]
fn atomic_running_tree_dies_when_supervisor_is_terminated() {
    running_tree(true);
}
#[test]
fn atomic_last_job_close_kills_tree_while_supervisor_lives() {
    running_tree(false);
}
fn running_tree(terminate: bool) {
    let (mut supervisor, listener, mut stream) = start("running");
    let child = create(&mut stream);
    send(&mut stream, "continue\n");
    assert_eq!(line(&mut stream), "RUNNING\n");
    let mut descendant_stream = accept(&listener);
    let mut pid = [0; 4];
    descendant_stream.read_exact(&mut pid).unwrap();
    let pid = u32::from_le_bytes(pid);
    let descendant = Process::open(pid);
    descendant.alive();
    send(&mut stream, &format!("check {pid}\n"));
    assert_eq!(line(&mut stream), format!("MEMBER {pid}\n"));
    child.alive();
    if terminate {
        supervisor.terminate();
    } else {
        send(&mut stream, "stop\n");
        assert_eq!(line(&mut stream), "STOPPED\n");
        assert!(supervisor.child.try_wait().unwrap().is_none());
    }
    // Les sockets d'observation restent ouvertes pendant ces assertions.
    child.stopped();
    descendant.stopped();
    if !terminate {
        send(&mut stream, "finish\n");
        supervisor.exited(true);
    }
}
#[test]
fn atomic_creation_error_and_unwind_roll_back_before_resume() {
    for scenario in ["drop", "panic", "resume-error"] {
        let (mut supervisor, listener, mut stream) = start(scenario);
        let child = create(&mut stream);
        send(&mut stream, "continue\n");
        if scenario == "resume-error" {
            assert_eq!(line(&mut stream), "RESUME_ERROR 6\n");
        }
        if scenario != "panic" {
            assert_eq!(line(&mut stream), "STOPPED\n");
        }
        child.stopped();
        if scenario != "panic" {
            assert!(supervisor.child.try_wait().unwrap().is_none());
            send(&mut stream, "finish\n");
        }
        supervisor.exited(scenario != "panic");
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }
}
#[test]
fn native_attribute_and_create_failures_do_not_leak_handles_or_launch() {
    let (mut supervisor, listener, mut stream) = start("rollback");
    send(&mut stream, "create\n");
    let result = line(&mut stream);
    let fields: Vec<_> = result.split_whitespace().collect();
    println!("Native rollback observation: {}", result.trim_end());
    assert_eq!(fields.len(), 6);
    assert_eq!(fields[0], "ROLLBACK");
    assert_eq!(
        fields[2], fields[3],
        "64 failures must release every handle"
    );
    assert_eq!(fields[4], "24"); // ERROR_BAD_LENGTH, JOB_LIST taille nulle
    assert_eq!(fields[5], "6"); // ERROR_INVALID_HANDLE, liste contenant NULL
    supervisor.exited(true);
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
}
#[test]
fn atomic_observer_disconnect_rolls_back_suspended_child() {
    let (mut supervisor, listener, mut stream) = start("suspended");
    let child = create(&mut stream);
    drop(stream);
    child.stopped();
    supervisor.exited(false);
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
}
#[test]
fn termination_before_create_has_no_child_or_launch_fallback() {
    let (mut supervisor, listener, _stream) = start("suspended");
    supervisor.terminate();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
}
#[test]
fn atomic_entry_refuses_missing_opt_in_and_unknown_scenario() {
    for (lab, scenario) in [("", "suspended"), ("LAB_ONLY", "openvpn.exe")] {
        let listener = listener();
        let mut supervisor =
            Supervisor::spawn(lab, listener.local_addr().unwrap().port(), scenario);
        supervisor.exited(false);
        assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }
}
#[test]
fn kill_job_handle_cannot_be_inherited() {
    let job = implementation::KillJob::new().unwrap();
    let mut flags = u32::MAX;
    assert_ne!(unsafe { GetHandleInformation(job.handle(), &mut flags) }, 0);
    assert_eq!(flags & 1, 0);
}
