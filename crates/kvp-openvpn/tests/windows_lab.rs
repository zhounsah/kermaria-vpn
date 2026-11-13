#![cfg(all(windows, feature = "test-backend"))]
use kvp_openvpn::windows_lab::{observe_and_stop, observe_hold_and_stop, ExclusiveLabListener};
use std::net::{Ipv4Addr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
    fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}
struct ProcessWatch(*mut std::ffi::c_void);
impl ProcessWatch {
    fn new(child: &Child) -> Self {
        let handle = unsafe { OpenProcess(0x0010_0000, 0, child.id()) }; // SYNCHRONIZE
        assert!(!handle.is_null());
        Self(handle)
    }
    fn assert_stopped(&self) {
        assert_eq!(unsafe { WaitForSingleObject(self.0, 0) }, 0);
    }
}
impl Drop for ProcessWatch {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn spawn(arg: &str, port: Option<u16>) -> Child {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend"));
    cmd.arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(port) = port {
        cmd.arg(port.to_string());
    }
    cmd.spawn().unwrap()
}

#[test]
fn observes_real_os_peer_then_stops_fake_child() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let child = spawn("--lab-tcp", Some(listener.port().unwrap()));
    let pid = child.id();
    let watch = ProcessWatch::new(&child);
    let observed = observe_and_stop(listener, child, Duration::from_secs(3)).unwrap();
    assert_eq!(observed.child_pid(), pid);
    watch.assert_stopped();
}

#[test]
fn observes_hold_passively_then_stops_and_closes() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let port = listener.port().unwrap();
    let child = spawn("--lab-hold", Some(port));
    let pid = child.id();
    let watch = ProcessWatch::new(&child);
    let observation = observe_hold_and_stop(listener, child, Duration::from_secs(3)).unwrap();
    assert_eq!(observation.child_pid(), pid);
    watch.assert_stopped();
}

#[test]
fn delayed_hold_inside_budget_is_not_premature_timeout() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let child = spawn("--lab-delayed-hold", Some(listener.port().unwrap()));
    let watch = ProcessWatch::new(&child);
    observe_hold_and_stop(listener, child, Duration::from_secs(3)).unwrap();
    watch.assert_stopped();
}

#[test]
fn rejects_unexpected_or_malformed_management_and_stops_child() {
    for mode in ["--lab-client", "--lab-bad-hold", "--lab-big"] {
        let listener = ExclusiveLabListener::bind().unwrap();
        let child = spawn(mode, Some(listener.port().unwrap()));
        let watch = ProcessWatch::new(&child);
        assert_eq!(
            observe_hold_and_stop(listener, child, Duration::from_secs(3))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
        watch.assert_stopped();
    }
}

#[test]
fn no_hold_by_deadline_stops_child() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let child = spawn("--lab-tcp", Some(listener.port().unwrap()));
    let watch = ProcessWatch::new(&child);
    assert_eq!(
        observe_hold_and_stop(listener, child, Duration::from_millis(350))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    watch.assert_stopped();
}

#[test]
fn drip_cannot_extend_hold_deadline() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let child = spawn("--lab-trickle", Some(listener.port().unwrap()));
    let watch = ProcessWatch::new(&child);
    let start = Instant::now();
    assert_eq!(
        observe_hold_and_stop(listener, child, Duration::from_millis(350))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(3));
    watch.assert_stopped();
}

#[test]
fn hold_observation_rejects_wrong_peer_and_stops_child() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let _intruder = TcpStream::connect((Ipv4Addr::LOCALHOST, listener.port().unwrap())).unwrap();
    let child = spawn("--lab-idle", None);
    let watch = ProcessWatch::new(&child);
    assert_eq!(
        observe_hold_and_stop(listener, child, Duration::from_secs(3))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    watch.assert_stopped();
}

#[test]
fn rejects_wrong_peer_and_stops_owned_child() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let _intruder = TcpStream::connect((Ipv4Addr::LOCALHOST, listener.port().unwrap())).unwrap();
    let child = spawn("--lab-idle", None);
    let watch = ProcessWatch::new(&child);
    assert_eq!(
        observe_and_stop(listener, child, Duration::from_secs(3))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    watch.assert_stopped();
}

#[test]
fn times_out_and_closes_listener_and_process() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let port = listener.port().unwrap();
    let child = spawn("--lab-idle", None);
    let watch = ProcessWatch::new(&child);
    let now = Instant::now();
    assert_eq!(
        observe_and_stop(listener, child, Duration::from_millis(200))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::TimedOut
    );
    assert!(now.elapsed() < Duration::from_secs(4));
    watch.assert_stopped();
    assert!(TcpStream::connect_timeout(
        &std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_millis(200)
    )
    .is_err());
}

#[repr(C)]
struct SockAddrIn {
    family: u16,
    port: u16,
    address: u32,
    zero: [u8; 8],
}
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn socket(family: i32, kind: i32, protocol: i32) -> usize;
    fn setsockopt(s: usize, level: i32, name: i32, value: *const u8, size: i32) -> i32;
    fn bind(s: usize, address: *const SockAddrIn, size: i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn WSAGetLastError() -> i32;
}

#[test]
fn exclusive_listener_rejects_reuseaddr_bind() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let raw = unsafe { socket(2, 1, 6) };
    assert_ne!(raw, usize::MAX);
    let flag: i32 = 1;
    assert_eq!(
        unsafe { setsockopt(raw, 0xffff, 4, (&flag as *const i32).cast(), 4) },
        0
    );
    let addr = SockAddrIn {
        family: 2,
        port: listener.port().unwrap().to_be(),
        address: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()),
        zero: [0; 8],
    };
    let result = unsafe { bind(raw, &addr, std::mem::size_of::<SockAddrIn>() as i32) };
    let error = unsafe { WSAGetLastError() };
    unsafe {
        closesocket(raw);
    }
    assert_eq!(result, -1);
    assert!(
        matches!(error, 10013 | 10048),
        "unexpected Winsock error: {error}"
    );
}

#[test]
fn unrelated_child_cannot_keep_listener_alive_by_inheritance() {
    let listener = ExclusiveLabListener::bind().unwrap();
    let port = listener.port().unwrap();
    // std::process::Command peut hériter des handles Win32 héritables.
    let mut child = spawn("--lab-idle", None);
    drop(listener);
    let result = TcpStream::connect_timeout(
        &std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        Duration::from_millis(150),
    );
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(result.is_err(), "unrelated child retained the listener");
}
