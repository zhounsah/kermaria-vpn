use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use crate::{FrameOrigin, Key, State};
use kvp_switch::{Port, PortKind};

#[cfg(any(windows, test))]
const CAPTURE_FRAME_LIMIT: u32 = 1514;

#[cfg(any(windows, test))]
const CAPTURE_TRUNK_FRAME_LIMIT: u32 = CAPTURE_FRAME_LIMIT + 4;

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum CaptureLength {
    Frame(usize),
    Invalid,
    Oversized,
}

#[cfg(any(windows, test))]
enum Captured {
    Empty,
    Invalid,
    Oversized,
    Frame(Vec<u8>),
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum CapturePause {
    Continue,
    Idle,
    Yield,
}

#[cfg(any(windows, test))]
const REJECTED_RECORDS_PER_YIELD: u8 = 64;

#[cfg(any(windows, test))]
impl Captured {
    fn pause(&self, pending_injection: bool, rejected_records: &mut u8) -> CapturePause {
        match self {
            Self::Invalid | Self::Oversized => {
                // A failed size or format check consumed a capture record.
                // Revisit the receive queue promptly, with a periodic yield.
                *rejected_records += 1;
                if *rejected_records >= REJECTED_RECORDS_PER_YIELD {
                    *rejected_records = 0;
                    CapturePause::Yield
                } else {
                    CapturePause::Continue
                }
            }
            Self::Empty | Self::Frame(_) => {
                *rejected_records = 0;
                if matches!(self, Self::Empty) && !pending_injection {
                    CapturePause::Idle
                } else {
                    CapturePause::Continue
                }
            }
        }
    }
}

#[cfg(any(windows, test))]
fn capture_length(captured: u32, wire: u32, trunk: bool) -> CaptureLength {
    let limit = if trunk {
        CAPTURE_TRUNK_FRAME_LIMIT
    } else {
        CAPTURE_FRAME_LIMIT
    };
    if captured < 14 || captured != wire {
        CaptureLength::Invalid
    } else if captured > limit {
        CaptureLength::Oversized
    } else {
        CaptureLength::Frame(captured as usize)
    }
}

#[cfg(any(windows, test))]
fn valid_full_trunk_frame(frame: &[u8]) -> bool {
    // Length alone does not distinguish an Ethernet tag from an offload
    // indication. Use the same single-tag parser as the fabric.
    kvp_switch::parse_frame(frame).is_ok_and(|info| info.vlan.is_some())
}

#[derive(Default)]
pub(super) struct Counters {
    pub(super) captured_frames: u64,
    pub(super) injected_frames: u64,
    pub(super) oversized_capture_rejections: u64,
    pub(super) ingress_rate_limit_rejections: u64,
}

pub(super) struct Frame {
    pub(super) origin: FrameOrigin,
    pub(super) bytes: Vec<u8>,
}

impl Frame {
    pub(super) fn source_is_admitted(&self, state: &State, bridge: &Key) -> bool {
        // Preserve the existing bridge egress contract: only an admitted
        // session, now identified by full org/hub/port/generation, may inject.
        matches!(&self.origin, FrameOrigin::Session { .. }) &&
            self.origin.organization() == bridge.0 && self.origin.is_current(state)
    }
}

pub(super) fn fabric_port<'a>(state: &'a State, key: &Key) -> Option<&'a Port> {
    state.fabric.hub(&key.0, &key.0, &key.1).ok()?.port(key.2)
        .filter(|port| port.kind == PortKind::Bridge)
}

pub(super) fn start(state: &Arc<Mutex<State>>, live: &Arc<AtomicBool>) {
    let state_guard = state.lock().expect("state lock");
    let epoch = state_guard.epoch;
    for segment in &state_guard.policy.ethernet_segments {
        if let Some(bridge) = &segment.bridge {
            let key = (
                state_guard.policy.organization_id.clone(),
                segment.hub_id.clone(),
                bridge.port_id,
            );
            if fabric_port(&state_guard, &key).is_none() {
                continue;
            }
            let state = state.clone();
            let live = live.clone();
            let interface_id = bridge.interface_id.clone();
            let trunk = bridge.trunk.is_some();
            tokio::task::spawn_blocking(move || {
                let current = || is_current(&state.lock().expect("state lock"), &live, epoch);
                let mut delay = Duration::from_secs(1);
                while current() {
                    let Err(error) = windows::run(&state, &live, epoch, &key, &interface_id, trunk)
                    else {
                        break;
                    };
                    let mut record = crate::event_record(
                        crate::AuditMode::Commercial,
                        "bridge_error",
                        &key.0,
                        &key.1,
                        key.2,
                    );
                    record["reason"] = error.to_string().into();
                    eprintln!("{record}");
                    if error.kind() == io::ErrorKind::Unsupported {
                        break;
                    }
                    let retry = Instant::now() + delay;
                    while current() && Instant::now() < retry {
                        thread::sleep(Duration::from_millis(250));
                    }
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            });
        }
    }
}

fn is_current(shared: &State, live: &AtomicBool, epoch: u64) -> bool {
    live.load(Ordering::Acquire)
        && shared.epoch == epoch
        && crate::unix_now()
            .is_some_and(|now| (shared.policy.issued_at..shared.policy.expires_at).contains(&now))
}

#[cfg(not(windows))]
mod windows {
    use super::*;

    pub(super) fn run(
        _: &Mutex<State>,
        _: &AtomicBool,
        _: u64,
        _: &crate::Key,
        _: &str,
        _: bool,
    ) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows Ethernet bridge required",
        ))
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::{dispatch_frame, event, AuditMode};
    use std::{
        ffi::{c_char, c_int, c_void, CString},
        io, mem, ptr, slice, thread,
        time::Duration,
    };
    use tokio::sync::mpsc;

    type Handle = *mut c_void;
    const ERROR_BUFFER_SIZE: usize = 256;
    const PCAP_OPENFLAG_PROMISCUOUS: c_int = 1;
    const PCAP_OPENFLAG_NOCAPTURE_LOCAL: c_int = 8;
    const DLT_EN10MB: c_int = 1;

    #[repr(C)]
    struct PacketHeader {
        seconds: i32,
        microseconds: i32,
        captured_length: u32,
        wire_length: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(path: *mut u16, size: u32) -> u32;
        fn LoadLibraryExW(path: *const u16, file: Handle, flags: u32) -> Handle;
        fn GetProcAddress(library: Handle, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(library: Handle) -> c_int;
    }

    struct Library(Handle);
    impl Library {
        fn open() -> io::Result<Self> {
            let mut system = [0u16; 260];
            let length =
                unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
            if length == 0 || length >= system.len() {
                return Err(io::Error::other("Windows system directory unavailable"));
            }
            let path: Vec<_> = system[..length]
                .iter()
                .copied()
                .chain(r"\Npcap\wpcap.dll".encode_utf16())
                .chain([0])
                .collect();
            // Search dependencies in Npcap's installed directory and System32.
            let library = unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), 0x100 | 0x800) };
            if library.is_null() {
                return Err(io::Error::other(format!(
                    "Npcap unavailable: {}",
                    io::Error::last_os_error()
                )));
            }
            Ok(Self(library))
        }

        fn symbol(&self, name: &'static [u8]) -> io::Result<*mut c_void> {
            let address = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) };
            if address.is_null() {
                return Err(io::Error::other("Npcap API unavailable"));
            }
            Ok(address)
        }
    }
    impl Drop for Library {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }

    type CaptureNext =
        unsafe extern "C" fn(Handle, *mut *const PacketHeader, *mut *const u8) -> c_int;

    struct Capture {
        handle: Handle,
        next: CaptureNext,
        send: unsafe extern "C" fn(Handle, *const u8, c_int) -> c_int,
        close: unsafe extern "C" fn(Handle),
        _library: Library,
    }
    impl Capture {
        fn open(interface_id: &str) -> io::Result<Self> {
            let library = Library::open()?;
            macro_rules! symbol {
                ($name:literal, $ty:ty) => {{
                    // The symbol and signature are from the Npcap C ABI.
                    unsafe {
                        mem::transmute::<*mut c_void, $ty>(
                            library.symbol(concat!($name, "\0").as_bytes())?,
                        )
                    }
                }};
            }
            let open = symbol!(
                "pcap_open",
                unsafe extern "C" fn(
                    *const c_char,
                    c_int,
                    c_int,
                    c_int,
                    *mut c_void,
                    *mut c_char,
                ) -> Handle
            );
            let close = symbol!("pcap_close", unsafe extern "C" fn(Handle));
            let datalink = symbol!("pcap_datalink", unsafe extern "C" fn(Handle) -> c_int);
            let nonblock = symbol!(
                "pcap_setnonblock",
                unsafe extern "C" fn(Handle, c_int, *mut c_char) -> c_int
            );
            let next = symbol!("pcap_next_ex", CaptureNext);
            let send = symbol!(
                "pcap_sendpacket",
                unsafe extern "C" fn(Handle, *const u8, c_int) -> c_int
            );
            let name = CString::new(format!(
                r"\Device\NPF_{{{}}}",
                interface_id.to_ascii_uppercase()
            ))
            .map_err(|_| io::Error::other("invalid bridge interface"))?;
            let mut error = [0 as c_char; ERROR_BUFFER_SIZE];
            // NPF suppresses loopback on the handle that injects frames. Use
            // the same handle for capture and injection.
            let handle = unsafe {
                open(
                    name.as_ptr(),
                    65535,
                    PCAP_OPENFLAG_PROMISCUOUS | PCAP_OPENFLAG_NOCAPTURE_LOCAL,
                    1,
                    ptr::null_mut(),
                    error.as_mut_ptr(),
                )
            };
            if handle.is_null() {
                return Err(io::Error::other(format!(
                    "cannot open Ethernet interface {interface_id}"
                )));
            }
            let capture = Self {
                handle,
                next,
                send,
                close,
                _library: library,
            };
            if unsafe { datalink(handle) } != DLT_EN10MB
                || unsafe { nonblock(handle, 1, error.as_mut_ptr()) } != 0
            {
                return Err(io::Error::other(
                    "bridge requires nonblocking Ethernet capture",
                ));
            }
            Ok(capture)
        }

        fn read(&mut self, trunk: bool) -> io::Result<Captured> {
            let (mut header, mut data) = (ptr::null(), ptr::null());
            match unsafe { (self.next)(self.handle, &mut header, &mut data) } {
                0 => Ok(Captured::Empty),
                1 if !header.is_null() && !data.is_null() => {
                    let header = unsafe { &*header };
                    let len = match capture_length(header.captured_length, header.wire_length, trunk) {
                        CaptureLength::Frame(len) => len,
                        CaptureLength::Invalid => return Ok(Captured::Invalid),
                        CaptureLength::Oversized => return Ok(Captured::Oversized),
                    };
                    // Npcap owns the buffer until the next read on this handle.
                    let bytes = unsafe { slice::from_raw_parts(data, len) };
                    if len > CAPTURE_FRAME_LIMIT as usize && !valid_full_trunk_frame(bytes) {
                        return Ok(Captured::Oversized);
                    }
                    let mut frame = bytes.to_vec();
                    frame.resize(len.max(60), 0);
                    Ok(Captured::Frame(frame))
                }
                _ => Err(io::Error::other("Ethernet capture stopped")),
            }
        }

        fn write(&mut self, frame: &[u8]) -> io::Result<()> {
            if unsafe { (self.send)(self.handle, frame.as_ptr(), frame.len() as c_int) } != 0 {
                return Err(io::Error::other("Ethernet injection failed"));
            }
            Ok(())
        }
    }
    impl Drop for Capture {
        fn drop(&mut self) {
            unsafe {
                (self.close)(self.handle);
            }
        }
    }

    pub(super) fn run(
        state: &Mutex<State>,
        live: &AtomicBool,
        epoch: u64,
        key: &Key,
        interface_id: &str,
        trunk: bool,
    ) -> io::Result<()> {
        let current = |shared: &State| is_current(shared, live, epoch);
        let mut capture = Capture::open(interface_id)?;
        let mut incoming = {
            let mut shared = state.lock().expect("state lock");
            if !current(&shared) {
                return Ok(());
            }
            let (tx, rx) = mpsc::channel::<Frame>(shared.policy.queue_capacity);
            shared.bridge_senders.insert(key.clone(), tx);
            shared.bridge_counters.entry(key.clone()).or_default();
            rx
        };
        event(AuditMode::Commercial, "bridge_open", &key.0, &key.1, key.2);
        let mut oversized_reported = false;
        let mut rejected_records = 0;
        let result = (|| loop {
            let captured = capture.read(trunk)?;
            let outgoing = incoming.try_recv().ok();
            let pause = captured.pause(outgoing.is_some(), &mut rejected_records);
            {
                let mut shared = state.lock().expect("state lock");
                if !current(&shared) {
                    return Ok(());
                }
                let enabled = fabric_port(&shared, key).is_some_and(|port| port.enabled);
                if enabled {
                    if matches!(&captured, Captured::Oversized) {
                        if let Some(counters) = shared.bridge_counters.get_mut(key) {
                            counters.oversized_capture_rejections =
                                counters.oversized_capture_rejections.saturating_add(1);
                        }
                        if !oversized_reported {
                            event(
                                AuditMode::Commercial,
                                "bridge_capture_oversized_rejected",
                                &key.0,
                                &key.1,
                                key.2,
                            );
                            oversized_reported = true;
                        }
                    }
                    if let Some(frame) =
                        outgoing.filter(|frame| frame.source_is_admitted(&shared, key))
                    {
                        capture.write(&frame.bytes)?;
                        if let Some(counters) = shared.bridge_counters.get_mut(key) {
                            counters.injected_frames = counters.injected_frames.saturating_add(1);
                        }
                    }
                    if let Captured::Frame(frame) = captured {
                        if let Some(counters) = shared.bridge_counters.get_mut(key) {
                            counters.captured_frames = counters.captured_frames.saturating_add(1);
                        }
                        let now =
                            shared.start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        dispatch_frame(
                            &mut shared,
                            AuditMode::Commercial,
                            &key.0,
                            &key.1,
                            key.2,
                            [0; 16],
                            frame,
                            now,
                            "physical_ethernet",
                        );
                    }
                }
            }
            match pause {
                CapturePause::Continue => (),
                CapturePause::Idle => thread::sleep(Duration::from_millis(1)),
                CapturePause::Yield => thread::yield_now(),
            }
        })();
        let mut shared = state.lock().expect("state lock");
        if shared.epoch == epoch {
            shared.bridge_senders.remove(key);
            if let Ok(hub) = shared.fabric.hub_mut(&key.0, &key.0, &key.1) {
                let _ = hub.forget_port(key.2);
            }
        }
        event(
            AuditMode::Commercial,
            "bridge_closed",
            &key.0,
            &key.1,
            key.2,
        );
        result
    }
}

#[cfg(test)]
mod capture_tests {
    use super::{capture_length, valid_full_trunk_frame, CaptureLength, Captured, CapturePause, REJECTED_RECORDS_PER_YIELD};

    #[test]
    fn rejected_capture_records_are_work_and_yield_periodically() {
        let mut streak = 0;
        assert_eq!(Captured::Empty.pause(false, &mut streak), CapturePause::Idle);
        assert_eq!(Captured::Empty.pause(true, &mut streak), CapturePause::Continue);
        for i in 1..=REJECTED_RECORDS_PER_YIELD {
            let record = if i % 2 == 0 { Captured::Invalid } else { Captured::Oversized };
            let expected = if i == REJECTED_RECORDS_PER_YIELD { CapturePause::Yield } else { CapturePause::Continue };
            assert_eq!(record.pause(false, &mut streak), expected);
        }
        assert_eq!(streak, 0);
        assert_eq!(Captured::Oversized.pause(false, &mut streak), CapturePause::Continue);
        let frame = Captured::Frame(vec![0; 60]);
        assert_eq!(frame.pause(false, &mut streak), CapturePause::Continue);
        assert_eq!(streak, 0);
        assert_eq!(Captured::Empty.pause(false, &mut streak), CapturePause::Idle);
    }

    #[test]
    fn capture_keeps_the_ethernet_bounds_and_requires_complete_frames() {
        assert_eq!(capture_length(14, 14, false), CaptureLength::Frame(14));
        assert_eq!(capture_length(1514, 1514, false), CaptureLength::Frame(1514));
        assert_eq!(capture_length(13, 13, false), CaptureLength::Invalid);
        assert_eq!(capture_length(1514, 14654, false), CaptureLength::Invalid);
        assert_eq!(capture_length(1515, 1515, false), CaptureLength::Oversized);
        assert_eq!(capture_length(14654, 14654, false), CaptureLength::Oversized);
    }

    #[test]
    fn ipv6_p4_capture_allows_full_single_tag_only_on_trunk() {
        let mut frame = vec![0; 1518];
        frame[..6].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[12..18].copy_from_slice(&[0x81, 0, 0, 7, 0x86, 0xdd]);
        let parsed = kvp_switch::parse_frame(&frame).unwrap();
        assert_eq!(parsed.vlan, Some(7));
        assert_eq!(parsed.ether_type, 0x86dd);
        assert_eq!(capture_length(1514, 1514, false), CaptureLength::Frame(1514));
        assert_eq!(capture_length(1518, 1518, false), CaptureLength::Oversized);
        assert_eq!(capture_length(1518, 1518, true), CaptureLength::Frame(1518));
        assert_eq!(capture_length(1514, 1518, true), CaptureLength::Invalid);
        assert_eq!(capture_length(1519, 1519, true), CaptureLength::Oversized);
        assert_eq!(capture_length(14654, 14654, true), CaptureLength::Oversized);
        assert!(valid_full_trunk_frame(&frame));
        assert!(!valid_full_trunk_frame(&frame[..17]));

        let mut untagged = frame.clone();
        untagged[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        assert!(!valid_full_trunk_frame(&untagged));
        let mut stacked = frame.clone();
        stacked[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
        assert!(!valid_full_trunk_frame(&stacked));
        frame[14..16].copy_from_slice(&4095u16.to_be_bytes());
        assert!(!valid_full_trunk_frame(&frame));
    }
}
