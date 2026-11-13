//! Job Windows privé : aucun lancement ni possibilité de breakaway.
use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

#[repr(C)]
#[derive(Default)]
struct BasicLimits {
    process_time: i64,
    job_time: i64,
    flags: u32,
    min_working_set: usize,
    max_working_set: usize,
    active_processes: u32,
    affinity: usize,
    priority: u32,
    scheduling: u32,
}

#[repr(C)]
#[derive(Default)]
struct ExtendedLimits {
    basic: BasicLimits,
    io_counters: [u64; 6],
    process_memory: usize,
    job_memory: usize,
    peak_process_memory: usize,
    peak_job_memory: usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(job: *mut c_void, class: i32, data: *const c_void, size: u32)
        -> i32;
}

/// Handle sans nom et non héritable. Le dernier CloseHandle termine les membres
/// du job. Ceci ne constitue pas un bac à sable ni une preuve de provenance.
pub(crate) struct KillJob(OwnedHandle);
impl AsRawHandle for KillJob {
    fn as_raw_handle(&self) -> *mut c_void {
        self.0.as_raw_handle()
    }
}
impl KillJob {
    pub(crate) fn new() -> io::Result<Self> {
        // Attributs NULL : handle non héritable ; nom NULL : aucun job préexistant.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: nouveau handle possédé, fermé exactement une fois par OwnedHandle.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        let mut limits = ExtendedLimits::default();
        limits.basic.flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                9, // JobObjectExtendedLimitInformation
                (&limits as *const ExtendedLimits).cast(),
                std::mem::size_of::<ExtendedLimits>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    #[cfg(test)]
    pub(crate) fn handle(&self) -> *mut c_void {
        self.0.as_raw_handle()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryInformationJobObject(
            job: *mut c_void,
            class: i32,
            data: *mut c_void,
            size: u32,
            returned: *mut u32,
        ) -> i32;
    }
    #[test]
    fn native_job_has_kill_on_close_without_breakaway_flags() {
        let job = KillJob::new().unwrap();
        let mut limits = ExtendedLimits::default();
        let mut returned = 0;
        assert_ne!(
            unsafe {
                QueryInformationJobObject(
                    job.handle(),
                    9,
                    (&mut limits as *mut ExtendedLimits).cast(),
                    std::mem::size_of::<ExtendedLimits>() as u32,
                    &mut returned,
                )
            },
            0
        );
        assert_eq!(returned as usize, std::mem::size_of::<ExtendedLimits>());
        assert_eq!(limits.basic.flags, 0x2000);
    }
}
