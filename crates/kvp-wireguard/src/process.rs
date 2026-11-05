//! Bounded execution of a trusted Windows CLI; no child output is logged.
#[cfg(windows)]
use std::{
    io::Read,
    os::windows::io::AsRawHandle,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn PeekNamedPipe(
        handle: *mut std::ffi::c_void,
        buffer: *mut std::ffi::c_void,
        buffer_size: u32,
        bytes_read: *mut u32,
        available: *mut u32,
        remaining: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
const MAX_OUTPUT: usize = 65_536;
#[cfg(windows)]
const DEADLINE: Duration = Duration::from_secs(5);

#[cfg(windows)]
pub(super) fn run(command: &mut Command) -> Result<Vec<u8>, ()> {
    run_bounded(command, DEADLINE, MAX_OUTPUT)
}

#[cfg(not(windows))]
pub(super) fn run(_command: &mut std::process::Command) -> Result<Vec<u8>, ()> {
    Err(())
}

// Peek before each read so it cannot wait for a child or an inherited pipe to
// close. A single reader owns the pipe. The cap applies during capture, not
// after process exit. stderr is discarded to avoid secrets and pipe deadlocks.
#[cfg(windows)]
fn run_bounded(command: &mut Command, timeout: Duration, limit: usize) -> Result<Vec<u8>, ()> {
    let started = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| ())?;
    let result = (|| {
        let mut pipe = child.stdout.take().ok_or(())?;
        let mut output = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            if started.elapsed() >= timeout {
                return Err(());
            }
            let status = child.try_wait().map_err(|_| ())?;
            let mut available = 0u32;
            // Safety: the pipe handle is valid while `pipe` is alive; all other
            // pointers are either null or point to a live DWORD.
            let ok = unsafe {
                PeekNamedPipe(
                    pipe.as_raw_handle().cast(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let code = std::io::Error::last_os_error().raw_os_error();
                if code != Some(109) {
                    return Err(());
                } // ERROR_BROKEN_PIPE
                if let Some(status) = status {
                    return if status.success() {
                        Ok(output)
                    } else {
                        Err(())
                    };
                }
            } else if available > 0 {
                if output.len() == limit {
                    return Err(());
                }
                let want = (available as usize)
                    .min(buffer.len())
                    .min(limit - output.len());
                let n = pipe.read(&mut buffer[..want]).map_err(|_| ())?;
                if n == 0 {
                    return Err(());
                }
                output.extend_from_slice(&buffer[..n]);
                continue;
            } else if let Some(status) = status {
                return if status.success() {
                    Ok(output)
                } else {
                    Err(())
                };
            }
            thread::sleep(Duration::from_millis(5).min(timeout.saturating_sub(started.elapsed())));
        }
    })();
    if result.is_err() {
        // An error may occur after the utility changed the peer; caller must
        // quarantine. Request termination of the direct process without a
        // blocking wait: termination itself can fail or be delayed.
        let _ = child.kill();
        let _ = child.try_wait();
    }
    result
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn helper_process() {
        match std::env::var("KVP_WG_TEST_CHILD").as_deref() {
            Ok("hang") => thread::sleep(Duration::from_secs(20)),
            Ok("flood") => {
                let mut out = std::io::stdout().lock();
                for _ in 0..256 {
                    if out.write_all(&[b'x'; 4096]).is_err() {
                        break;
                    }
                }
            }
            Ok("small") => {
                std::io::stdout().write_all(b"bounded-marker").unwrap();
            }
            Ok("failure") => std::process::exit(17),
            _ => {}
        }
    }
    fn command(mode: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "process::tests::helper_process", "--nocapture"])
            .env("KVP_WG_TEST_CHILD", mode);
        cmd
    }
    #[test]
    fn returns_small_output_and_rejects_unsuccessful_exit() {
        let output = run_bounded(&mut command("small"), Duration::from_secs(5), 65_536).unwrap();
        assert!(output
            .windows(b"bounded-marker".len())
            .any(|s| s == b"bounded-marker"));
        assert!(run_bounded(&mut command("failure"), Duration::from_secs(5), 65_536).is_err());
    }
    #[test]
    fn returns_error_when_process_exceeds_deadline() {
        let start = Instant::now();
        assert!(run_bounded(&mut command("hang"), Duration::from_millis(400), 65_536).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    #[test]
    fn returns_error_when_output_limit_exceeded() {
        let start = Instant::now();
        assert!(run_bounded(&mut command("flood"), Duration::from_secs(5), 8192).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
