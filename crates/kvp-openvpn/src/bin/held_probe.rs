//! Outil de banc opt-in : seulement lancement en HOLD, observation et arrêt.
#[cfg(target_os = "linux")]
fn probe() -> std::io::Result<()> {
    use kvp_openvpn::supervisor::{HeldBackend, LabConfig};
    use std::{io, path::Path, time::Duration};
    let args: Vec<_> = std::env::args_os().collect();
    if std::env::var("KVP_OPENVPN_RUST_HELD").as_deref() != Ok("LAB_ONLY") || args.len() != 5 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "lab opt-in required",
        ));
    }
    let mode = args[4].to_str().unwrap_or("");
    if !["observe", "deadline", "backend-exit"].contains(&mode) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid lab mode",
        ));
    }
    let config = LabConfig {
        executable: Path::new(&args[1]),
        config_file: Path::new(&args[2]),
        socket_parent: Path::new(&args[3]),
        startup_timeout: Duration::from_secs(3),
        idle_timeout: Duration::from_millis(800),
    };
    let mut backend = HeldBackend::launch(&config).inspect_err(|e| {
        eprintln!("LAB_ONLY rust_stage=launch error={:?}", e.kind());
    })?;
    let pid = backend
        .pid()
        .ok_or_else(|| io::Error::other("missing backend"))?;
    let observation = backend.observe().inspect_err(|e| {
        eprintln!("LAB_ONLY rust_stage=observe error={:?}", e.kind());
    })?;
    if observation.management_version == 0 {
        return Err(io::Error::other("missing management version"));
    }
    match mode {
        "deadline" => {
            std::thread::sleep(Duration::from_millis(850));
            if backend.observe().unwrap_err().kind() != io::ErrorKind::TimedOut
                || backend.pid().is_some()
            {
                return Err(io::Error::other("deadline not closed"));
            }
        }
        "backend-exit" => {
            unsafe extern "C" {
                fn kill(pid: i32, signal: i32) -> i32;
            }
            if unsafe { kill(pid as i32, 9) } != 0 {
                return Err(io::Error::last_os_error());
            }
            std::thread::sleep(Duration::from_millis(50));
            if backend.observe().is_ok() || backend.pid().is_some() {
                return Err(io::Error::other("exit not closed"));
            }
        }
        _ => {
            backend.observe()?;
        }
    }
    backend.stop()?;
    if Path::new(&format!("/proc/{pid}")).exists() {
        return Err(io::Error::other("backend not reaped"));
    }
    println!("LAB_ONLY rust_supervisor=true held=true peer_image_netns_verified=true reaped=true hold_released=false");
    Ok(())
}

fn main() {
    #[cfg(target_os = "linux")]
    {
        if probe().is_err() {
            // Jamais le message du backend, chemin, configuration ou certificat.
            eprintln!("LAB_ONLY rust_supervisor_refused");
            std::process::exit(1);
        }
    }
    #[cfg(not(target_os = "linux"))]
    std::process::exit(1);
}
