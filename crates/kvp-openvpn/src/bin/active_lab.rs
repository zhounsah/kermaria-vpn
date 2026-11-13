//! Protocole privé du banc : stdin stop/EOF ; aucun management Python.
#[cfg(target_os = "linux")]
fn run() -> std::io::Result<()> {
    use kvp_openvpn::supervisor::{
        active_lab::{private_bytes, LabTunnel},
        LabConfig,
    };
    use std::{
        io::{self, BufRead, Read, Write},
        path::Path,
        sync::mpsc,
        time::{Duration, Instant},
    };
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 7 || std::env::var("KVP_OPENVPN_RUST_ACTIVE").as_deref() != Ok("LAB_ONLY") {
        return Err(io::Error::other("lab opt-in required"));
    }
    let config = LabConfig {
        executable: Path::new(&args[1]),
        config_file: Path::new(&args[2]),
        socket_parent: Path::new(&args[3]),
        startup_timeout: Duration::from_secs(3),
        idle_timeout: Duration::from_secs(60),
    };
    let document = private_bytes(Path::new(&args[4]), 4096)?;
    let sig = private_bytes(Path::new(&args[5]), 64)?;
    let anchor = private_bytes(Path::new(&args[6]), 32)?;
    let mut tunnel = LabTunnel::launch(&config, &document, &sig, &anchor)?;
    let pid = tunnel
        .pid()
        .ok_or_else(|| io::Error::other("missing child"))?;
    println!("LAB_ONLY held_released_by_rust=true pid={pid}");
    io::stdout().flush()?;
    let (send, receive) = mpsc::sync_channel(1);
    // Le thread créateur du backend reste vivant et supervise l'échéance.
    std::thread::spawn(move || {
        let mut line = Vec::new();
        let result = io::stdin().lock().take(6).read_until(b'\n', &mut line);
        let _ = send.send(result.is_ok_and(|n| n == 0 || (n == 5 && line == b"stop\n")));
    });
    let handshake_end = Instant::now() + Duration::from_secs(15);
    let mut ready = false;
    loop {
        match receive.recv_timeout(Duration::from_millis(100)) {
            Ok(true) => {
                tunnel.stop()?;
                println!("LAB_ONLY stopped=true reaped=true");
                return Ok(());
            }
            Ok(false) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                tunnel.stop()?;
                return Err(io::Error::other("invalid lab control"));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        let observed = tunnel.poll().inspect_err(|e| {
            if e.to_string() == "LAB_ONLY peer pin rejected" {
                eprintln!("LAB_ONLY peer_pin_rejected=true");
            } else if e.to_string() == "LAB_ONLY signed lease expired" {
                eprintln!("LAB_ONLY signed_lease_expired=true");
            }
        })?;
        if ready && !observed {
            tunnel.stop()?;
            return Err(io::Error::other("lab session lost"));
        }
        if observed && !ready {
            ready = true;
            println!("LAB_ONLY tls13=true backend_connected=true product_admission=false");
            io::stdout().flush()?;
        }
        if !ready && Instant::now() >= handshake_end {
            tunnel.stop()?;
            eprintln!("LAB_ONLY handshake_deadline=true");
            return Err(io::Error::other("lab handshake deadline"));
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return;
    }
    eprintln!("LAB_ONLY rust_active_refused=true");
    std::process::exit(1);
}
