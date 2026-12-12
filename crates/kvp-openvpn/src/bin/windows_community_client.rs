//! Private Windows OpenVPN client worker. It is not a service.
#[cfg(windows)]
fn main() {
    if std::env::args_os().len() != 1
        || kvp_openvpn::windows_peer_worker::run_client_stdio().is_err()
    {
        eprintln!("Community native client worker refused");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Windows required");
    std::process::exit(1);
}
