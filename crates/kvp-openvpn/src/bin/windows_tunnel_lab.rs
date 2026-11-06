fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    let result = (|| {
        let args: Vec<_> = std::env::args_os().take(5).collect();
        if args.len() != 4 || args[1] != "LAB_ONLY" {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        kvp_openvpn::windows_community_held::tunnel::run(
            "LAB_ONLY",
            std::path::Path::new(&args[2]),
            std::path::Path::new(&args[3]),
        )
    })();
    #[cfg(not(windows))]
    let result: std::io::Result<()> = Err(std::io::ErrorKind::Unsupported.into());
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("LAB_ONLY rust_tunnel=failed error={:?}", e.kind());
            std::process::ExitCode::FAILURE
        }
    }
}
