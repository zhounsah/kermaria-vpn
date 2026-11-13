fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    let result = (|| {
        let args: Vec<_> = std::env::args_os().take(6).collect();
        if !(args.len() == 4
            || (args.len() == 5 && (args[4] == "policy-v2" || args[4] == "policy-v2-mtls")))
            || args[1] != "LAB_ONLY"
        {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        }
        let run = if args.len() == 5 && args[4] == "policy-v2-mtls" {
            kvp_openvpn::windows_community_held::tunnel::run_policy_mtls
        } else if args.len() == 5 {
            kvp_openvpn::windows_community_held::tunnel::run_policy
        } else {
            kvp_openvpn::windows_community_held::tunnel::run
        };
        run(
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
