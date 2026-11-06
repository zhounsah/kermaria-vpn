//! Banc natif DEV uniquement ; sorties constantes, aucun argument libre OpenVPN.
fn main() -> std::process::ExitCode {
    #[cfg(windows)]
    let result = (|| {
        let args: Vec<_> = std::env::args().take(4).collect();
        if args.len() != 3 || args[1] != "LAB_ONLY" {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        let mode = match args[2].as_str() {
            "observe" => kvp_openvpn::windows_community_held::Mode::Observe,
            "deadline" => kvp_openvpn::windows_community_held::Mode::Deadline,
            "wrong-password" => kvp_openvpn::windows_community_held::Mode::WrongPassword,
            "backend-exit" => kvp_openvpn::windows_community_held::Mode::BackendExit,
            "owner-wait" => kvp_openvpn::windows_community_held::Mode::OwnerWait,
            _ => return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput)),
        };
        let outcome = kvp_openvpn::windows_community_held::run("LAB_ONLY", mode)?;
        match outcome {
            kvp_openvpn::windows_community_held::Outcome::HeldAndStopped => println!("LAB_ONLY community=true management_password=true held=true reaped=true material_removed=true hold_released=false product_connected=false"),
            kvp_openvpn::windows_community_held::Outcome::PasswordRejectedAndStopped => println!("LAB_ONLY community=true wrong_password=rejected held=unobserved reaped=true material_removed=true hold_released=false product_connected=false"),
        }
        Ok::<(), std::io::Error>(())
    })();
    #[cfg(not(windows))]
    let result: std::io::Result<()> = Err(std::io::ErrorKind::Unsupported.into());
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("LAB_ONLY community_held=failed error={:?}", error.kind());
            std::process::ExitCode::FAILURE
        }
    }
}
