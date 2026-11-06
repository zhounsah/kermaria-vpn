//! Diagnostic opt-in, jamais un lanceur. Sortie fixe sans chemin ni entrée brute.
#[cfg(windows)]
fn inspect() -> std::io::Result<()> {
    use kvp_openvpn::windows_preflight::{prepare_community_held, CommunityPreflightConfig};
    use std::{io, path::Path, time::Duration};
    let args: Vec<_> = std::env::args_os().take(5).collect();
    if args.len() != 4 || args[1] != "LAB_ONLY" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LAB_ONLY and image/hash required",
        ));
    }
    let hash = args[3]
        .to_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid digest"))?;
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid digest"))?;
    }
    let gate = prepare_community_held(&CommunityPreflightConfig {
        lab_only: "LAB_ONLY",
        executable: Path::new(&args[2]),
        executable_sha256: digest,
        timeout: Duration::from_secs(10),
    })?;
    if gate.image_observation().is_none() || gate.blockers().len() != 3 {
        return Err(io::Error::other("missing blocked image diagnostic"));
    }
    // Unsupported ferme les fichiers/ancêtres, le Job vide et le listener.
    let error = gate
        .supervise()
        .expect_err("preflight cannot authorize launch");
    if error.kind() != io::ErrorKind::Unsupported {
        return Err(error);
    }
    println!("LAB_ONLY image_pin=matched pe=amd64 authenticode=cached_policy_accepted launch=blocked management=unauthenticated hold=unobserved connected=unavailable");
    Ok(())
}

#[cfg(not(windows))]
fn inspect() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Windows only",
    ))
}

fn main() -> std::process::ExitCode {
    match inspect() {
        // 2 indique un prévol inspecté mais lancement bloqué, jamais un GO.
        Ok(()) => std::process::ExitCode::from(2),
        Err(error) => {
            eprintln!(
                "LAB_ONLY preflight=unavailable launch=blocked hold=unobserved error={:?}",
                error.kind()
            );
            std::process::ExitCode::FAILURE
        }
    }
}
