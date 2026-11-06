//! Banc opt-in, aucun branchement sur l'admission du serveur.
#[cfg(target_os = "linux")]
fn main() {
    use kvp_server::machine_owner_lab::{provision, NamespaceOwner};
    use std::io::{self, BufRead, Write};
    let result = (|| -> io::Result<()> {
        if std::env::var("KVPN_MACHINE_OWNER_LAB").as_deref() != Ok("LAB_ONLY") {
            return Err(io::Error::other("LAB_ONLY_required"));
        }
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.len() != 2 || !matches!(args[0].as_str(), "provision" | "serve") {
            return Err(io::Error::other("usage_provision_or_serve_directory"));
        }
        let root = std::path::Path::new(&args[1]);
        if args[0] == "provision" {
            provision(root)?;
            return Ok(());
        }
        let mut owner = NamespaceOwner::open(root)?;
        let emit = |value: serde_json::Value| -> io::Result<()> {
            println!("{value}");
            io::stdout().flush()
        };
        emit(serde_json::json!({"event":"owner_open", "mode":"LAB_ONLY",
            "scope":"private_linux_namespaces", "machineOwnership":"unavailable",
            "activation":"unavailable", "fallback":false}))?;
        let mut input = io::stdin().lock();
        loop {
            let mut bytes = Vec::new();
            use std::io::Read;
            (&mut input).take(4097).read_until(b'\n', &mut bytes)?;
            if bytes.is_empty() {
                break;
            }
            if bytes.len() > 4096 || !bytes.ends_with(b"\n") {
                return Err(io::Error::other("command_too_long"));
            }
            let line = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
            let words: Vec<_> = line.split_whitespace().collect();
            let (event, outcome) = match words.as_slice() {
                ["reserve", number, nonce] => (
                    "reserved",
                    number.parse().map_err(io::Error::other).and_then(|number| {
                        owner.reserve_with_lab_checkpoint(number, nonce, |checkpoint| {
                            if std::env::var("KVPN_MACHINE_OWNER_LAB_CRASH_AT").as_deref()
                                == Ok(checkpoint)
                            {
                                // Real abrupt process exit, only this explicit LAB binary.
                                std::process::exit(86);
                            }
                            Ok(())
                        })
                    }),
                ),
                ["verify"] => ("verified", owner.verify().map(|_| ())),
                ["release"] => ("released", owner.release()),
                ["quit"] => break,
                _ => ("invalid_command", Err(io::Error::other("invalid_command"))),
            };
            match outcome {
                Ok(()) => emit(
                    serde_json::json!({"event":event,"result":"ok","activation":"unavailable"}),
                )?,
                Err(error) => emit(
                    serde_json::json!({"event":event,"result":"refused","reason":error.to_string(),"activation":"unavailable"}),
                )?,
            }
        }
        // Deliberately no implicit cleanup: an unresolved intent is quarantined
        // by the next opener, even when this process exits with code zero.
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!(
            "{}",
            serde_json::json!({"event":"owner_refused","reason":error.to_string(),"activation":"unavailable"})
        );
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("LAB_ONLY : propriétaire namespace Linux indisponible sur cette plateforme");
    std::process::exit(1);
}
