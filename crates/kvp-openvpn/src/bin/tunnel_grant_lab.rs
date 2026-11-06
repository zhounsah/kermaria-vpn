//! Émetteur fixture indépendant, sans identité Kermaria ; fichiers privés gardés par l'opérateur.
use kvp_openvpn::windows_tunnel_grant::{self as authority, Grant};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};
fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(bytes)
}
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().take(7).collect();
    if args.get(1).map(String::as_str) != Some("LAB_ONLY") {
        return Err(authority::denied());
    }
    match args.get(2).map(String::as_str) {
        Some("create") if args.len() == 4 => {
            let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| authority::denied())?;
            let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).map_err(|_| authority::denied())?;
            write(&Path::new(&args[3]).join("issuer.pk8"), key.as_ref())?;
            write(
                &Path::new(&args[3]).join("anchor.pub"),
                pair.public_key().as_ref(),
            )?;
        }
        Some(command @ ("sign" | "sign-policy")) if args.len() == 5 => {
            let doc = fs::read(&args[4])?;
            if doc.len() > if command == "sign" { 4096 } else { 1_048_576 } {
                return Err(authority::denied());
            }
            if command == "sign" {
                let grant: Grant = serde_json::from_slice(&doc).map_err(|_| authority::denied())?;
                grant.validate(authority::now()?)?;
            } else {
                // Émetteur du banc seulement ; la validation v2 complète est
                // effectuée par le contrôleur avec le journal courant.
                let value: serde_json::Value =
                    serde_json::from_slice(&doc).map_err(|_| authority::denied())?;
                if value["lab_only"] != true || value["organization_id"] != "LAB_ONLY" {
                    return Err(authority::denied());
                }
            }
            let mut bytes = fs::read(Path::new(&args[3]).join("issuer.pk8"))?;
            let pair = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| authority::denied())?;
            bytes.fill(0);
            write(
                &Path::new(&args[4]).with_extension("sig"),
                pair.sign(&doc).as_ref(),
            )?;
        }
        Some("config") if args.len() == 6 => {
            let role = args[3].parse().map_err(|_| authority::denied())?;
            let text = authority::configuration(role, &args[4].replace('\\', "/"), &args[5])?;
            write(&Path::new(&args[4]).join("lab.ovpn"), text.as_bytes())?;
        }
        _ => return Err(authority::denied()),
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("LAB_ONLY grant_fixture=failed error={:?}", e.kind());
            std::process::ExitCode::FAILURE
        }
    }
}
