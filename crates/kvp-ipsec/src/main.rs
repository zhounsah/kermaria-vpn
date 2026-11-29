use kvp_ipsec::{validate_plan_set, ProvisioningPlan, Tunnel, MAX_DOCUMENT_BYTES};
use kvp_policy::{fingerprint, production::ProductionPolicyFiles, RevisionStore};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const USAGE: &str =
    "usage: kvp-ipsec validate <tunnel.json> | prepare <authority.json> <tunnel.json> [<tunnel.json> ...] | vici-status <unix-uri> | vici-probe-access <unix-uri> <32-hex-id>";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    files: ProductionPolicyFiles,
    journal: PathBuf,
    journal_secret_file: PathBuf,
}

#[derive(Serialize)]
struct Review<'a> {
    organization_id: &'a str,
    policy_revision: u64,
    policy_expires_at: u64,
    configurations_sha256: Vec<String>,
    provisioning: Vec<ProvisioningPlan>,
}

fn read(path: impl AsRef<Path>, maximum: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a file",
        ));
    }
    let mut contents = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut contents)?;
    if contents.len() > maximum {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(contents)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [action, file] if action == "validate" => {
            let bytes = read(file, MAX_DOCUMENT_BYTES)?;
            let tunnel = Tunnel::parse(&bytes)?;
            let output = serde_json::json!({
                "tunnel_id": tunnel.id(),
                "configuration_sha256": fingerprint(&bytes),
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        [action, authority_file, tunnel_files @ ..]
            if action == "prepare" && (1..=256).contains(&tunnel_files.len()) =>
        {
            let authority: Authority = serde_json::from_slice(&read(authority_file, 16 * 1024)?)
                .map_err(|_| "invalid authority settings")?;
            if !authority.journal.is_absolute() || !authority.journal_secret_file.is_absolute() {
                return Err("authority journal paths must be absolute".into());
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let (trust, policy) = authority.files.verify(now)?;
            let secret = read(&authority.journal_secret_file, 32)?;
            let journal = RevisionStore::open(
                &authority.journal,
                &trust.organization_id,
                &trust.issuer_public_key,
                &secret,
            )?;
            drop(secret);
            let mut digests = Vec::new();
            let mut plans = Vec::new();
            for path in tunnel_files {
                let bytes = read(path, MAX_DOCUMENT_BYTES)?;
                let tunnel = Tunnel::parse(&bytes)?;
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                policy.authorize_ipsec_tunnel(
                    &trust.organization_id,
                    tunnel.id(),
                    &bytes,
                    now,
                    &journal,
                )?;
                digests.push(fingerprint(&bytes));
                plans.push(tunnel.prepare()?);
            }
            validate_plan_set(&plans)?;
            let review = Review {
                organization_id: &trust.organization_id,
                policy_revision: policy.policy().revision,
                policy_expires_at: policy.policy().expires_at,
                configurations_sha256: digests,
                provisioning: plans,
            };
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &review)?;
            writeln!(stdout)?;
        }
        #[cfg(any(target_os = "linux", windows))]
        [action, uri] if action == "vici-status" => {
            let backend = kvp_ipsec::strongswan::StrongSwan {
                swanctl: PathBuf::new(),
                uri: uri.to_str().ok_or("invalid VICI URI")?.to_owned(),
            };
            let status = serde_json::json!({
                "connections": backend.connections()?,
                "associations": backend.list()?,
            });
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        #[cfg(any(target_os = "linux", windows))]
        [action, uri, nonce] if action == "vici-probe-access" => {
            let backend = kvp_ipsec::strongswan::StrongSwan {
                swanctl: PathBuf::new(),
                uri: uri.to_str().ok_or("invalid VICI URI")?.to_owned(),
            };
            let result =
                backend.observe_scoped_access(nonce.to_str().ok_or("invalid probe ID")?)?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if let Some(result) = kvp_ipsec::appliance::dispatch(std::env::args_os().skip(1).collect()) {
        return std::process::ExitCode::from(result);
    }
    if let Err(error) = run() {
        eprintln!("{error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
