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
    "usage: kvp-ipsec validate <tunnel.json> | prepare <authority.json> <tunnel.json> [<tunnel.json> ...] | vici-status <unix-uri> | vici-managed-lease <unix-uri> | vici-probe-access <unix-uri> <32-hex-id> | vici-probe-certified-ikev2 <unix-uri> <32-hex-id> <server.der> <peer.der>";

#[cfg(any(target_os = "linux", windows))]
mod managed_lease;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    files: ProductionPolicyFiles,
    journal: PathBuf,
    journal_secret_file: PathBuf,
}

#[cfg(any(target_os = "linux", windows))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SiteRequest {
    operation: String,
    configuration_json: String,
    secret_id: String,
    initiate_on_nat_port: bool,
}

// Request buffers may contain a PSK. Keep the binary secret out of JSON,
// arguments, stdout and temporary files, and wipe the input on every exit.
#[cfg(any(target_os = "linux", windows))]
struct WipedInput(Vec<u8>);
#[cfg(any(target_os = "linux", windows))]
impl Drop for WipedInput {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(any(target_os = "linux", windows))]
fn run_site(uri: &str) -> Result<(), u8> {
    use kvp_ipsec::strongswan::{prepare_windows_site, SiteStageError, StrongSwan};
    // Reserve the entire bounded frame before reading to avoid copying a PSK
    // through allocator reallocations that cannot subsequently be wiped.
    let mut input = WipedInput(Vec::with_capacity(65537));
    io::stdin()
        .lock()
        .take(65537)
        .read_to_end(&mut input.0)
        .map_err(|_| 2u8)?;
    if input.0.len() < 5 || input.0.len() > 65536 {
        return Err(2);
    }
    let length = u32::from_be_bytes(input.0[..4].try_into().map_err(|_| 2u8)?) as usize;
    if length == 0 || length > 32768 || length > input.0.len() - 4 {
        return Err(2);
    }
    let request: SiteRequest = serde_json::from_slice(&input.0[4..4 + length]).map_err(|_| 2u8)?;
    let suffix = request.secret_id.strip_prefix("kvp-s2s-").ok_or(2u8)?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(2);
    }
    let key = &input.0[4 + length..];
    if (request.operation == "load_secret" && (key.is_empty() || key.len() > 16384))
        || (request.operation != "load_secret" && !key.is_empty())
    {
        return Err(2);
    }
    let site = prepare_windows_site(
        request.configuration_json.as_bytes(),
        request.initiate_on_nat_port,
    )
    .map_err(|_| 2u8)?;
    let backend = StrongSwan {
        swanctl: PathBuf::new(),
        uri: uri.to_owned(),
    };
    let stage = |result: Result<(), SiteStageError>| {
        result.map_err(|error| match error {
            SiteStageError::NotSent(_) => 2u8,
            SiteStageError::OutcomeUnknown(_) => 3u8,
        })
    };
    match request.operation.as_str() {
        "load_secret" => stage(backend.stage_windows_site_secret(&request.secret_id, &site, key))?,
        "load_connection" => stage(backend.stage_windows_site_connection(&site))?,
        "withdraw_connection" => backend
            .withdraw_windows_site_connection(&site)
            .map_err(|_| 3u8)?,
        "withdraw_secret" => backend
            .withdraw_windows_site_secret(&request.secret_id)
            .map_err(|_| 3u8)?,
        _ => return Err(2),
    }
    io::stdout()
        .write_all(b"{\"ok\":true}\n")
        .map_err(|_| 3u8)?;
    Ok(())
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
        #[cfg(any(target_os = "linux", windows))]
        [action, uri] if action == "vici-managed-lease" => {
            managed_lease::run(uri.to_str().ok_or("invalid VICI URI")?)?;
        }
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
        #[cfg(any(target_os = "linux", windows))]
        [action, uri, nonce, server_der, peer_der] if action == "vici-probe-certified-ikev2" => {
            use kvp_ipsec::strongswan::{Ikev2LeaseProfile, StrongSwan};
            let backend = StrongSwan {
                swanctl: PathBuf::new(),
                uri: uri.to_str().ok_or("invalid VICI URI")?.to_owned(),
            };
            let nonce = nonce.to_str().ok_or("invalid probe ID")?;
            let server = read(server_der, 16 * 1024)?;
            let peer = read(peer_der, 16 * 1024)?;
            let initial = backend.connections()?;
            let server_pin = fingerprint(&server);
            let peer_pin = fingerprint(&peer);
            let prefixes = ["127.0.0.1/32".into()];
            let lease = Ikev2LeaseProfile {
                lease_id: nonce,
                server_endpoint: "127.0.0.1".parse()?,
                peer_endpoint: "127.0.0.2".parse()?,
                client_address: "198.18.99.8".parse()?,
                server_identity: "ike-recipe-server.invalid",
                peer_identity: "ike-recipe-peer.invalid",
                server_certificate: &server,
                peer_certificate: &peer,
                server_certificate_sha256: &server_pin,
                peer_certificate_sha256: &peer_pin,
                protected_prefixes: &prefixes,
            };
            let stage = backend.stage_ikev2_lease(&lease)?;
            let observation = backend.observe_ikev2_lease(&lease);
            backend.close_ikev2_lease(nonce)?;
            if observation?.is_some() {
                return Err("unexpected association on a certificate provisioning probe".into());
            }
            let unchanged = initial
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                == backend.connections()?.into_iter().collect();
            if !unchanged {
                return Err("VICI connection inventory changed during the probe".into());
            }
            let result = serde_json::json!({ "stage": stage, "baseline_restored": true });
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
    #[cfg(any(target_os = "linux", windows))]
    {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if let [action, uri] = args.as_slice() {
            if action == "vici-site" {
                let result = uri.to_str().ok_or(2).and_then(run_site);
                return match result {
                    Ok(()) => std::process::ExitCode::SUCCESS,
                    Err(code) => std::process::ExitCode::from(code),
                };
            }
        }
    }
    if let Err(error) = run() {
        eprintln!("{error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
