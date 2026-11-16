//! Commercial bootstrap is separate from the historical receipt-guarded mode.
//! Trust assumes a signed package and administrator-protected provisioning.
use kvp_server::{
    directory_broker::Broker, listeners::ListenerConfig, ControlConfig, PolicySource, Server,
    StatusConfig,
};
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use serde::Deserialize;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: String,
    bind_ip: IpAddr,
    port: u16,
    allowed_peers: Vec<IpAddr>,
    server_certificate_der: PathBuf,
    server_certificate_sha256: String,
    policy_document: PathBuf,
    policy_signature: PathBuf,
    policy_public_key: PathBuf,
    policy_organization: String,
    production_authority: kvp_policy::production::ProductionPolicyFiles,
    policy_state: PathBuf,
    policy_journal_key: PathBuf,
    listeners_file: PathBuf,
    identity_directory: Option<PathBuf>,
    administration: Administration,
    authentication: Authentication,
    #[serde(default)]
    client_pki: Option<ClientPki>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientPki {
    ca_der: PathBuf,
    base_crl_der: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Administration {
    port: u16,
    read_token_file: PathBuf,
    control_token_file: PathBuf,
    journal_file: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authentication {
    #[serde(rename = "type")]
    kind: String,
    pipe_name: String,
    token_file: PathBuf,
    broker_executable: PathBuf,
    broker_executable_sha256: String,
}
type Failure = Box<dyn std::error::Error>;
impl Config {
    fn parse(bytes: &[u8]) -> Result<Self, Failure> {
        if bytes.len() > 65536 {
            return Err("commercial config too large".into());
        }
        let c: Self = serde_json::from_slice(bytes)?;
        if c.mode != "COMMERCIAL"
            || c.port == 0
            || c.administration.port == 0
            || c.port == c.administration.port
            || c.allowed_peers.len() > 256
            || c.bind_ip.is_multicast()
            || c.allowed_peers
                .iter()
                .any(|p| p.is_multicast() || p.is_unspecified())
            || c.policy_organization.is_empty()
            || c.policy_organization.len() > 64
            || !c
                .policy_organization
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"-_".contains(&v))
            || kvp_transport_quic::server_identity::parse_sha256(&c.server_certificate_sha256)
                .is_err()
            || c.authentication.kind != "directory_broker"
            || c.identity_directory.is_some()
        {
            return Err("commercial configuration invalid".into());
        }
        c.production_authority.validate_paths()?;
        if c.client_pki.as_ref().is_some_and(|p| !p.ca_der.is_absolute() || !p.base_crl_der.is_absolute()) {
            return Err("absolute client PKI paths required".into());
        }
        let paths = [
            &c.server_certificate_der,
            &c.policy_document,
            &c.policy_signature,
            &c.policy_public_key,
            &c.policy_state,
            &c.policy_journal_key,
            &c.listeners_file,
            &c.administration.read_token_file,
            &c.administration.control_token_file,
            &c.administration.journal_file,
            &c.authentication.token_file,
            &c.authentication.broker_executable,
        ];
        if paths.iter().any(|p| !p.is_absolute()) {
            return Err("absolute commercial paths required".into());
        }
        Broker::new(
            c.authentication.pipe_name.clone(),
            c.authentication.token_file.clone(),
            c.authentication.broker_executable.clone(),
            c.authentication.broker_executable_sha256.clone(),
        )
        .map_err(|_| "invalid broker configuration")?;
        Ok(c)
    }
    fn address(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.port)
    }
}

fn read_file(path: &Path, min: u64, max: u64) -> Result<Vec<u8>, Failure> {
    use std::{
        io::Read,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.file_attributes() & 0x400 != 0 || m.len() < min || m.len() > max {
        return Err("invalid commercial file".into());
    }
    let mut data = Vec::new();
    (&mut f).take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err("commercial file too large".into());
    }
    Ok(data)
}
fn token(path: &Path, min: u64, max: u64) -> Result<String, Failure> {
    let bytes = read_file(path, min, max)?;
    if !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return Err("invalid operational token".into());
    }
    Ok(String::from_utf8(bytes)?)
}
fn sha256_file(path: &Path) -> Result<[u8; 32], Failure> {
    use std::{
        io::Read,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.file_attributes() & 0x400 != 0 || m.len() == 0 || m.len() > 268_435_456 {
        return Err("invalid broker image".into());
    }
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0; 32768];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    let mut result = [0; 32];
    result.copy_from_slice(digest.finish().as_ref());
    Ok(result)
}

/// Verify protected local paths and secrets before trusting config or journals.
/// This is static/read-only and invokes the system PowerShell without policy bypass.
fn protected_paths(config_path: &Path, c: &Config) -> Result<(), Failure> {
    use std::{
        os::windows::ffi::OsStringExt,
        process::{Command, Stdio},
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = [0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if n == 0 || n >= buffer.len() {
        return Err("system directory unavailable".into());
    }
    let system = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..n]));
    let root = system.parent().ok_or("system root unavailable")?;
    let script = r#"$ErrorActionPreference='Stop';$trusted=@('S-1-5-18','S-1-5-32-544');$installer='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$paths=@($env:KVP_CONFIG,$env:KVP_CERT,$env:KVP_POLICY,$env:KVP_SIGNATURE,$env:KVP_PUBLIC,$env:KVP_HISTORY,$env:KVP_TRUST,$env:KVP_CHECKPOINT,$env:KVP_STATE,$env:KVP_JOURNAL_KEY,$env:KVP_LISTENERS,$env:KVP_READ,$env:KVP_CONTROL,$env:KVP_ADMIN_JOURNAL,$env:KVP_BROKER_TOKEN,$env:KVP_BROKER_IMAGE,$env:KVP_CLIENT_CA,$env:KVP_CLIENT_CRL) | Where-Object {$_}
$secrets=@($env:KVP_JOURNAL_KEY,$env:KVP_READ,$env:KVP_CONTROL,$env:KVP_BROKER_TOKEN)
foreach($p in $paths){if(-not [IO.Path]::IsPathFullyQualified($p) -or $p.StartsWith('\\') -or $p.Substring(2).Contains(':')){throw 'path'};if(([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p))).DriveType -ne 'Fixed'){throw 'drive'}
$f=Get-Item -LiteralPath $p;if($f.PSIsContainer){throw 'file'};$items=@($f);$d=$f.Directory;while($d){$items+=@($d);$d=$d.Parent}
for($i=0;$i -lt $items.Count;$i++){$x=$items[$i];if(($x.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse'};$a=Get-Acl -LiteralPath $x.FullName;$o=([Security.Principal.NTAccount]$a.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
if($o -notin $trusted -and -not ($i -gt 1 -and $o -eq $installer)){throw 'owner'};$raw=[Security.AccessControl.RawSecurityDescriptor]::new($a.GetSecurityDescriptorBinaryForm(),0);if($null -eq $raw.DiscretionaryAcl){throw 'dacl'}
$mask=if($i -gt 1){[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}else{[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership};if($i -eq 0 -and $p -in $secrets){$mask=$mask -bor [Security.AccessControl.FileSystemRights]::ReadData -bor [Security.AccessControl.FileSystemRights]::ReadExtendedAttributes}
foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq 'Allow' -and ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($r.FileSystemRights -band $mask) -ne 0 -and $r.IdentityReference.Value -notin $trusted -and -not ($i -gt 1 -and $r.IdentityReference.Value -eq $installer)){throw 'acl'}}}}"#;
    let status = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .env_clear()
        .env("SystemRoot", root)
        .env("WINDIR", root)
        .env("KVP_CONFIG", config_path)
        .env("KVP_CERT", &c.server_certificate_der)
        .env("KVP_POLICY", &c.policy_document)
        .env("KVP_SIGNATURE", &c.policy_signature)
        .env("KVP_PUBLIC", &c.policy_public_key)
        .env("KVP_HISTORY", &c.production_authority.history)
        .env("KVP_TRUST", &c.production_authority.trust_anchor)
        .env("KVP_CHECKPOINT", &c.production_authority.checkpoint)
        .env("KVP_STATE", &c.policy_state)
        .env("KVP_JOURNAL_KEY", &c.policy_journal_key)
        .env("KVP_LISTENERS", &c.listeners_file)
        .env("KVP_READ", &c.administration.read_token_file)
        .env("KVP_CONTROL", &c.administration.control_token_file)
        .env("KVP_ADMIN_JOURNAL", &c.administration.journal_file)
        .env("KVP_BROKER_TOKEN", &c.authentication.token_file)
        .env("KVP_BROKER_IMAGE", &c.authentication.broker_executable)
        .env("KVP_CLIENT_CA", c.client_pki.as_ref().map(|p| p.ca_der.as_os_str()).unwrap_or(std::ffi::OsStr::new("")))
        .env("KVP_CLIENT_CRL", c.client_pki.as_ref().map(|p| p.base_crl_der.as_os_str()).unwrap_or(std::ffi::OsStr::new("")))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("commercial protected-path verification failed".into());
    }
    Ok(())
}

pub async fn main(operation: &std::ffi::OsStr, path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let c = Config::parse(bytes)?;
    protected_paths(path, &c)?;
    let client_pki = if let Some(pki) = &c.client_pki {
        let ca = CertificateDer::from(read_file(&pki.ca_der, 1, 65536)?);
        let crl = CertificateRevocationListDer::from(read_file(&pki.base_crl_der, 1, 16 * 1024 * 1024)?);
        // Structural CA/CRL validation without a connection. Chain, signature,
        // revocation and expiration are enforced by the TLS client verifier.
        kvp_transport_quic::validate_client_crl_lab(ca.clone(), crl.clone())?;
        Some((ca, crl))
    } else { None };
    let policy = read_file(&c.policy_document, 1, 1_048_576)?;
    let signature = read_file(&c.policy_signature, 1, 4096)?;
    let key = read_file(&c.policy_public_key, 32, 256)?;
    let journal_key = read_file(&c.policy_journal_key, 32, 32)?;
    let _ = read_file(&c.policy_state, 0, 16 * 1024 * 1024)?;
    let _ = read_file(&c.administration.journal_file, 0, 16 * 1024 * 1024)?;
    let read = token(&c.administration.read_token_file, 32, 256)?;
    let control = token(&c.administration.control_token_file, 32, 256)?;
    let broker_token = token(&c.authentication.token_file, 64, 64)?;
    if read == control || !broker_token.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err("operational tokens invalid".into());
    }
    let cert = read_file(&c.server_certificate_der, 1, 65536)?;
    if ring::digest::digest(&ring::digest::SHA256, &cert).as_ref()
        != kvp_transport_quic::server_identity::parse_sha256(&c.server_certificate_sha256)?
        || sha256_file(&c.authentication.broker_executable)?
            != kvp_transport_quic::server_identity::parse_sha256(
                &c.authentication.broker_executable_sha256,
            )?
    {
        return Err("commercial certificate or broker image pin mismatch".into());
    }
    let listener_bytes = read_file(&c.listeners_file, 1, 16384)?;
    let listeners: ListenerConfig = serde_json::from_slice(&listener_bytes)?;
    let expected = ListenerConfig::ssl_tls(&[c.address()]);
    if listeners.schema_version != 1
        || listeners.revision == 0
        || listeners.listeners != expected.listeners
    {
        return Err("listeners do not match commercial endpoint".into());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    c.production_authority
        .verify_bound(&policy, &signature, &key, &c.policy_organization, now)?;
    if operation == "--check-config" {
        println!("commercial configuration and signed policy verified; no listener started");
        return Ok(());
    }
    if operation != "--run-service" && operation != "--run" {
        return Err("unsupported commercial operation".into());
    }
    let (source, verified) = PolicySource::open_production(
        c.production_authority.clone(),
        c.policy_state.clone(),
        &journal_key,
    )?;
    let identity = kvp_transport_quic::server_identity::from_cng(
        vec![CertificateDer::from(cert)],
        &c.server_certificate_sha256,
    )?;
    let endpoint =
        kvp_transport_quic::directory_tls::Endpoint::bind(c.address(), identity, client_pki).await?;
    let broker = Broker::new(
        c.authentication.pipe_name,
        c.authentication.token_file,
        c.authentication.broker_executable,
        c.authentication.broker_executable_sha256,
    )
    .map_err(|_| "invalid broker")?;
    let mut server = Server::new_commercial(verified)?;
    server.set_policy_source(source);
    server.enable_control(ControlConfig {
        organization_id: c.policy_organization.clone(),
        token: control,
        journal_path: c.administration.journal_file,
    })?;
    let status = server.status_service_commercial(StatusConfig {
        organization_id: c.policy_organization,
        token: read,
        port: c.administration.port,
    })?;
    let listener = status.bind().await?;
    let (stop_management, management_stop) = tokio::sync::oneshot::channel();
    let (management_failed, failure) = tokio::sync::oneshot::channel();
    let management_task = tokio::spawn(async move {
        let result = status
            .serve_with_shutdown(listener, async {
                let _ = management_stop.await;
            })
            .await;
        let _ = management_failed.send(());
        result
    });
    let (stop, stopped) = tokio::sync::oneshot::channel();
    if operation == "--run-service" {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut byte = [0];
            let ok = std::io::stdin().lock().read_exact(&mut byte).is_ok() && byte[0] == 1;
            let _ = stop.send(ok);
        });
    } else {
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = stop.send(true);
        });
    }
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let clean = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failure_flag = failed.clone();
    let clean_flag = clean.clone();
    let shutdown = async move {
        tokio::select! {
            result = stopped => { clean_flag.store(result.unwrap_or(false), std::sync::atomic::Ordering::Release); },
            _ = failure => { failure_flag.store(true, std::sync::atomic::Ordering::Release); }
        }
    };
    let run = server.run_commercial(endpoint, broker, c.allowed_peers, shutdown);
    tokio::pin!(run);
    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(run.as_mut().poll(cx))).await;
    if first.is_ready() {
        return Err("commercial engine stopped during initialization".into());
    }
    eprintln!("{{\"event\":\"ready\",\"mode\":\"TLS_CNG_COMMERCIAL\"}}");
    run.await;
    let _ = stop_management.send(());
    management_task.await.map_err(std::io::Error::other)??;
    if failed.load(std::sync::atomic::Ordering::Acquire)
        || !clean.load(std::sync::atomic::Ordering::Acquire)
    {
        return Err("commercial engine stopped unexpectedly".into());
    }
    Ok(())
}
