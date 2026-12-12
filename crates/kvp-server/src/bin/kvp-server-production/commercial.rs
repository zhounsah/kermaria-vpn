//! Commercial bootstrap is separate from the historical receipt-guarded mode.
//! Trust assumes a signed package and administrator-protected provisioning.
#[path = "commercial_local_withdrawal.rs"]
mod local_withdrawal;

use kvp_server::{
    directory_broker::Broker, listeners::ListenerConfig, ControlConfig, PolicySource, Server,
    StatusConfig,
};
use kvp_policy::production::{self as authority, ProductionPolicyFiles};
#[path = "startup_checkpoint.rs"]
mod startup_checkpoint;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use serde::Deserialize;
use std::{
    future::{Future, IntoFuture},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: String,
    bind_ip: IpAddr,
    port: u16,
    #[serde(default)]
    certificate_bind_ip: Option<IpAddr>,
    #[serde(default)]
    certificate_port: Option<u16>,
    allowed_peers: Vec<IpAddr>,
    #[serde(default)]
    proxy_protocol_v2: bool,
    ingress_probe_key_file: Option<PathBuf>,
    server_certificate_der: PathBuf,
    server_certificate_sha256: String,
    policy_document: PathBuf,
    policy_signature: PathBuf,
    policy_public_key: PathBuf,
    policy_organization: String,
    production_authority: kvp_policy::production::ProductionPolicyFiles,
    #[serde(default)]
    startup_checkpoint_custodian: Option<startup_checkpoint::Settings>,
    policy_state: PathBuf,
    policy_journal_key: PathBuf,
    listeners_file: PathBuf,
    identity_directory: Option<PathBuf>,
    administration: Administration,
    authentication: Authentication,
    #[serde(default)]
    client_pki: Option<ClientPki>,
    #[serde(default)]
    optional_directory_client_certificate: bool,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientPki {
    ca_der: PathBuf,
    base_crl_der: PathBuf,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Administration {
    port: u16,
    read_token_file: PathBuf,
    control_token_file: PathBuf,
    journal_file: PathBuf,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authentication {
    #[serde(rename = "type")]
    kind: String,
    pipe_name: Option<String>,
    token_file: Option<PathBuf>,
    broker_executable: Option<PathBuf>,
    broker_executable_sha256: Option<String>,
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
            || (c.proxy_protocol_v2 && !valid_proxy_listener(c.bind_ip, &c.allowed_peers))
            || c.policy_organization.is_empty()
            || c.policy_organization.len() > 64
            || !c
                .policy_organization
                .bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"-_".contains(&v))
            || kvp_transport_quic::server_identity::parse_sha256(&c.server_certificate_sha256)
                .is_err()
            || !matches!(c.authentication.kind.as_str(), "directory_broker" | "certificate" | "mixed")
            || c.optional_directory_client_certificate && (c.authentication.kind == "certificate" || c.client_pki.is_none())
            || (c.authentication.kind == "certificate" && (c.client_pki.is_none() || c.authentication.pipe_name.is_some() || c.authentication.token_file.is_some() || c.authentication.broker_executable.is_some() || c.authentication.broker_executable_sha256.is_some()))
            || (c.authentication.kind != "mixed" && (c.certificate_bind_ip.is_some() || c.certificate_port.is_some()))
            || (c.authentication.kind == "mixed" && (c.client_pki.is_none()
                || c.certificate_port.is_none_or(|port| port == 0 || port == c.port || port == c.administration.port)
                || c.certificate_bind_ip.unwrap_or(c.bind_ip).is_multicast()
                || (c.proxy_protocol_v2 && !valid_proxy_listener(c.certificate_bind_ip.unwrap_or(c.bind_ip), &c.allowed_peers))))
            || c.identity_directory.is_some()
        {
            return Err("commercial configuration invalid".into());
        }
        c.production_authority.validate_paths()?;
        if let Some(settings) = &c.startup_checkpoint_custodian {
            if c.production_authority.publication_directory.is_none() {
                return Err("startup checkpoint requires indexed policy".into());
            }
            settings.validate()?;
        }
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
        ];
        if paths.iter().any(|p| !p.is_absolute()) ||
            c.ingress_probe_key_file.as_ref().is_some_and(|p| !p.is_absolute() || c.bind_ip.is_unspecified())
        {
            return Err("absolute commercial paths required".into());
        }
        if matches!(c.authentication.kind.as_str(), "directory_broker" | "mixed") {
            let a = &c.authentication;
            let token = a.token_file.as_ref().ok_or("broker token missing")?;
            let image = a.broker_executable.as_ref().ok_or("broker image missing")?;
            if !token.is_absolute() || !image.is_absolute() { return Err("absolute broker paths required".into()); }
            Broker::new(a.pipe_name.clone().ok_or("broker pipe missing")?, token.clone(), image.clone(), a.broker_executable_sha256.clone().ok_or("broker pin missing")?)
                .map_err(|_| "invalid broker configuration")?;
        }
        Ok(c)
    }
    fn address(&self) -> SocketAddr {
        SocketAddr::new(self.bind_ip, self.port)
    }
    fn certificate_address(&self) -> Option<SocketAddr> {
        self.certificate_port.map(|port| SocketAddr::new(self.certificate_bind_ip.unwrap_or(self.bind_ip), port))
    }

    fn listener_addresses(&self, config: &ListenerConfig) -> Result<Vec<SocketAddr>, Failure> {
        let addresses: Vec<_> = config.listeners.iter().map(|entry| SocketAddr::new(entry.bind, entry.port)).collect();
        let mut required = vec![self.address()];
        if let Some(address) = self.certificate_address() { required.push(address); }
        let mut ports = std::collections::BTreeSet::new();
        if config.schema_version != 1 || config.revision == 0 || !addresses.starts_with(&required) ||
            addresses.len() > kvp_transport_quic::MAX_TLS_LISTENERS || !config.matches_commercial(&addresses, required.len()) ||
            addresses.iter().any(|a| a.port() == 0 || a.port() == self.administration.port || !ports.insert(a.port()) ||
                a.ip().is_multicast() || a.ip() == IpAddr::V4(std::net::Ipv4Addr::BROADCAST) ||
                (self.proxy_protocol_v2 && !valid_proxy_listener(a.ip(), &self.allowed_peers))) {
            return Err("listeners do not match commercial endpoint".into());
        }
        Ok(addresses)
    }
}

fn valid_proxy_listener(bind: IpAddr, allowed_peers: &[IpAddr]) -> bool {
    !bind.is_unspecified()
        && !bind.is_multicast()
        && (1..=32).contains(&allowed_peers.len())
        && allowed_peers.iter().all(|peer| {
            peer.is_ipv4() == bind.is_ipv4() && !peer.is_unspecified() && !peer.is_multicast()
        })
        && allowed_peers.iter().collect::<std::collections::HashSet<_>>().len() == allowed_peers.len()
}

#[test]
fn proxy_listener_requires_explicit_unique_peers_in_its_address_family() {
    let ip = |address: &str| address.parse::<IpAddr>().unwrap();
    let bind = ip("192.0.2.10");
    let proxy = ip("192.0.2.20");
    assert!(valid_proxy_listener(bind, &[proxy]));
    assert!(!valid_proxy_listener(bind, &[]));
    assert!(!valid_proxy_listener(bind, &[proxy, proxy]));
    assert!(!valid_proxy_listener(ip("0.0.0.0"), &[proxy]));
    assert!(!valid_proxy_listener(bind, &[ip("2001:db8::2")]));
    assert!(!valid_proxy_listener(bind, &[ip("224.0.0.1")]));
}

#[test]
fn mixed_config_requires_distinct_ports_pki_and_broker() {
    let parse = |value: &serde_json::Value| Config::parse(&serde_json::to_vec(value).unwrap()).is_ok();
    let mut value = serde_json::json!({
        "mode":"COMMERCIAL","bind_ip":"127.0.0.1","port":443,"certificate_port":444,
        "allowed_peers":[],"server_certificate_der":"C:\\fixture\\server.der","server_certificate_sha256":"a".repeat(64),
        "policy_document":"C:\\fixture\\policy.json","policy_signature":"C:\\fixture\\policy.sig",
        "policy_public_key":"C:\\fixture\\key","policy_organization":"org",
        "production_authority":{"history":"C:\\fixture\\history","trust_anchor":"C:\\fixture\\trust",
            "trust_anchor_sha256":"b".repeat(64),"checkpoint":"C:\\fixture\\checkpoint","profile_sha256":"c".repeat(64)},
        "policy_state":"C:\\fixture\\state","policy_journal_key":"C:\\fixture\\journal.key","listeners_file":"C:\\fixture\\listeners",
        "administration":{"port":445,"read_token_file":"C:\\fixture\\read","control_token_file":"C:\\fixture\\control","journal_file":"C:\\fixture\\journal"},
        "authentication":{"type":"mixed","pipe_name":"\\\\.\\pipe\\fixture","token_file":"C:\\fixture\\token",
            "broker_executable":"C:\\fixture\\broker.exe","broker_executable_sha256":"d".repeat(64)},
        "client_pki":{"ca_der":"C:\\fixture\\ca","base_crl_der":"C:\\fixture\\crl"}
    });
    assert!(parse(&value));
    let commercial = Config::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
    let addresses = [commercial.address(), commercial.certificate_address().unwrap(), "127.0.0.1:446".parse().unwrap()];
    let mut extra = ListenerConfig::ssl_tls(&addresses);
    extra.listeners[2].transport = "wss_data".into();
    assert_eq!(commercial.listener_addresses(&extra).unwrap(), addresses);
    extra.listeners[1].transport = "wss_data".into();
    assert!(commercial.listener_addresses(&extra).is_err());
    let mut accounts = value.clone();
    accounts.as_object_mut().unwrap().remove("certificate_port");
    accounts["authentication"]["type"] = "directory_broker".into();
    let original = Config::parse(&serde_json::to_vec(&accounts).unwrap()).unwrap();
    assert!(!original.optional_directory_client_certificate && original.client_pki.is_some());
    accounts["optional_directory_client_certificate"] = true.into();
    assert!(parse(&accounts));
    let mut without_ca = accounts.clone();
    without_ca.as_object_mut().unwrap().remove("client_pki");
    assert!(!parse(&without_ca));
    accounts["authentication"] = serde_json::json!({"type":"certificate"});
    assert!(!parse(&accounts));
    accounts.as_object_mut().unwrap().remove("optional_directory_client_certificate");
    assert!(parse(&accounts));
    let mut indexed = value.clone();
    indexed["production_authority"]["publication_directory"] = serde_json::json!("C:\\fixture\\publications");
    assert!(parse(&indexed));
    indexed["startup_checkpoint_custodian"] = serde_json::json!({
        "host":"custodian.example", "port":443, "server_certificate_sha256":"e".repeat(64),
        "server_ca_der":"C:\\fixture\\custodian-ca.der", "server_crl_der":"C:\\fixture\\custodian.crl",
        "client_certificate_der":"C:\\fixture\\custodian-client.der", "client_certificate_sha256":"f".repeat(64)
    });
    assert!(parse(&indexed));
    let mut legacy = indexed.clone();
    legacy["production_authority"].as_object_mut().unwrap().remove("publication_directory");
    assert!(!parse(&legacy));
    let mut invalid = indexed.clone(); invalid["startup_checkpoint_custodian"]["host"] = serde_json::json!("https://custodian.example"); assert!(!parse(&invalid));
    indexed["production_authority"]["publication_directory"] = serde_json::json!("relative");
    assert!(!parse(&indexed));
    for port in [0, 443, 445] {
        value["certificate_port"] = serde_json::json!(port); assert!(!parse(&value));
    }
    value["certificate_port"] = serde_json::json!(444);
    let saved = value["client_pki"].take(); assert!(!parse(&value)); value["client_pki"] = saved;
    let saved = value["authentication"]["token_file"].take(); assert!(!parse(&value)); value["authentication"]["token_file"] = saved;
    value["certificate_bind_ip"] = serde_json::json!("224.0.0.1"); assert!(!parse(&value));
    value["certificate_bind_ip"] = serde_json::json!("127.0.0.2"); assert!(parse(&value));
    value["authentication"]["type"] = serde_json::json!("directory_broker"); assert!(!parse(&value));
}

fn read_file(path: &Path, min: u64, max: u64) -> Result<Vec<u8>, Failure> {
    read_file_shared(path, min, max, 1)
}

fn read_file_shared(path: &Path, min: u64, max: u64, share: u32) -> Result<Vec<u8>, Failure> {
    use std::{
        io::Read,
        os::windows::fs::{MetadataExt, OpenOptionsExt},
    };
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(share)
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
    protected_paths_with_deadline(config_path, c, None)
}
fn protected_paths_with_deadline(config_path: &Path, c: &Config, deadline: Option<std::time::Duration>) -> Result<(), Failure> {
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
$paths=@($env:KVP_CONFIG,$env:KVP_CERT,$env:KVP_POLICY,$env:KVP_SIGNATURE,$env:KVP_PUBLIC,$env:KVP_HISTORY,$env:KVP_TRUST,$env:KVP_CHECKPOINT,$env:KVP_STATE,$env:KVP_JOURNAL_KEY,$env:KVP_LISTENERS,$env:KVP_READ,$env:KVP_CONTROL,$env:KVP_INGRESS_PROBE_KEY,$env:KVP_ADMIN_JOURNAL,$env:KVP_BROKER_TOKEN,$env:KVP_BROKER_IMAGE,$env:KVP_CLIENT_CA,$env:KVP_CLIENT_CRL) | Where-Object {$_}
$secrets=@($env:KVP_JOURNAL_KEY,$env:KVP_READ,$env:KVP_CONTROL,$env:KVP_INGRESS_PROBE_KEY,$env:KVP_BROKER_TOKEN)
foreach($p in $paths){if($p -notmatch '^[A-Za-z]:\\' -or $p.Substring(2).Contains(':')){throw 'path'};if(([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p))).DriveType -ne 'Fixed'){throw 'drive'}
$f=Get-Item -LiteralPath $p;if($f.PSIsContainer){throw 'file'};$items=@($f);$d=$f.Directory;while($d){$items+=@($d);$d=$d.Parent}
for($i=0;$i -lt $items.Count;$i++){$x=$items[$i];if(($x.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse'};$a=Get-Acl -LiteralPath $x.FullName;$o=([Security.Principal.NTAccount]$a.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
if($o -notin $trusted -and -not ($i -gt 1 -and $o -eq $installer)){throw 'owner'};$raw=[Security.AccessControl.RawSecurityDescriptor]::new($a.GetSecurityDescriptorBinaryForm(),0);if($null -eq $raw.DiscretionaryAcl){throw 'dacl'}
$mask=if($i -gt 1){[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}else{[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership};if($i -eq 0 -and $p -in $secrets){$mask=$mask -bor [Security.AccessControl.FileSystemRights]::ReadData -bor [Security.AccessControl.FileSystemRights]::ReadExtendedAttributes}
foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq 'Allow' -and ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($r.FileSystemRights -band $mask) -ne 0 -and $r.IdentityReference.Value -notin $trusted -and -not ($i -gt 1 -and $r.IdentityReference.Value -eq $installer)){throw 'acl'}}}}"#;
    let mut child = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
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
        .env("KVP_INGRESS_PROBE_KEY", c.ingress_probe_key_file.as_deref().unwrap_or(Path::new("")))
        .env("KVP_ADMIN_JOURNAL", &c.administration.journal_file)
        .env("KVP_BROKER_TOKEN", c.authentication.token_file.as_deref().unwrap_or(Path::new("")))
        .env("KVP_BROKER_IMAGE", c.authentication.broker_executable.as_deref().unwrap_or(Path::new("")))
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
        .spawn()?;
    let status = if let Some(limit) = deadline {
        let started = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < limit => std::thread::sleep(std::time::Duration::from_millis(25)),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(match result { Err(error) => error.into(), _ => "protected path verification timed out".into() });
                }
            }
        }
    } else { child.wait()? };
    if !status.success() {
        return Err("commercial protected-path verification failed".into());
    }
    Ok(())
}

/// No changed PKI is ever loaded into an existing process. A failed check
/// terminates the listener and all sessions; restart revalidates provisioning.
struct ClientPkiWatch {
    config_path: PathBuf,
    config: Config,
    ca_hash: [u8; 32],
    crl_hash: [u8; 32],
}
fn sha256(bytes: &[u8]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().try_into().expect("SHA-256 length")
}
fn pinned_pki_valid(ca: &[u8], crl: &[u8], ca_hash: &[u8; 32], crl_hash: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    !ca.is_empty() && ca.len() <= 65536 && !crl.is_empty() && crl.len() <= 16 * 1024 * 1024
        && sha256(ca).ct_eq(ca_hash).unwrap_u8() == 1
        && sha256(crl).ct_eq(crl_hash).unwrap_u8() == 1
        && kvp_transport_quic::windows_chain::crl_time_valid(crl)
        && kvp_transport_quic::windows_chain::crl_signed_by(ca, crl)
}
impl ClientPkiWatch {
    fn check(&self) -> Result<(), Failure> {
        use super::storage_guard::RequiredFile;
        let c=&self.config;
        let mut files=vec![
            RequiredFile{path:&self.config_path,confidential:false},
            RequiredFile{path:&c.server_certificate_der,confidential:false},
            RequiredFile{path:&c.policy_document,confidential:false},
            RequiredFile{path:&c.policy_signature,confidential:false},
            RequiredFile{path:&c.policy_public_key,confidential:false},
            RequiredFile{path:&c.production_authority.history,confidential:false},
            RequiredFile{path:&c.production_authority.trust_anchor,confidential:false},
            RequiredFile{path:&c.production_authority.checkpoint,confidential:false},
            RequiredFile{path:&c.policy_state,confidential:false},
            RequiredFile{path:&c.policy_journal_key,confidential:true},
            RequiredFile{path:&c.listeners_file,confidential:false},
            RequiredFile{path:&c.administration.read_token_file,confidential:true},
            RequiredFile{path:&c.administration.control_token_file,confidential:true},
            RequiredFile{path:&c.administration.journal_file,confidential:false},
        ];
        if let Some(path)=c.authentication.token_file.as_deref(){files.push(RequiredFile{path,confidential:true});}
        if let Some(path)=c.ingress_probe_key_file.as_deref(){files.push(RequiredFile{path,confidential:true});}
        if let Some(path)=c.authentication.broker_executable.as_deref(){files.push(RequiredFile{path,confidential:false});}
        if let Some(pki)=c.client_pki.as_ref(){
            files.push(RequiredFile{path:&pki.ca_der,confidential:false});
            files.push(RequiredFile{path:&pki.base_crl_der,confidential:false});
        }
        super::storage_guard::verify(&files,std::time::Duration::from_millis(1500))?;
        let pki = self.config.client_pki.as_ref().ok_or("client PKI missing")?;
        let ca = read_file(&pki.ca_der, 1, 65536)?;
        let crl = read_file(&pki.base_crl_der, 1, 16 * 1024 * 1024)?;
        if !pinned_pki_valid(&ca, &crl, &self.ca_hash, &self.crl_hash) {
            return Err("client PKI changed or CRL outside validity".into());
        }
        Ok(())
    }
    async fn watch(self: std::sync::Arc<Self>, diagnostics: std::sync::Arc<std::sync::Mutex<Option<serde_json::Value>>>)->&'static str {
        let mut sequence=0u64;
        let accepting=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let worker_accepting=accepting.clone();
        let snapshot=diagnostics.clone();
        let end=watch_checks(move || {
            sequence=sequence.saturating_add(1);
            let sample=sequence;
            let check = self.clone();
            let worker_diagnostics=diagnostics.clone();
            let active=worker_accepting.clone();
            if let Ok(mut report)=diagnostics.lock() {
                *report=Some(serde_json::json!({"sample":sample,"phase":"scheduled","ok":null}));
            }
            let (sender, receiver) = tokio::sync::oneshot::channel();
            // A timed-out filesystem check must not keep Tokio runtime shutdown
            // waiting indefinitely. The detached worker cannot keep the process alive.
            let spawned=std::thread::Builder::new().name("client-pki-check".into()).spawn(move || {
                let started=std::time::Instant::now();
                let result=check.check();
                if active.load(std::sync::atomic::Ordering::Acquire) {
                    // Diagnostics stay in memory: stderr must never delay or
                    // change the check result or the fail-closed shutdown.
                    if let Ok(mut report)=worker_diagnostics.lock() {
                        if active.load(std::sync::atomic::Ordering::Acquire) {
                            *report=Some(serde_json::json!({"sample":sample,"phase":"completed","ok":result.is_ok(),"reason":result.as_ref().err().map(|error|error.to_string()),"elapsed_ms":started.elapsed().as_millis()}));
                        }
                    }
                }
                let _ = sender.send(result.is_ok());
            });
            if let Err(error)=spawned {
                if let Ok(mut report)=diagnostics.lock() {
                    *report=Some(serde_json::json!({"sample":sample,"ok":false,"phase":"thread_creation","reason":error.to_string()}));
                }
            }
            async move { receiver.await.unwrap_or(false) }
        }, std::time::Duration::from_secs(1), std::time::Duration::from_secs(2)).await;
        if let Ok(mut report)=snapshot.lock() {
            accepting.store(false,std::sync::atomic::Ordering::Release);
            if end=="check_deadline_exceeded" {
                if let Some(value)=report.as_mut() {value["resultAcceptedBeforeWatchDeadline"]=serde_json::Value::Bool(false);}
            }
        } else { accepting.store(false,std::sync::atomic::Ordering::Release); }
        end
    }
}
async fn watch_checks<F, Fut>(mut check: F, cadence: std::time::Duration, deadline: std::time::Duration)->&'static str
where F: FnMut() -> Fut, Fut: Future<Output = bool> {
    let mut interval = tokio::time::interval(cadence);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        match tokio::time::timeout(deadline, check()).await {
            Ok(true)=>{},
            Ok(false)=>return "check_refused_or_worker_unavailable",
            Err(_)=>return "check_deadline_exceeded",
        }
    }
}

#[derive(Clone)]
struct ExpiredStatus {
    organization: String,
    token: String,
    revision: u64,
    expires_at: u64,
    policy_sha256: String,
    listener_revision: u64,
    bound_listeners: Vec<SocketAddr>,
}

#[derive(Deserialize)]
struct ExpiredStatusQuery {
    organization: String,
}

async fn expired_status(
    axum::extract::State(state): axum::extract::State<ExpiredStatus>,
    axum::extract::Query(query): axum::extract::Query<ExpiredStatusQuery>,
    headers: axum::http::HeaderMap,
) -> Result<(axum::http::HeaderMap, axum::Json<serde_json::Value>), axum::http::StatusCode> {
    use subtle::ConstantTimeEq;
    let candidate = headers.get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("");
    if candidate.as_bytes().ct_eq(state.token.as_bytes()).unwrap_u8() != 1 {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    if query.organization != state.organization {
        return Err(axum::http::StatusCode::FORBIDDEN);
    }
    let mut response_headers = axum::http::HeaderMap::new();
    response_headers.insert(axum::http::header::CACHE_CONTROL, axum::http::HeaderValue::from_static("no-store"));
    Ok((response_headers, axum::Json(serde_json::json!({
        "version": 2, "mode": "COMMERCIAL", "organization": state.organization,
        "engineState": "administration_only", "reason": "policy_expired",
        "policyRevision": state.revision.to_string(), "policyExpiresAt": state.expires_at.to_string(),
        "policySha256": state.policy_sha256,
        "listenerRevision": state.listener_revision.to_string(),
        "boundListeners": state.bound_listeners.iter().map(|address|
            serde_json::json!({ "address": address.ip(), "port": address.port() })
        ).collect::<Vec<_>>()
    }))))
}

fn stop_signal(service: bool) -> tokio::sync::oneshot::Receiver<bool> {
    let (stop, stopped) = tokio::sync::oneshot::channel();
    if service {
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
    stopped
}

async fn run_expired_status(
    mut status: ExpiredStatus,
    port: u16,
    addresses: &[SocketAddr],
    stopped: tokio::sync::oneshot::Receiver<bool>,
) -> Result<(), Failure> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let mut rejections = tokio::task::JoinSet::new();
    for &address in addresses {
        match tokio::net::TcpListener::bind(address).await {
            Ok(socket) => {
                status.bound_listeners.push(socket.local_addr()?);
                rejections.spawn(async move {
                    // Keep the TCP socket available for transport management.
                    // Close every connection before reading TLS or VPN data.
                    loop {
                        match socket.accept().await {
                            Ok((stream, _)) => drop(stream),
                            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                        }
                    }
                });
            }
            Err(error) => eprintln!("{}", serde_json::json!({
                "event": "expired_policy_listener_bind_failed", "address": address, "error": error.kind().to_string(),
            })),
        }
    }
    // Dropping the join set closes the guarded sockets when management stops.
    serve_expired_status(status, listener, stopped).await
}

async fn serve_expired_status(
    status: ExpiredStatus,
    listener: tokio::net::TcpListener,
    stopped: tokio::sync::oneshot::Receiver<bool>,
) -> Result<(), Failure> {
    let app = axum::Router::new()
        .route("/internal/v1/status", axum::routing::get(expired_status))
        .layer(axum::extract::DefaultBodyLimit::max(16384))
        .with_state(status);
    let (shutdown, shutdown_requested) = tokio::sync::oneshot::channel::<()>();
    let serve = axum::serve(listener, app).with_graceful_shutdown(async { let _ = shutdown_requested.await; }).into_future();
    tokio::pin!(serve);
    // Poll once so an immediately failing listener cannot signal readiness.
    if std::future::poll_fn(|cx| std::task::Poll::Ready(serve.as_mut().poll(cx))).await.is_ready() {
        return Err("administration listener stopped during initialization".into());
    }
    eprintln!("{{\"event\":\"ready\",\"mode\":\"ADMINISTRATION_ONLY\",\"reason\":\"policy_expired\"}}");
    tokio::select! {
        result = &mut serve => { result?; Err("administration listener stopped unexpectedly".into()) }
        result = stopped => {
            let clean = result.unwrap_or(false);
            let _ = shutdown.send(());
            serve.await?;
            if !clean { return Err("administration engine stopped unexpectedly".into()); }
            Ok(())
        }
    }
}

fn review_administration_journal(path: &Path, organization: &str) -> Result<kvp_server::ControlJournalReview, Failure> {
    let journal = read_file(path, 0, 16 * 1024 * 1024)?;
    Ok(kvp_server::verify_control_journal(&journal, organization)?)
}

fn check_indexed_policy_material(files: &ProductionPolicyFiles, history: &Path) -> Result<(), authority::Error> {
    use super::storage_guard::{self, RequiredFile};
    let paths = [
        RequiredFile { path: &files.trust_anchor, confidential: false },
        RequiredFile { path: &files.checkpoint, confidential: false },
        RequiredFile { path: history, confidential: false },
    ];
    storage_guard::verify(&paths, std::time::Duration::from_millis(1500)).map_err(|_| authority::Error::Storage)?;
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .map(|resolved| PathBuf::from(resolved.to_string_lossy().to_uppercase()))
            .map_err(|_| authority::Error::Storage)
    };
    let publications = canonical(history.parent().ok_or(authority::Error::Storage)?)?;
    let anchor = canonical(&files.trust_anchor)?;
    let checkpoint = canonical(&files.checkpoint)?;
    if anchor.starts_with(&publications) || checkpoint.starts_with(&publications)
        || anchor.parent() == checkpoint.parent()
    {
        return Err(authority::Error::Trust);
    }
    Ok(())
}

fn verify_configured_policy(files: &ProductionPolicyFiles, organization: &str, document: &[u8], signature: &[u8], key: &[u8], now: u64) -> Result<kvp_policy::VerifiedPolicy, authority::Error> {
    if files.publication_directory.is_some() {
        files.verify_identity(key, organization, now, |history| check_indexed_policy_material(files, history))
    } else {
        files.verify_bound(document, signature, key, organization, now)
    }
}

fn verify_expired_configured_policy(files: &ProductionPolicyFiles, organization: &str, document: &[u8], signature: &[u8], key: &[u8], now: u64) -> Result<authority::ExpiredPolicyInfo, authority::Error> {
    if files.publication_directory.is_some() {
        files.verify_expired_identity(key, organization, now, |history| check_indexed_policy_material(files, history))
    } else {
        files.verify_expired_bound(document, signature, key, organization, now)
    }
}

pub async fn main(operation: &std::ffi::OsStr, path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let c = Config::parse(bytes)?;
    protected_paths(path, &c)?;
    if (operation == "--check-local-rights-preflight" || operation == "--check-local-rights-journal") &&
        (c.production_authority.publication_directory.is_some() || c.startup_checkpoint_custodian.is_some()) {
        return Err("ordinary local authority required".into());
    }
    if operation == "--verify-administration-journal" {
        let review = review_administration_journal(&c.administration.journal_file, &c.policy_organization)?;
        println!("{}", serde_json::to_string(&review)?);
        return Ok(());
    }
    let client_pki = if let Some(pki) = &c.client_pki {
        let ca = CertificateDer::from(read_file(&pki.ca_der, 1, 65536)?);
        let crl = CertificateRevocationListDer::from(read_file(&pki.base_crl_der, 1, 16 * 1024 * 1024)?);
        // Structural CA/CRL validation without a connection. Chain, signature,
        // revocation and expiration are enforced by the TLS client verifier.
        kvp_transport_quic::validate_client_crl_lab(ca.clone(), crl.clone())?;
        if !kvp_transport_quic::windows_chain::crl_time_valid(crl.as_ref()) {
            return Err("client CRL outside validity".into());
        }
        if !kvp_transport_quic::windows_chain::crl_signed_by(ca.as_ref(), crl.as_ref()) {
            return Err("client CRL issuer or signature invalid".into());
        }
        Some((ca, crl))
    } else { None };
    let pki_watch = client_pki.as_ref().map(|(ca, crl)| std::sync::Arc::new(ClientPkiWatch {
        config_path: path.to_owned(), config: c.clone(), ca_hash: sha256(ca.as_ref()), crl_hash: sha256(crl.as_ref()),
    }));
    let policy = read_file(&c.policy_document, 1, 1_048_576)?;
    let signature = read_file(&c.policy_signature, 1, 4096)?;
    let key = read_file(&c.policy_public_key, 32, 256)?;
    let journal_key = read_file(&c.policy_journal_key, 32, 32)?;
    if operation != "--check-listener-config" && operation != "--check-local-rights-preflight" {
        let _ = read_file(&c.policy_state, 0, 16 * 1024 * 1024)?;
        let _ = read_file(&c.administration.journal_file, 0, 16 * 1024 * 1024)?;
    }
    let read = token(&c.administration.read_token_file, 32, 256)?;
    let control = token(&c.administration.control_token_file, 32, 256)?;
    if read == control {
        return Err("operational tokens invalid".into());
    }
    let ingress_probe_key = c.ingress_probe_key_file.as_ref()
        .map(|path| token(path, 32, 256)).transpose()?;
    if ingress_probe_key.as_ref().is_some_and(|key| key == &read || key == &control ||
        key.as_bytes() == journal_key.as_slice()) {
        return Err("ingress observation credential must be distinct".into());
    }
    if let Some(path) = &c.authentication.token_file {
        let broker_key = token(path, 64, 64)?;
        if !broker_key.bytes().all(|x| x.is_ascii_hexdigit()) ||
            ingress_probe_key.as_ref().is_some_and(|key| key == &broker_key)
        {
            return Err("operational tokens invalid".into());
        }
    }
    let cert = read_file(&c.server_certificate_der, 1, 65536)?;
    if ring::digest::digest(&ring::digest::SHA256, &cert).as_ref()
        != kvp_transport_quic::server_identity::parse_sha256(&c.server_certificate_sha256)?
    {
        return Err("commercial certificate or broker image pin mismatch".into());
    }
    if let Some(image) = &c.authentication.broker_executable {
        if sha256_file(image)? != kvp_transport_quic::server_identity::parse_sha256(c.authentication.broker_executable_sha256.as_deref().ok_or("broker pin missing")?)? {
            return Err("commercial broker image pin mismatch".into());
        }
    }
    let listener_bytes = read_file(&c.listeners_file, 1, 16384)?;
    let listeners: ListenerConfig = serde_json::from_slice(&listener_bytes)?;
    let addresses = c.listener_addresses(&listeners)?;
    let wss_addresses: Vec<_> = listeners.listeners.iter().filter(|spec| spec.transport == "wss_data")
        .map(|spec| SocketAddr::new(spec.bind, spec.port)).collect();
    let mut primary_addresses = addresses.clone();
    // The second entry in mixed mode keeps its existing certificate-only role.
    // Newly added sockets share the primary endpoint's authentication.
    if c.certificate_address().is_some() { primary_addresses.remove(1); }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let (verified, expired) = match verify_configured_policy(&c.production_authority, &c.policy_organization, &policy, &signature, &key, now) {
        Ok(policy) => (Some(policy), None),
        Err(kvp_policy::production::Error::Time) if operation != "--check-config" && operation != "--check-package-rebind" &&
            operation != "--check-package-rebind-target" && operation != "--check-local-rights-preflight" &&
            operation != "--check-local-rights-journal" =>
            (None, Some(verify_expired_configured_policy(&c.production_authority, &c.policy_organization, &policy, &signature, &key, now)?)),
        Err(error) => return Err(error.into()),
    };
    let startup_checkpoint = if let Some(settings) = &c.startup_checkpoint_custodian {
        Some(startup_checkpoint::check(settings, &c.production_authority.checkpoint).await?)
    } else { None };
    if operation == "--check-authority-migration-source" {
        let info = expired.ok_or("authority migration requires a verified expired predecessor")?;
        let store = kvp_policy::RevisionStore::open(&c.policy_state, &c.policy_organization, &key, &journal_key)?;
        if !store.matches_current_policy(info.revision, &policy) {
            return Err("authority migration predecessor differs from the authenticated policy journal".into());
        }
        return Ok(());
    }
    if operation == "--check-package-rebind" || operation == "--check-package-rebind-target" || operation == "--check-local-rights-journal" {
        let current = verified.ok_or("unexpired configured policy required")?;
        let store = if operation == "--check-local-rights-journal" {
            kvp_policy::RevisionStore::open_read_only_shared(&c.policy_state, &c.policy_organization, &key, &journal_key)?
        } else {
            kvp_policy::RevisionStore::open_read_only(&c.policy_state, &c.policy_organization, &key, &journal_key)?
        };
        let consistent = if operation == "--check-package-rebind-target" || operation == "--check-local-rights-journal" {
            c.production_authority.rebind_target_matches_journal(&current, &store)?
        } else {
            store.matches_current_policy(current.policy().revision, current.document())
        };
        if !consistent {
            return Err("configured policy differs from authenticated revision journal".into());
        }
        println!("commercial signed policy and authenticated revision journal match; no listener started");
        return Ok(());
    }
    if operation == "--check-config" || operation == "--check-listener-config" || operation == "--check-local-rights-preflight" {
        println!("commercial listener configuration and signed policy identity verified; no listener started");
        return Ok(());
    }
    if operation != "--run-service" && operation != "--run" {
        return Err("unsupported commercial operation".into());
    }
    let mut stopped = stop_signal(operation == "--run-service");
    if let Some(info) = expired {
        return run_expired_status(ExpiredStatus {
            organization: c.policy_organization, token: read,
            revision: info.revision, expires_at: info.expires_at, policy_sha256: info.policy_sha256,
            listener_revision: listeners.revision, bound_listeners: Vec::new(),
        }, c.administration.port, &addresses, stopped).await;
    }
    let (mut source, verified) = if c.production_authority.publication_directory.is_some() {
        PolicySource::open_production_guarded_at_checkpoint(c.production_authority.clone(), c.policy_state.clone(),
            &journal_key, check_indexed_policy_material, startup_checkpoint.as_ref())?
    } else {
        PolicySource::open_production(c.production_authority.clone(), c.policy_state.clone(), &journal_key)?
    };
    if let Some(expected) = startup_checkpoint {
        startup_checkpoint::ensure_local(&c.production_authority.checkpoint, &expected)?;
    }
    let identity = kvp_transport_quic::server_identity::from_cng(
        vec![CertificateDer::from(cert)],
        &c.server_certificate_sha256,
    )?;
    let listener_certificate = identity.cert.first().cloned().ok_or("commercial TLS identity unavailable")?;
    let certificate_mode = c.authentication.kind == "certificate";
    let mixed_mode = c.authentication.kind == "mixed";
    let (directory_endpoint, certificate_endpoint, broker) = if certificate_mode {
        let (ca, crl) = client_pki.ok_or("client PKI required")?;
        let endpoint = kvp_transport_quic::certificate_tls::Endpoint::bind_data_listeners(&primary_addresses, &wss_addresses, identity, ca, crl)
            .await?
            .with_proxy_protocol_v2(c.proxy_protocol_v2);
        (None, Some(endpoint), None)
    } else {
        let certificate_endpoint = if mixed_mode {
            let (ca, crl) = client_pki.clone().ok_or("client PKI required")?;
            Some(kvp_transport_quic::certificate_tls::Endpoint::bind(c.certificate_address().ok_or("certificate address required")?, identity.clone(), ca, crl)
                .await?.with_proxy_protocol_v2(c.proxy_protocol_v2))
        } else { None };
        let directory_pki = if mixed_mode && !c.optional_directory_client_certificate { None } else { client_pki };
        let endpoint = kvp_transport_quic::directory_tls::Endpoint::bind_data_listeners(
            &primary_addresses, &wss_addresses, identity, directory_pki, c.optional_directory_client_certificate)
            .await?
            .with_proxy_protocol_v2(c.proxy_protocol_v2);
        let a = &c.authentication;
        let broker = Broker::new(a.pipe_name.clone().ok_or("broker pipe missing")?, a.token_file.clone().ok_or("broker token missing")?,
            a.broker_executable.clone().ok_or("broker image missing")?, a.broker_executable_sha256.clone().ok_or("broker pin missing")?).map_err(|_| "invalid broker")?;
        (Some(endpoint), certificate_endpoint, Some(broker))
    };
    let mut server = Server::new_commercial(verified)?;
    let bound_addresses = match (&directory_endpoint, &certificate_endpoint) {
        (Some(directory), Some(certificate)) => {
            let mut addresses = directory.local_addrs()?;
            addresses.insert(1, certificate.local_addr()?);
            addresses
        }
        (Some(endpoint), None) => endpoint.local_addrs()?,
        (None, Some(endpoint)) => endpoint.local_addrs()?,
        _ => return Err("commercial listener unavailable".into()),
    };
    server.register_commercial_tls_listeners(listeners, &bound_addresses, &listener_certificate)?;
    let primary_sockets = directory_endpoint.as_ref().map(|endpoint| endpoint.listening_sockets())
        .or_else(|| certificate_endpoint.as_ref().map(|endpoint| endpoint.listening_sockets()))
        .ok_or("commercial listener unavailable")?;
    let listener_config = c.clone();
    let validation_config = listener_config.clone();
    server.enable_commercial_listener_append(c.listeners_file.clone(), primary_sockets,
        move |next| validation_config.listener_addresses(next).is_ok())?;
    if operation == "--run-service" && c.production_authority.publication_directory.is_none()
        && path.file_name().is_some_and(|name| name == "engine.json")
        && path.parent().and_then(Path::file_name).is_some_and(|name| name == "engine-provision")
    {
        let mut reader = local_withdrawal::CommittedWithdrawal::new(path, bytes)?;
        source.set_local_withdrawal_reader(move |previous, now| reader.read(previous, now));
    }
    server.set_policy_source(source);
    server.enable_control(ControlConfig {
        organization_id: c.policy_organization.clone(),
        token: control,
        journal_path: c.administration.journal_file,
    })?;
    let mut status = server.status_service_commercial(StatusConfig {
        organization_id: c.policy_organization.clone(),
        token: read.clone(),
        port: c.administration.port,
    })?;
    if let Some(key) = ingress_probe_key {
        status.enable_ingress_observation(key.as_bytes())?;
    }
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
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pki_failure=std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let pki_diagnostics=std::sync::Arc::new(std::sync::Mutex::new(None));
    let pki_failure_flag=pki_failure.clone();
    let pki_watch_diagnostics=pki_diagnostics.clone();
    let clean = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let failure_flag = failed.clone();
    let clean_flag = clean.clone();
    let stop = &mut stopped;
    let shutdown = async move {
        tokio::select! {
            result = stop => {
                let explicit_stop = result.unwrap_or(false);
                clean_flag.store(explicit_stop, std::sync::atomic::Ordering::Release);
                if !explicit_stop { failure_flag.store(true, std::sync::atomic::Ordering::Release); }
            },
            _ = failure => { failure_flag.store(true, std::sync::atomic::Ordering::Release); },
            reason = async { match pki_watch { Some(watch) => watch.watch(pki_watch_diagnostics).await, None => std::future::pending::<&'static str>().await } } => {
                pki_failure_flag.store(if reason=="check_deadline_exceeded" {2}else{1},std::sync::atomic::Ordering::Release);
                failure_flag.store(true, std::sync::atomic::Ordering::Release);
            }
        }
    };
    let organization = c.policy_organization.clone();
    let run = async move {
        if mixed_mode {
            server.run_commercial_mixed(directory_endpoint.expect("directory endpoint"), certificate_endpoint.expect("certificate endpoint"), broker.expect("directory broker"), c.allowed_peers, Some(organization), shutdown).await
        } else if let Some(endpoint) = certificate_endpoint {
            server.run_commercial_certificate(endpoint, c.allowed_peers, shutdown).await
        } else {
            server.run_commercial(directory_endpoint.expect("directory endpoint"), broker.expect("directory broker"), c.allowed_peers, Some(organization), shutdown).await
        }
    };
    let started = {
        tokio::pin!(run);
        let first = std::future::poll_fn(|cx| std::task::Poll::Ready(run.as_mut().poll(cx))).await;
        if !first.is_ready() {
            eprintln!("{{\"event\":\"ready\",\"mode\":\"TLS_CNG_COMMERCIAL\"}}");
            run.await;
        }
        !first.is_ready()
    };
    let _ = stop_management.send(());
    management_task.await.map_err(std::io::Error::other)??;
    let pki_end=pki_failure.load(std::sync::atomic::Ordering::Acquire);
    if pki_end!=0 {
        // The data listener and control server are already closed. A broken
        // diagnostic sink cannot keep traffic admitted after a PKI refusal.
        let report=pki_diagnostics.lock().ok().and_then(|value|value.clone());
        eprintln!("{}",serde_json::json!({"event":"client_pki_watch_failed","mode":"COMMERCIAL","reason":if pki_end==2{"check_deadline_exceeded"}else{"check_refused_or_worker_unavailable"},"check":report}));
    }
    if !failed.load(std::sync::atomic::Ordering::Acquire) {
        if clean.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        // The data run dropped its listeners, admission tasks and fabric.
        // Recheck the exact configured publication before switching to TCP rejection.
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        if let Ok(info) = verify_expired_configured_policy(&c.production_authority, &c.policy_organization, &policy, &signature, &key, now) {
            let data = read_file(&listener_config.listeners_file, 1, 16384)?;
            let current: ListenerConfig = serde_json::from_slice(&data)?;
            let addresses = listener_config.listener_addresses(&current)?;
            return run_expired_status(ExpiredStatus {
                organization: c.policy_organization, token: read,
                revision: info.revision, expires_at: info.expires_at, policy_sha256: info.policy_sha256,
                listener_revision: current.revision, bound_listeners: Vec::new(),
            }, c.administration.port, &addresses, stopped).await;
        }
    }
    Err(if started { "commercial engine stopped unexpectedly" } else { "commercial engine stopped during initialization" }.into())
}

#[cfg(test)]
mod client_pki_watch_tests {
    #[test]
    fn journal_review_reads_under_an_offline_read_lease_without_mutating() {
        use std::{io::Write, os::windows::fs::OpenOptionsExt};
        let fixture = tempfile::tempdir().unwrap();
        let path = fixture.path().join("control.journal");
        std::fs::write(&path, b"").unwrap();
        let lease = std::fs::OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
        let review = super::review_administration_journal(&path, "fixture").unwrap();
        assert_eq!(review.organization, "fixture");
        assert_eq!(review.record_count, 0);
        assert_eq!(review.admission_revision, 0);
        assert_eq!(review.admission, "open");
        assert!(std::fs::OpenOptions::new().append(true).open(&path).is_err());
        assert_eq!(lease.metadata().unwrap().len(), 0);
        drop(lease);
        let mut writer = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        writer.write_all(b"truncated record").unwrap();
        drop(writer);
        assert!(super::review_administration_journal(&path, "fixture").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"truncated record");
    }

    #[tokio::test]
    async fn expired_status_requires_token_and_organization() {
        use axum::{extract::{Query, State}, http::{header::AUTHORIZATION, HeaderMap, HeaderValue, StatusCode}};
        use super::{expired_status, ExpiredStatus, ExpiredStatusQuery};
        let state = ExpiredStatus { organization: "fixture".into(), token: "a".repeat(32),
            revision: 7, expires_at: 123, policy_sha256: "b".repeat(64),
            listener_revision: 2, bound_listeners: vec!["127.0.0.1:443".parse().unwrap()] };
        let query = || Query(ExpiredStatusQuery { organization: "fixture".into() });
        assert_eq!(expired_status(State(state.clone()), query(), HeaderMap::new()).await.unwrap_err(), StatusCode::UNAUTHORIZED);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {}", state.token)).unwrap());
        let wrong = Query(ExpiredStatusQuery { organization: "other".into() });
        assert_eq!(expired_status(State(state.clone()), wrong, headers.clone()).await.unwrap_err(), StatusCode::FORBIDDEN);
        let (response_headers, axum::Json(body)) = expired_status(State(state), query(), headers).await.unwrap();
        assert_eq!(response_headers[axum::http::header::CACHE_CONTROL], "no-store");
        assert_eq!(body["engineState"], "administration_only");
        assert_eq!(body["reason"], "policy_expired");
        assert_eq!(body["policyRevision"], "7");
        assert_eq!(body["policyExpiresAt"], "123");
        assert_eq!(body["listenerRevision"], "2");
        assert_eq!(body["boundListeners"][0]["port"], 443);
    }
    #[tokio::test]
    async fn administration_only_serves_loopback_status_and_honors_stop() {
        use super::{serve_expired_status, ExpiredStatus};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let token = "a".repeat(32);
        let state = ExpiredStatus { organization: "fixture".into(), token: token.clone(), revision: 1,
            expires_at: 100, policy_sha256: "b".repeat(64), listener_revision: 1, bound_listeners: Vec::new() };
        let server = tokio::spawn(async move {
            serve_expired_status(state, listener, stopped).await.map_err(|e| e.to_string())
        });
        for (path, expected) in [
            ("/internal/v1/status?organization=fixture", "200 OK"),
            ("/internal/v1/effective-sessions?organization=fixture", "404 Not Found"),
        ] {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_to_string(&mut response)).await.unwrap().unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {expected}")), "{response}");
            if expected == "200 OK" {
                assert!(response.contains("\"engineState\":\"administration_only\""));
            }
        }
        stop.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), server).await.unwrap().unwrap().unwrap();
        assert!(tokio::net::TcpStream::connect(address).await.is_err());
    }
    #[test]
    #[ignore = "Explicit native read-only configuration required; never creates policy or keys"]
    fn native_readonly_watch_check() {
        use super::*;
        use std::os::windows::fs::OpenOptionsExt;
        let path=std::path::PathBuf::from(std::env::var_os("KVP_READONLY_NATIVE_CONFIG").expect("Explicit native configuration required"));
        let bytes=std::fs::read(&path).unwrap();
        let config=Config::parse(&bytes).unwrap();
        protected_paths(&path,&config).unwrap();
        let pki=config.client_pki.as_ref().expect("Explicit client PKI required");
        let ca=read_file(&pki.ca_der,1,65536).unwrap();
        let crl=read_file(&pki.base_crl_der,1,16*1024*1024).unwrap();
        let original_state=std::fs::read(&config.policy_state).unwrap();
        let original_journal=std::fs::read(&config.administration.journal_file).unwrap();
        let watch=ClientPkiWatch{config_path:path.clone(),config:config.clone(),ca_hash:sha256(&ca),crl_hash:sha256(&crl)};
        let held=std::fs::OpenOptions::new().read(true).share_mode(1).open(&path).unwrap();
        let mut timings=Vec::with_capacity(1000);
        for sample in 1..=1000 {
            let started=std::time::Instant::now();
            let result=std::thread::scope(|scope|scope.spawn(||watch.check().map_err(|e|e.to_string())).join().unwrap());
            timings.push(started.elapsed().as_micros());
            if result.is_err() {eprintln!("{}",serde_json::json!({"event":"native_readonly_pki_sample","sample":sample,"result":result}));}
            assert!(result.is_ok(),"Native bounded PKI check refused");
        }
        timings.sort_unstable();
        eprintln!("{}",serde_json::json!({"event":"native_readonly_pki_summary","samples":timings.len(),"median_us":timings[500],"p99_us":timings[990],"max_us":timings[999]}));
        let runtime=tokio::runtime::Runtime::new().unwrap();
        let observed=runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(6),std::sync::Arc::new(watch).watch(std::sync::Arc::new(std::sync::Mutex::new(None)))).await
        });
        assert!(observed.is_err(),"Native asynchronous PKI watch exited before observation interval");
        drop(held);
        assert_eq!(std::fs::read(&config.policy_state).unwrap(),original_state);
        assert_eq!(std::fs::read(&config.administration.journal_file).unwrap(),original_journal);
    }
    use super::*;
    use rcgen::{date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, SerialNumber};

    fn fixture(next_year: i32) -> (Vec<u8>, Vec<u8>) {
        fixture_dates(2020, next_year)
    }
    fn fixture_dates(this_year: i32, next_year: i32) -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&key).unwrap();
        let crl = CertificateRevocationListParams { this_update: date_time_ymd(this_year, 1, 1), next_update: date_time_ymd(next_year, 1, 1),
            crl_number: SerialNumber::from(1), issuing_distribution_point: None, revoked_certs: vec![], key_identifier_method: KeyIdMethod::Sha256 }.signed_by(&ca, &key).unwrap();
        (ca.der().to_vec(), crl.der().to_vec())
    }
    #[test]
    fn pinned_material_rejects_change_missing_bad_and_expired_crl() {
        let (ca, crl) = fixture(2040);
        let (ca_hash, crl_hash) = (sha256(&ca), sha256(&crl));
        assert!(pinned_pki_valid(&ca, &crl, &ca_hash, &crl_hash));
        let mut modified_ca = ca.clone(); modified_ca[0] ^= 1;
        let mut modified_crl = crl.clone(); modified_crl[0] ^= 1;
        assert!(!pinned_pki_valid(&modified_ca, &crl, &ca_hash, &crl_hash));
        assert!(!pinned_pki_valid(&ca, &modified_crl, &ca_hash, &crl_hash));
        assert!(!pinned_pki_valid(&[], &crl, &ca_hash, &crl_hash));
        assert!(!pinned_pki_valid(&ca, &[], &ca_hash, &crl_hash));
        assert!(!pinned_pki_valid(&ca, &modified_crl, &ca_hash, &sha256(&modified_crl)));
        let (other_ca, _) = fixture(2040);
        assert!(!pinned_pki_valid(&other_ca, &crl, &sha256(&other_ca), &crl_hash));
        let mut bad_signature = crl.clone(); let end = bad_signature.len() - 1; bad_signature[end] ^= 1;
        assert!(!pinned_pki_valid(&ca, &bad_signature, &ca_hash, &sha256(&bad_signature)));
        let (old_ca, old_crl) = fixture(2021);
        assert!(!pinned_pki_valid(&old_ca, &old_crl, &sha256(&old_ca), &sha256(&old_crl)));
        let (future_ca, future_crl) = fixture_dates(2090, 2091);
        assert!(!pinned_pki_valid(&future_ca, &future_crl, &sha256(&future_ca), &sha256(&future_crl)));
    }
    #[tokio::test]
    async fn watcher_stops_on_failed_or_timed_out_protection_check() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = AtomicUsize::new(0);
        let refused=watch_checks(|| async { calls.fetch_add(1, Ordering::SeqCst) == 0 }, std::time::Duration::from_millis(1), std::time::Duration::from_millis(50)).await;
        assert_eq!(refused,"check_refused_or_worker_unavailable");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let timed_out=tokio::time::timeout(std::time::Duration::from_secs(1), watch_checks(|| std::future::pending(),
            std::time::Duration::from_millis(1), std::time::Duration::from_millis(10))).await.unwrap();
        assert_eq!(timed_out,"check_deadline_exceeded");
    }
}
