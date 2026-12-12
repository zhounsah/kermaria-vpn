//! Production-target Windows TLS/CNG entry; runtime remains blocked pending guard integration.
//! No PKCS#8 fallback, no QUIC or administrative listener is selected here.
#[cfg(windows)]
#[path = "kvp-server-production/commercial.rs"]
mod commercial;
#[cfg(windows)]
#[path = "kvp-server-production/storage_guard.rs"]
mod storage_guard;
#[cfg(windows)]
mod windows {
    use kvp_server::{listeners::{Identity, ListenerConfig}, PolicySource, Server, StatusConfig, ControlConfig};
    use rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
    use serde::Deserialize;
    use std::{net::{IpAddr, SocketAddr}, path::{Path, PathBuf}};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        mode: Mode,
        bind_ip: IpAddr,
        port: u16,
        allowed_peers: Vec<IpAddr>,
        server_certificate_der: PathBuf,
        server_certificate_sha256: String,
        client_ca_der: PathBuf,
        client_base_crl_der: PathBuf,
        client_delta_crl_der: Option<PathBuf>,
        policy_document: PathBuf,
        policy_signature: PathBuf,
        policy_public_key: PathBuf,
        policy_organization: String,
        production_authority: Option<kvp_policy::production::ProductionPolicyFiles>,
        policy_state: PathBuf,
        policy_journal_key: PathBuf,
        listeners_file: PathBuf,
        identity_directory: Option<PathBuf>,
        administration: Option<Administration>,
        guard_exe: PathBuf,
        guard_sha256: String,
        receipt: PathBuf,
        receipt_sha256: String,
        target_machine: String,
        package_path: PathBuf,
        version: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Administration { port: u16, read_token_file: PathBuf, control_token_file: PathBuf, journal_file: PathBuf }
    #[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
    enum Mode { #[serde(rename = "LAB_ONLY")] Lab, #[serde(rename = "ACTIVE_CANDIDATE")] Active }
    fn lab_ip(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v) if { let b=v.octets(); b[0]==198 && (b[1]==18 || b[1]==19) })
    }
    // These values are passed as individual arguments to the receipt guard; the
    // guard still verifies the exact owner-selected target and package version.
    fn valid_receipt_field(value: &str) -> bool {
        !value.is_empty() && !value.starts_with('-') && value.len() <= 255
            && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }
    impl Config {
        fn parse(bytes: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
            if bytes.len() > 65536 { return Err("configuration too large".into()); }
            let c: Self = serde_json::from_slice(bytes)?;
            let allowed = |ip| match c.mode { Mode::Lab => lab_ip(ip), Mode::Active => kvp_transport_quic::is_active_candidate_ip(ip) };
            if c.mode != Mode::Active || c.port == 0 || !allowed(c.bind_ip)
                || c.allowed_peers.is_empty() || c.allowed_peers.len() > 32
                || !c.allowed_peers.iter().all(|ip| allowed(*ip))
                || c.policy_organization.is_empty() || c.policy_organization.len() > 128
                || !c.policy_organization.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || kvp_transport_quic::server_identity::parse_sha256(&c.server_certificate_sha256).is_err()
                || kvp_transport_quic::server_identity::parse_sha256(&c.guard_sha256).is_err()
                || kvp_transport_quic::server_identity::parse_sha256(&c.receipt_sha256).is_err()
                || !valid_receipt_field(&c.target_machine) || !valid_receipt_field(&c.version)
                || !c.guard_exe.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Kermaria.ProductionGuard.exe"))
            { return Err("invalid TLS configuration".into()); }
            if let Some(files) = &c.production_authority { files.validate_paths()?; }
            if c.production_authority.is_none() { return Err("new production authority configuration required".into()); }
            let mut paths = vec![&c.server_certificate_der, &c.client_ca_der, &c.client_base_crl_der,
                &c.policy_document, &c.policy_signature, &c.policy_public_key, &c.policy_state,
                &c.policy_journal_key, &c.listeners_file, &c.guard_exe, &c.receipt, &c.package_path];
            if let Some(p) = &c.client_delta_crl_der { paths.push(p); }
            if let Some(p) = &c.identity_directory { paths.push(p); }
            if let Some(a) = &c.administration {
                if a.port == 0 || a.port == c.port { return Err("management port must differ from data port".into()); }
                paths.extend([&a.read_token_file, &a.control_token_file, &a.journal_file]);
            }
            if let Some(files) = &c.production_authority { paths.extend([&files.history, &files.trust_anchor, &files.checkpoint]); }
            if paths.iter().any(|p| !p.is_absolute()) { return Err("absolute paths required".into()); }
            Ok(c)
        }
        fn address(&self) -> SocketAddr { SocketAddr::new(self.bind_ip, self.port) }
    }
    fn require_file(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if !std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0) {
            return Err("required policy material unavailable".into());
        }
        Ok(())
    }
    fn shutdown_requested(input: &mut impl std::io::Read) -> bool {
        let mut byte = [0];
        input.read_exact(&mut byte).is_ok() && byte[0] == 1
    }
    // Server::run initializes its accept-worker set before yielding Pending.
    // Never announce an unpolled/exited engine; this is not a VPN traffic proof.
    async fn run_initialized(future: impl std::future::Future<Output = ()>, ready: impl FnOnce()) -> Result<(), Box<dyn std::error::Error>> {
        use std::{future::poll_fn, task::Poll};
        tokio::pin!(future);
        let first = poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        if first.is_ready() { return Err("engine stopped during initialization".into()); }
        ready();
        future.await;
        Ok(())
    }
    // Hold an open read-only handle that denies write/delete sharing while the
    // listener controller reopens and uses the file, closing the check/use race.
    fn prepare_listeners(path: &Path, address: SocketAddr, active: bool) -> Result<std::fs::File, Box<dyn std::error::Error>> {
        use std::io::Read;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let expected = ListenerConfig::ssl_tls(&[address]);
        expected.validate(active)?;
        let mut file = std::fs::OpenOptions::new().read(true).share_mode(1)
            .custom_flags(0x0020_0000).open(path)?; // FILE_FLAG_OPEN_REPARSE_POINT
        let meta=file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() == 0 || meta.len() > 16384 {
            return Err("unsafe listeners file".into());
        }
        let mut bytes=Vec::new(); (&mut file).take(16385).read_to_end(&mut bytes)?;
        if bytes.len() > 16384 { return Err("listeners file too large".into()); }
        let actual: ListenerConfig=serde_json::from_slice(&bytes)?;
        actual.validate(active)?;
        if actual.schema_version != expected.schema_version || actual.revision == 0 || actual.listeners != expected.listeners {
            return Err("listeners must exactly match the configured TLS endpoint".into());
        }
        Ok(file)
    }
    fn require_production_guard(config: &Config, config_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        use base64::Engine as _;
        use std::{io::Read, os::windows::fs::{MetadataExt, OpenOptionsExt}, process::Command};
        // Verify LocalSystem and protected fixed-disk paths, including ancestors,
        // before trusting the config's executable pin. No execution-policy override.
        let script = r#"$ErrorActionPreference='Stop'
$id=[Security.Principal.WindowsIdentity]::GetCurrent(); if(-not $id.IsSystem){throw 'LocalSystem required'}
$trusted=@('S-1-5-18','S-1-5-32-544'); $installer='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function CheckAcl($item,[bool]$ancestor){
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse point'}
 $acl=Get-Acl -LiteralPath $item.FullName; $owner=([Security.Principal.NTAccount]$acl.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
 if($owner -notin $trusted -and -not ($ancestor -and $owner -eq $installer)){throw 'owner'}
 $raw=[Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(),0); if($null -eq $raw.DiscretionaryAcl){throw 'DACL'}
 $mask=if($ancestor){[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}else{[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}
 foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($rule.AccessControlType -eq 'Allow' -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($rule.FileSystemRights -band $mask) -ne 0 -and $rule.IdentityReference.Value -notin $trusted -and -not ($ancestor -and $rule.IdentityReference.Value -eq $installer)){throw 'ACL'}}
}
foreach($p in @($env:KVP_CHECK_CONFIG,$env:KVP_CHECK_GUARD,$env:KVP_POLICY,$env:KVP_POLICY_SIG,$env:KVP_POLICY_KEY,$env:KVP_PROD_HISTORY,$env:KVP_PROD_TRUST,$env:KVP_PROD_FLOOR,$env:KVP_JOURNAL_KEY,$env:KVP_POLICY_STATE,$env:KVP_LISTENERS,$env:KVP_SERVER_CERT,$env:KVP_CA,$env:KVP_CRL,$env:KVP_DELTA,$env:KVP_ADMIN_READ,$env:KVP_ADMIN_CONTROL,$env:KVP_ADMIN_JOURNAL) | Where-Object {$_}){
 if(-not [IO.Path]::IsPathFullyQualified($p) -or $p.StartsWith('\\') -or $p.Substring(2).Contains(':')){throw 'path'}
 if(([IO.DriveInfo]::new([IO.Path]::GetPathRoot($p))).DriveType -ne 'Fixed'){throw 'drive'}
 $f=Get-Item -LiteralPath $p; if($f.PSIsContainer){throw 'file'}; CheckAcl $f $false
 if($p -in @($env:KVP_JOURNAL_KEY,$env:KVP_ADMIN_READ,$env:KVP_ADMIN_CONTROL)){foreach($rule in (Get-Acl -LiteralPath $p).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($rule.AccessControlType -eq 'Allow' -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($rule.FileSystemRights -band ([Security.AccessControl.FileSystemRights]::ReadData -bor [Security.AccessControl.FileSystemRights]::ReadExtendedAttributes)) -ne 0 -and $rule.IdentityReference.Value -notin $trusted){throw 'secret read ACL'}}}
 $d=$f.Directory; $first=$true; while($null -ne $d){CheckAcl $d (-not $first);$first=$false;$d=$d.Parent}
 if($p -eq $env:KVP_CHECK_GUARD){foreach($dependency in Get-ChildItem -LiteralPath $f.Directory.FullName -Recurse -Force){CheckAcl $dependency $false}}
}"#;
        let encoded = base64::engine::general_purpose::STANDARD.encode(script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
        #[link(name = "kernel32")]
        unsafe extern "system" { fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32; }
        let mut system_path = [0u16; 32768];
        let size = unsafe { GetSystemDirectoryW(system_path.as_mut_ptr(), system_path.len() as u32) } as usize;
        if size == 0 || size >= system_path.len() { return Err("system directory unavailable".into()); }
        use std::os::windows::ffi::OsStringExt;
        let system_dir = PathBuf::from(std::ffi::OsString::from_wide(&system_path[..size]));
        let system_root = system_dir.parent().ok_or("system root unavailable")?;
        let powershell = system_dir.join(r"WindowsPowerShell\v1.0\powershell.exe");
        let mut check_command = Command::new(powershell);
        check_command.env_clear().env("SystemRoot", &system_root).env("WINDIR", &system_root)
            .env("KVP_CHECK_CONFIG", config_path).env("KVP_CHECK_GUARD", &config.guard_exe)
            .env("KVP_POLICY", &config.policy_document).env("KVP_POLICY_SIG", &config.policy_signature)
            .env("KVP_POLICY_KEY", &config.policy_public_key).env("KVP_JOURNAL_KEY", &config.policy_journal_key)
            .env("KVP_POLICY_STATE", &config.policy_state).env("KVP_LISTENERS", &config.listeners_file)
            .env("KVP_SERVER_CERT", &config.server_certificate_der).env("KVP_CA", &config.client_ca_der).env("KVP_CRL", &config.client_base_crl_der);
        if let Some(files) = &config.production_authority {
            check_command.env("KVP_PROD_HISTORY", &files.history).env("KVP_PROD_TRUST", &files.trust_anchor).env("KVP_PROD_FLOOR", &files.checkpoint);
        }
        if let Some(delta) = &config.client_delta_crl_der { check_command.env("KVP_DELTA", delta); }
        if let Some(admin) = &config.administration { check_command.env("KVP_ADMIN_READ", &admin.read_token_file).env("KVP_ADMIN_CONTROL", &admin.control_token_file).env("KVP_ADMIN_JOURNAL", &admin.journal_file); }
        let check = check_command.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded]).status()?;
        if !check.success() { return Err("protected guard/config ACL check failed".into()); }
        let mut file = std::fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x0020_0000).open(&config.guard_exe)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_attributes() & 0x400 != 0 || meta.len() == 0 || meta.len() > 268435456 { return Err("guard executable invalid".into()); }
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256); let mut buffer = [0u8; 32768];
        loop { let n = file.read(&mut buffer)?; if n == 0 { break; } hash.update(&buffer[..n]); }
        let actual: String = hash.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
        if !actual.eq_ignore_ascii_case(&config.guard_sha256) { return Err("guard hash mismatch".into()); }
        let result = Command::new(&config.guard_exe).env_clear().env("SystemRoot", &system_root).env("WINDIR", &system_root)
            .args(["--check", "--receipt"]).arg(&config.receipt)
            .args(["--receipt-sha256", &config.receipt_sha256, "--target", &config.target_machine, "--edition", "server", "--version", &config.version, "--package"]).arg(&config.package_path).args(["--endpoint-port", &config.port.to_string()]).status()?;
        if !result.success() { return Err("production guard refused".into()); }
        Ok(())
    }
    pub async fn main() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<_> = std::env::args_os().collect();
        #[cfg(feature = "community-worker")]
        if args.len() == 2 && args[1] == "--community-peer-worker" {
            return Ok(kvp_openvpn::windows_peer_worker::run_stdio()?);
        }
        #[cfg(feature = "community-worker")]
        if args.len() == 2 && args[1] == "--community-server-profile" {
            return Ok(kvp_openvpn::windows_peer_worker::render_server_profile_stdio()?);
        }

        if args.len() != 3 || (args[1] != "--check-config" && args[1] != "--check-package-rebind" &&
            args[1] != "--check-package-rebind-target" && args[1] != "--check-local-rights-preflight" && args[1] != "--check-local-rights-journal" && args[1] != "--check-listener-config" && args[1] != "--check-authority-migration-source" && args[1] != "--verify-administration-journal"
            && args[1] != "--run" && args[1] != "--run-service") {
            return Err("usage: kvp-server-production --check-config|--check-package-rebind|--check-package-rebind-target|--check-local-rights-preflight|--check-local-rights-journal|--check-listener-config|--verify-administration-journal|--run|--run-service CONFIG.json".into());
        }
        use std::io::Read;
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let config_path = Path::new(&args[2]);
        let mut config_file = std::fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x0020_0000).open(config_path)?;
        let metadata = config_file.metadata()?;
        if !metadata.is_file() || metadata.file_attributes() & 0x400 != 0 || metadata.len() > 65536 { return Err("unsafe configuration file".into()); }
        let mut config_bytes = Vec::new(); config_file.read_to_end(&mut config_bytes)?;
        let mode: serde_json::Value = serde_json::from_slice(&config_bytes)?;
        if mode.get("mode").and_then(|v| v.as_str()) == Some("COMMERCIAL") {
            // The SCM host holds its verified startup handle until this child is ready.
            // Thereafter only a verified local withdrawal can change the running policy.
            if args[1] == "--run-service" && config_path.file_name().is_some_and(|name| name == "engine.json")
                && config_path.parent().and_then(Path::file_name).is_some_and(|name| name == "engine-provision")
                && mode.get("production_authority").is_some_and(|value| value.get("publication_directory").is_none())
            {
                drop(config_file);
            }
            return super::commercial::main(&args[1], config_path, &config_bytes).await;
        }
        if args[1] == "--verify-administration-journal" || args[1] == "--check-package-rebind" || args[1] == "--check-package-rebind-target" || args[1] == "--check-local-rights-preflight" || args[1] == "--check-local-rights-journal" {
            return Err("commercial configuration required for journal verification".into());
        }
        if args[1] == "--check-listener-config" || args[1] == "--check-authority-migration-source" {
            return Err("commercial configuration required for listener verification".into());
        }
        let config = Config::parse(&config_bytes)?;
        if args[1] == "--check-config" { println!("configuration syntax valid; no policy, store or network checked"); return Ok(()); }
        let service = args[1] == "--run-service";
        // Refuse before policy state, CNG and sockets unless the native cutover
        // receipt, protected guard binary and frozen target inventory verify.
        require_production_guard(&config, config_path)?;
        // Refuse absent policy before opening the revision store or the machine private key.
        for p in [&config.policy_document, &config.policy_signature, &config.policy_public_key, &config.policy_journal_key, &config.policy_state, &config.listeners_file] { require_file(p)?; }
        if let Some(admin) = &config.administration { require_file(&admin.journal_file)?; }
        let key=std::fs::read(&config.policy_public_key)?;
        if let Some(files) = &config.production_authority {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            files.verify_bound(&std::fs::read(&config.policy_document)?, &std::fs::read(&config.policy_signature)?,
                &key, &config.policy_organization, now)?;
        }
        let secret=std::fs::read(&config.policy_journal_key)?;
        let open = if config.mode == Mode::Lab { PolicySource::open } else { PolicySource::open_active_candidate };
        let (source, policy) = if let Some(files) = &config.production_authority {
            PolicySource::open_production(files.clone(), config.policy_state.clone(), &secret)?
        } else {
            open(config.policy_document.clone(), config.policy_signature.clone(), key,
                config.policy_organization.clone(), config.policy_state.clone(), &secret)?
        };
        let ca = CertificateDer::from(std::fs::read(&config.client_ca_der)?);
        let base = CertificateRevocationListDer::from(std::fs::read(&config.client_base_crl_der)?);
        kvp_transport_quic::validate_client_crl_lab(ca.clone(), base.clone())?;
        let delta = kvp_server::listeners::load_delta_crl(config.client_delta_crl_der.as_deref(), true)?;
        if !policy.policy().bindings.is_empty() && !policy.policy().bindings.iter().any(|b| kvp_transport_quic::validate_active_crl_with_client(
            ca.clone(), base.clone(), CertificateDer::from(b.certificate_der.clone())).is_ok()) {
            return Err("CRL or policy client chain invalid".into());
        }
        let cert = CertificateDer::from(std::fs::read(&config.server_certificate_der)?);
        let identity = kvp_transport_quic::server_identity::from_cng(vec![cert], &config.server_certificate_sha256)?;
        let active=config.mode == Mode::Active;
        let _listeners_guard=prepare_listeners(&config.listeners_file, config.address(), active)?;
        let mut server = Server::with_listener_config(config.listeners_file, Identity {
            certificate: identity, ca, crl: Some(base), delta_crl: delta, active, lab_active_alpn: !active,
        }, policy, Some(config.allowed_peers)).await.map_err(|e| e.to_string())?;
        server.set_policy_source(source);
        if let Some(path) = config.identity_directory { server.set_identity_directory(path)?; }
        let mut management_stop = None;
        let mut management_task = None;
        let mut management_failure = None;
        if let Some(admin) = config.administration {
            let token = |path: &Path| -> Result<String, Box<dyn std::error::Error>> {
                let bytes = std::fs::read(path)?;
                if bytes.len() < 32 || bytes.len() > 256 || !bytes.iter().all(u8::is_ascii_alphanumeric) { return Err("management token invalid".into()); }
                Ok(String::from_utf8(bytes)?)
            };
            let read = token(&admin.read_token_file)?; let write = token(&admin.control_token_file)?;
            if read == write { return Err("management read and write tokens must differ".into()); }
            server.enable_control(ControlConfig { organization_id: config.policy_organization.clone(), token: write, journal_path: admin.journal_file })?;
            let endpoint = server.status_service(StatusConfig { organization_id: config.policy_organization.clone(), token: read, port: admin.port })?;
            let listener = endpoint.bind().await?; // existing status service binds loopback only
            let (send, receive) = tokio::sync::oneshot::channel(); management_stop = Some(send);
            let (failed, failure) = tokio::sync::oneshot::channel(); management_failure = Some(failure);
            management_task = Some(tokio::spawn(async move {
                let result = endpoint.serve_with_shutdown(listener, async { let _ = receive.await; }).await;
                let _ = failed.send(()); result
            }));
        }
        let management_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failure_flag = management_failed.clone();
        let management_watch = async move {
            if let Some(receive) = management_failure { let _ = receive.await; }
            else { std::future::pending::<()>().await; }
            failure_flag.store(true, std::sync::atomic::Ordering::Release);
        };
        let ready = || eprintln!("{{\"event\":\"ready\",\"mode\":\"{}\"}}", if active {"TLS_CNG_ACTIVE_CANDIDATE"} else {"TLS_CNG_LAB_ONLY"});
        if service {
            use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
            let (send, receive) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || { let _ = send.send(shutdown_requested(&mut std::io::stdin().lock())); });
            let clean = Arc::new(AtomicBool::new(false)); let signal = clean.clone();
            run_initialized(server.run(async move { tokio::select! {
                result = receive => { signal.store(result.unwrap_or(false), Ordering::Release); },
                _ = management_watch => (),
            }}), ready).await?;
            if !clean.load(Ordering::Acquire) { return Err("SCM shutdown input closed or invalid".into()); }
        } else {
            run_initialized(server.run(async { tokio::select! {
                _ = tokio::signal::ctrl_c() => (),
                _ = management_watch => (),
            }}), ready).await?;
        }
        if let Some(send) = management_stop { let _ = send.send(()); }
        if let Some(task) = management_task { task.await.map_err(std::io::Error::other)??; }
        if management_failed.load(std::sync::atomic::Ordering::Acquire) { return Err("management service stopped unexpectedly".into()); }
        Ok(())
    }

    #[cfg(test)]
    mod production_tests {
        use super::*;
        #[test]
        fn shutdown_requires_explicit_stop_byte() {
            assert!(shutdown_requested(&mut &[1u8][..]));
            assert!(!shutdown_requested(&mut &[0u8][..]));
            assert!(!shutdown_requested(&mut &[][..]));
        }
        fn config_fixture() -> serde_json::Value {
            serde_json::json!({
                "mode":"ACTIVE_CANDIDATE", "bind_ip":"10.1.2.3", "allowed_peers":["10.1.2.4"],
                "server_certificate_der":"C:\\public\\server.der", "server_certificate_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "client_ca_der":"C:\\public\\ca.der", "client_base_crl_der":"C:\\public\\base.crl",
                "policy_document":"C:\\policy\\policy.json", "policy_signature":"C:\\policy\\policy.sig",
                "policy_public_key":"C:\\policy\\public.bin", "policy_organization":"org",
                "production_authority":{"history":"C:\\public\\history.json","trust_anchor":"C:\\public\\trust.json","trust_anchor_sha256":"b".repeat(64),"checkpoint":"C:\\independent\\floor.json","profile_sha256":"c".repeat(64)},
            "policy_state":"C:\\policy\\state", "policy_journal_key":"C:\\policy\\journal.key",
                "listeners_file":"C:\\policy\\listeners.json", "guard_exe":"C:\\release\\Kermaria.ProductionGuard.exe",
                "guard_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "receipt":"C:\\data\\receipt.json", "receipt_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "target_machine":"server.example.invalid", "package_path":"C:\\data\\package.zip", "version":"1.0.0", "port":9443
            })
        }
        #[test]
        fn missing_guard_config_is_refused() {
            let cfg = Config::parse(&serde_json::to_vec(&config_fixture()).unwrap()).unwrap();
            assert!(require_production_guard(&cfg, Path::new(r"C:\kvp-missing-test\config.json")).is_err());
        }
        #[test]
        fn accepts_explicit_nonzero_ports_and_receipt_identity() {
            let mut value = config_fixture();
            value.as_object_mut().unwrap().remove("port");
            let parse = |v: &serde_json::Value| Config::parse(&serde_json::to_vec(v).unwrap()).is_ok();
            assert!(!parse(&value)); // missing port must not silently select 443
            value["port"] = 9443.into();
            assert!(parse(&value));
            for port in [443, 8443, 65535] { value["port"] = port.into(); assert!(parse(&value)); }
            value["port"] = 0.into(); assert!(!parse(&value));
            value["port"] = 443.into();
            value["target_machine"] = "".into(); assert!(!parse(&value));
            value["target_machine"] = "owner-server.example.invalid".into(); assert!(parse(&value));
            value["version"] = "2.4.0".into(); assert!(parse(&value));
            value["version"] = "--receipt".into(); assert!(!parse(&value));
            value["version"] = "2.4.0".into();
            value["port"] = 9443.into();
            value["administration"] = serde_json::json!({"port":9443,"read_token_file":"C:\\data\\read","control_token_file":"C:\\data\\write","journal_file":"C:\\data\\journal"});
            assert!(!parse(&value));
            value["administration"]["port"] = 5089.into(); assert!(parse(&value));
            value["mode"] = "LAB_ONLY".into(); assert!(!parse(&value));
        }
    }
}
#[cfg(windows)]
#[tokio::main]
async fn main() { if let Err(e) = windows::main().await { eprintln!("Kermaria VPN startup refused: {e}"); std::process::exit(1); } }
#[cfg(not(windows))]
fn main() { eprintln!("Windows required"); std::process::exit(1); }
