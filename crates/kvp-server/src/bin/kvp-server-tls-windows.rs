//! Windows TLS/CNG entry point for the real active-candidate fabric.
//! No PKCS#8 fallback, no QUIC or administrative listener is selected here.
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
        #[serde(default = "default_port")]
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
        administration: Option<Administration>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Administration { port: u16, read_token_file: PathBuf, control_token_file: PathBuf, journal_file: PathBuf }
    #[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
    enum Mode { #[serde(rename = "LAB_ONLY")] Lab, #[serde(rename = "ACTIVE_CANDIDATE")] Active }
    fn default_port() -> u16 { 443 }
    fn lab_ip(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v) if { let b=v.octets(); b[0]==198 && (b[1]==18 || b[1]==19) })
    }
    impl Config {
        fn parse(bytes: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
            if bytes.len() > 65536 { return Err("configuration too large".into()); }
            let c: Self = serde_json::from_slice(bytes)?;
            let allowed = |ip| match c.mode { Mode::Lab => lab_ip(ip), Mode::Active => kvp_transport_quic::is_active_candidate_ip(ip) };
            if c.port == 0 || !allowed(c.bind_ip)
                || c.allowed_peers.is_empty() || c.allowed_peers.len() > 32
                || !c.allowed_peers.iter().all(|ip| allowed(*ip))
                || c.policy_organization.is_empty() || c.policy_organization.len() > 128
                || !c.policy_organization.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || kvp_transport_quic::server_identity::parse_sha256(&c.server_certificate_sha256).is_err()
            { return Err("invalid TLS configuration".into()); }
            if let Some(files) = &c.production_authority {
                if c.mode != Mode::Active { return Err("production authority requires active mode".into()); }
                files.validate_paths()?;
            }
            let mut paths = vec![&c.server_certificate_der, &c.client_ca_der, &c.client_base_crl_der,
                &c.policy_document, &c.policy_signature, &c.policy_public_key, &c.policy_state,
                &c.policy_journal_key, &c.listeners_file];
            if let Some(p) = &c.client_delta_crl_der { paths.push(p); }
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
        use std::io::{Read, Write};
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let expected = ListenerConfig::ssl_tls(&[address]);
        expected.validate(active)?;
        match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut file) => { serde_json::to_writer(&mut file, &expected)?; file.write_all(b"\n")?; file.sync_all()?; }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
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
    fn parse_community(config: &Config, args: &[std::ffi::OsString])
        -> Result<(PathBuf, PathBuf, kvp_server::openvpn_binding::LabPort), Box<dyn std::error::Error>>
    {
        if config.mode != Mode::Lab
            || config.policy_organization != "LAB_ONLY"
            || config.administration.is_none()
        {
            return Err("Community composition requires a controlled LAB_ONLY mTLS server".into());
        }
        let [root, anchor, hub, port] = args else { return Err("Community arguments required".into()); };
        let (root, anchor) = (PathBuf::from(root), PathBuf::from(anchor));
        if !root.is_absolute() || !anchor.is_absolute() {
            return Err("absolute Community paths required".into());
        }
        let hub = hub.to_str().filter(|h| !h.is_empty() && h.len() <= 64
            && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            .ok_or("invalid mTLS hub")?.to_owned();
        let port = port.to_str().and_then(|p| p.parse::<u32>().ok())
            .filter(|&p| p > 0).ok_or("invalid mTLS port")?;
        Ok((root, anchor, kvp_server::openvpn_binding::LabPort { hub, port }))
    }
    pub async fn main() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<_> = std::env::args_os().collect();
        let community = args.len() == 7 && args[1] == "--run-community-lab";
        if !community && (args.len() != 3 || (args[1] != "--check-config" && args[1] != "--check-policy" && args[1] != "--run" && args[1] != "--run-service")) {
            return Err("usage: kvp-server-tls-windows --check-config|--check-policy|--run|--run-service CONFIG.json, or --run-community-lab CONFIG.json ROOT ANCHOR HUB PORT".into());
        }
        let config = Config::parse(&std::fs::read(&args[2])?)?;
        let community_args = community.then(|| parse_community(&config, &args[3..])).transpose()?;
        if args[1] == "--check-config" { println!("configuration syntax valid; no policy, store or network checked"); return Ok(()); }
        if args[1] == "--check-policy" {
            if config.mode != Mode::Active { return Err("read-only qualification policy check requires ACTIVE_CANDIDATE".into()); }
            // PUBLIC artifacts only. Never open/create/commit a private journal,
            // read a journal key, load CNG, bind a socket or issue a policy here.
            for path in [&config.policy_document, &config.policy_signature, &config.policy_public_key] { require_file(path)?; }
            let document = std::fs::read(&config.policy_document)?;
            let signature = std::fs::read(&config.policy_signature)?;
            let key = std::fs::read(&config.policy_public_key)?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            if let Some(files) = &config.production_authority {
                files.verify_bound(&document, &signature, &key, &config.policy_organization, now)?;
            } else {
                kvp_policy::VerifiedPolicy::verify_active_candidate_readonly(&document, &signature, &key,
                    &config.policy_organization, now, |_| Ok(()))?;
            }
            println!("public policy signature/time/scope verified read-only; checkpoint, provenance and data admission remain separate");
            return Ok(());
        }
        let service = args[1] == "--run-service";
        if service && config.mode != Mode::Lab { return Err("SCM entry is LAB_ONLY".into()); }
        // Refuse absent policy before opening the revision store or the machine private key.
        for p in [&config.policy_document, &config.policy_signature, &config.policy_public_key, &config.policy_journal_key] { require_file(p)?; }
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
        if !policy.policy().bindings.iter().any(|b| kvp_transport_quic::validate_active_crl_with_client(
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
        let mut management_stop = None;
        let mut management_task = None;
        let mut management_failure = None;
        let mut community_token = None;
        if let Some(admin) = config.administration {
            let token = |path: &Path| -> Result<String, Box<dyn std::error::Error>> {
                let bytes = std::fs::read(path)?;
                if bytes.len() < 32 || bytes.len() > 256 || !bytes.iter().all(u8::is_ascii_alphanumeric) { return Err("management token invalid".into()); }
                Ok(String::from_utf8(bytes)?)
            };
            let read = token(&admin.read_token_file)?; let write = token(&admin.control_token_file)?;
            if read == write { return Err("management read and write tokens must differ".into()); }
            if community { community_token = Some(write.clone()); }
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
        if let Some((root, anchor, target)) = community_args {
            let composition = server.openvpn_community_lab()?;
            let token = community_token.ok_or("missing engine control")?;
            let (finished, completion) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                let result = composition.run_when_ready(&root, &anchor, &token, target);
                let _ = finished.send(());
                result
            });
            run_initialized(server.run(async move { tokio::select! {
                _ = completion => (),
                _ = management_watch => (),
            }}), ready).await?;
            worker.await??;
        } else if service {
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
    mod tests {
        use super::*;
        fn config() -> serde_json::Value { serde_json::json!({
            "mode":"LAB_ONLY", "bind_ip":"198.18.2.3", "allowed_peers":["198.19.2.4"],
            "server_certificate_der":"C:\\public\\server.der", "server_certificate_sha256":"a".repeat(64),
            "client_ca_der":"C:\\public\\ca.der", "client_base_crl_der":"C:\\public\\base.crl",
            "policy_document":"C:\\policy\\missing.json", "policy_signature":"C:\\policy\\missing.sig",
            "policy_public_key":"C:\\policy\\public.bin", "policy_organization":"lab",
            "policy_state":"C:\\policy\\state", "policy_journal_key":"C:\\policy\\journal.key",
            "listeners_file":"C:\\policy\\listeners.json"
        }) }
        fn parse(v: &serde_json::Value) -> Result<Config, Box<dyn std::error::Error>> { Config::parse(&serde_json::to_vec(v).unwrap()) }
        #[test] fn scm_shutdown_requires_explicit_byte_and_eof_fails_closed() {
            assert!(shutdown_requested(&mut &[1u8][..]));
            assert!(!shutdown_requested(&mut &[0u8][..]));
            assert!(!shutdown_requested(&mut &[][..]));
        }
        #[tokio::test] async fn readiness_follows_first_poll_and_rejects_initial_exit() {
            use std::{cell::Cell, future::poll_fn, task::Poll};
            let polled = Cell::new(0);
            let engine = poll_fn(|cx| {
                polled.set(polled.get()+1);
                if polled.get() == 1 { cx.waker().wake_by_ref(); Poll::Pending } else { Poll::Ready(()) }
            });
            let announced = Cell::new(false);
            run_initialized(engine, || { assert_eq!(polled.get(),1); announced.set(true); }).await.unwrap();
            assert!(announced.get());
            let invalid = Cell::new(false);
            assert!(run_initialized(std::future::ready(()), || invalid.set(true)).await.is_err());
            assert!(!invalid.get());
        }
        #[test] fn default_tls_port_and_store_pin_validation() {
            assert_eq!(parse(&config()).unwrap().address().port(), 443);
            let mut v=config(); v["server_certificate_sha256"]="CN=subject".into(); assert!(parse(&v).is_err());
            let mut v=config(); v["port"]=8443.into(); assert_eq!(parse(&v).unwrap().port,8443);
        }
        #[test] fn denies_fallback_and_invalid_inputs() {
            let mut v=config(); v["server_key_der"]="C:\\key.der".into(); assert!(parse(&v).is_err());
            let mut v=config(); v["policy_document"]="relative".into(); assert!(parse(&v).is_err());
            let mut v=config(); v["allowed_peers"]=serde_json::json!([]); assert!(parse(&v).is_err());
            let mut v=config(); v["bind_ip"]="0.0.0.0".into(); assert!(parse(&v).is_err());
            let mut v=config(); v["administration"]=serde_json::json!({"port":443,"read_token_file":"C:\\private\\r","control_token_file":"C:\\private\\w","journal_file":"C:\\private\\j"}); assert!(parse(&v).is_err());
            let mut v=config(); v["allowed_peers"]=serde_json::json!(["10.1.2.4"]); assert!(parse(&v).is_err());
            let mut active = config();
            active["mode"] = "ACTIVE_CANDIDATE".into();
            // The common candidate endpoint contract admits operator-selected unicast IPv4,
            // including the benchmark range. This validates syntax only.
            assert!(parse(&active).is_ok());
            let mut link_local_bind = active.clone();
            link_local_bind["bind_ip"] = "169.254.1.3".into();
            assert!(parse(&link_local_bind).is_err());
            let mut link_local_peer = active.clone();
            link_local_peer["allowed_peers"] = serde_json::json!(["169.254.1.4"]);
            assert!(parse(&link_local_peer).is_err());
            active["bind_ip"] = "10.1.2.3".into();
            active["allowed_peers"] = serde_json::json!(["10.1.2.4"]);
            assert!(parse(&active).is_ok());
        }
        #[test]
        fn community_requires_explicit_lab_control_and_exact_port() {
            let args = [r"C:\fixture", r"C:\public-anchor.raw", "hub", "2"].map(std::ffi::OsString::from);
            let mut v = config();
            v["policy_organization"] = "LAB_ONLY".into();
            assert!(parse_community(&parse(&v).unwrap(), &args).is_err());
            v["administration"] = serde_json::json!({"port":8443,"read_token_file":r"C:\r","control_token_file":r"C:\w","journal_file":r"C:\j"});
            let parsed = parse(&v).unwrap();
            let (_, _, target) = parse_community(&parsed, &args).unwrap();
            assert_eq!(target.hub, "hub");
            assert_eq!(target.port, 2);
            let mut bad = args.clone();
            bad[3] = "0".into();
            assert!(parse_community(&parsed, &bad).is_err());
            let mut bad = args.clone();
            bad[0] = "relative".into();
            assert!(parse_community(&parsed, &bad).is_err());
            v["mode"] = "ACTIVE_CANDIDATE".into();
            v["bind_ip"] = "10.1.2.3".into();
            v["allowed_peers"] = serde_json::json!(["10.1.2.4"]);
            assert!(parse_community(&parse(&v).unwrap(), &args).is_err());
        }
        #[test] fn absent_policy_is_rejected_without_store_or_network() {
            assert!(require_file(Path::new(r"C:\this-policy-must-not-exist-kvp\policy.json")).is_err());
        }
        #[test] fn listeners_restart_and_reject_other_transports_and_addresses() {
            let dir=tempfile::tempdir().unwrap(); let path=dir.path().join("listeners.json");
            let addr="198.18.1.1:443".parse().unwrap();
            let guard=prepare_listeners(&path, addr, false).unwrap();
            assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
            drop(guard);
            let mut config: ListenerConfig=serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            config.revision=9; std::fs::write(&path,serde_json::to_vec(&config).unwrap()).unwrap();
            drop(prepare_listeners(&path, addr, false).unwrap());
            assert_eq!(serde_json::from_slice::<ListenerConfig>(&std::fs::read(&path).unwrap()).unwrap().revision,9);
            for transport in ["quic_udp", "wss_data"] {
                let mut bad=config.clone(); bad.listeners[0].transport=transport.into();
                std::fs::write(&path,serde_json::to_vec(&bad).unwrap()).unwrap();
                assert!(prepare_listeners(&path,addr,false).is_err());
            }
            config.listeners[0].bind="198.18.1.2".parse().unwrap();
            std::fs::write(&path,serde_json::to_vec(&config).unwrap()).unwrap();
            assert!(prepare_listeners(&path,addr,false).is_err());
        }
    }
}
#[cfg(windows)]
#[tokio::main]
async fn main() { if let Err(e) = windows::main().await { eprintln!("Kermaria component refused: {e}"); std::process::exit(1); } }
#[cfg(not(windows))]
fn main() { eprintln!("Windows required"); std::process::exit(1); }
