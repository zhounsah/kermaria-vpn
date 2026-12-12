//! Windows-only authenticated local broker. Directory authentication alone
//! never constitutes admission to the VPN. This assumes the signed installer
//! and protected provisioning establish the SCM service before it starts;
//! file validation is not cryptographic attestation of mapped process pages.
use serde::Deserialize;
use std::path::PathBuf;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LocalAccessCheck {
    pub hub_id: String,
    pub subject_id: String,
    pub layer: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_group_sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_epoch: Option<String>,
}

#[cfg(windows)]
pub(crate) struct AccessChannel {
    pipe: tokio::net::windows::named_pipe::NamedPipeClient,
    _guard: windows::Guard,
    token: Secret,
    expires: tokio::time::Instant,
    unusable: bool,
}

#[cfg(not(windows))]
pub(crate) struct AccessChannel;

#[cfg(any(windows, test))]
const ACCESS_MAX_REQUEST: usize = 49_152;
#[cfg(any(windows, test))]
const ACCESS_FLAG: u32 = 0x8000_0000;
#[cfg(windows)]
const PASSWORD_GRANT_FLAG: u32 = 0x4000_0000;

#[cfg(windows)]
fn encode_password_grant_request(token: &str, request: &crate::password_network_grant::Request) -> Result<Secret, &'static str> {
    #[derive(serde::Serialize)]
    struct Payload<'a> {
        token: &'a str,
        #[serde(flatten)]
        session: &'a crate::password_network_grant::Request,
    }
    let mut body = Secret(Vec::new());
    serde_json::to_writer(&mut body.0, &Payload { token, session: request }).map_err(|_| "request_invalid")?;
    Ok(body)
}

#[cfg(windows)]
async fn open_verified_grant_pipe<T>(
    verification: impl std::future::Future<Output = Result<T, ()>>,
    limit: std::time::Duration,
) -> Result<T, &'static str> {
    tokio::time::timeout(limit, verification)
        .await.map_err(|_| "verified_pipe_timeout")?
        .map_err(|_| "verified_pipe_unavailable")
}

#[cfg(windows)]
async fn exchange_password_grant(
    pipe: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    request: &[u8],
    limit: std::time::Duration,
) -> Result<Vec<u8>, &'static str> {
    use kvp_transport_quic::directory_tls::MAX_NETWORK_GRANT_ENVELOPE;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if request.is_empty() || request.len() > MAX_NETWORK_GRANT_ENVELOPE {
        return Err("request_invalid");
    }
    tokio::time::timeout(limit, async {
        pipe.write_all(&(PASSWORD_GRANT_FLAG | request.len() as u32).to_be_bytes()).await.map_err(|_| "exchange_failed")?;
        pipe.write_all(request).await.map_err(|_| "exchange_failed")?;
        pipe.flush().await.map_err(|_| "exchange_failed")?;
        let size = pipe.read_u32().await.map_err(|_| "exchange_failed")? as usize;
        if size == 0 { return Err("broker_refused"); }
        if size > MAX_NETWORK_GRANT_ENVELOPE { return Err("response_invalid"); }
        let mut envelope = vec![0; size];
        pipe.read_exact(&mut envelope).await.map_err(|_| "exchange_failed")?;
        Ok(envelope)
    }).await.map_err(|_| "exchange_timeout")?
}

#[cfg(any(windows, test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessResponse {
    available: bool,
    allowed: Vec<bool>,
}

#[cfg(any(windows, test))]
fn access_request(token: &str, organization: &str, checks: &[LocalAccessCheck]) -> Result<Secret, ()> {
    if organization.is_empty() || !(1..=256).contains(&checks.len())
        || checks.iter().any(|c| c.hub_id.is_empty() || c.subject_id.is_empty() || !matches!(c.layer, 2 | 3)
            || c.required_group_sid.as_ref().is_some_and(|group|
                kvp_policy::ad_subject_hash(organization, &c.subject_id).is_err()
                    || kvp_policy::ad_subject_hash(organization, group).is_err()))
    {
        return Err(());
    }
    let mut body = Secret(Vec::new());
    body.0.extend_from_slice(b"{\"token\":");
    serde_json::to_writer(&mut body.0, token).map_err(|_| ())?;
    body.0.extend_from_slice(b",\"organizationId\":");
    serde_json::to_writer(&mut body.0, organization).map_err(|_| ())?;
    body.0.extend_from_slice(b",\"checks\":");
    serde_json::to_writer(&mut body.0, checks).map_err(|_| ())?;
    body.0.push(b'}');
    if body.0.len() > ACCESS_MAX_REQUEST { return Err(()); }
    Ok(body)
}

#[cfg(any(windows, test))]
fn access_requests(token: &str, organization: &str, checks: &[LocalAccessCheck]) -> Result<Vec<(Secret, usize)>, ()> {
    if !(1..=256).contains(&checks.len()) {
        return Err(());
    }
    if let Ok(body) = access_request(token, organization, checks) {
        return Ok(vec![(body, checks.len())]);
    }
    // Long SID and epoch combinations can exceed a frame at full capacity.
    // Validate every chunk before sending anything on the authenticated pipe.
    checks.chunks(64).map(|chunk| {
        access_request(token, organization, chunk).map(|body| (body, chunk.len()))
    }).collect()
}

#[cfg(any(windows, test))]
fn access_response(bytes: &[u8], count: usize) -> Result<Vec<bool>, ()> {
    if bytes.is_empty() || bytes.len() > 4096 { return Err(()); }
    let response: AccessResponse = serde_json::from_slice(bytes).map_err(|_| ())?;
    if !response.available || response.allowed.len() != count { return Err(()); }
    Ok(response.allowed)
}

impl AccessChannel {
    #[cfg(windows)]
    pub(crate) fn needs_reopen(&self) -> bool {
        self.unusable || tokio::time::Instant::now() + std::time::Duration::from_secs(2) >= self.expires
    }

    #[cfg(not(windows))]
    pub(crate) fn needs_reopen(&self) -> bool {
        true
    }

    #[cfg(not(windows))]
    pub(crate) async fn check(&mut self, _: &str, _: &[LocalAccessCheck]) -> Result<Vec<bool>, ()> {
        Err(())
    }

    #[cfg(windows)]
    pub(crate) async fn check(&mut self, organization: &str, checks: &[LocalAccessCheck]) -> Result<Vec<bool>, ()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if self.unusable || tokio::time::Instant::now() >= self.expires { return Err(()); }
        let token = std::str::from_utf8(&self.token.0).map_err(|_| ())?;
        let requests = access_requests(token, organization, checks)?;
        // A cancelled or failed exchange cannot safely reuse a framed stream.
        self.unusable = true;
        let deadline = self.expires.min(tokio::time::Instant::now() + std::time::Duration::from_secs(2));
        let result = tokio::time::timeout_at(deadline, async {
            let mut allowed = Vec::with_capacity(checks.len());
            for (body, count) in requests {
                let size = ACCESS_FLAG | body.0.len() as u32;
                self.pipe.write_all(&size.to_be_bytes()).await.map_err(|_| ())?;
                self.pipe.write_all(&body.0).await.map_err(|_| ())?;
                self.pipe.flush().await.map_err(|_| ())?;
                let mut size = [0; 4];
                self.pipe.read_exact(&mut size).await.map_err(|_| ())?;
                let size = u32::from_be_bytes(size) as usize;
                if size == 0 || size > 4096 { return Err(()); }
                let mut response = vec![0; size];
                self.pipe.read_exact(&mut response).await.map_err(|_| ())?;
                allowed.extend(access_response(&response, count)?);
            }
            Ok(allowed)
        }).await.map_err(|_| ())?;
        if result.is_ok() { self.unusable = false; }
        result
    }
}

#[derive(Clone)]
pub struct Broker {
    pipe_name: String,
    token_file: PathBuf,
    executable: PathBuf,
    executable_sha256: String,
    #[cfg(test)]
    fixture: Option<(String, Vec<u8>, String)>,
    #[cfg(test)]
    fixture_access: Option<std::sync::Arc<std::sync::Mutex<FixtureAccess>>>,
    #[cfg(test)]
    pub(crate) fixture_grant: Option<fn(&crate::password_network_grant::Request) -> Result<Vec<u8>, ()>>,
    #[cfg(all(test, windows))]
    fixture_certificate: Option<String>,
    #[cfg(all(test, windows))]
    fixture_grant_signer: Option<FixtureGrantSigner>,
}

#[cfg(all(test, windows))]
type FixtureGrantSigner = std::sync::Arc<dyn Fn(&crate::password_network_grant::Request) -> Result<Vec<u8>, ()> + Send + Sync>;

#[cfg(test)]
pub(crate) struct FixtureAccess {
    pub scope: (&'static str, &'static str, u8),
    pub epoch: String,
    pub allowed_checks: usize,
    pub denied_checks: usize,
    pub directory_enabled: bool,
    pub directory_unavailable: bool,
    pub expected_group_sid: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    authenticated: bool,
    principal: Option<String>,
    #[serde(rename = "subjectId")]
    subject_id: Option<String>,
    #[serde(rename = "sessionEpoch")]
    session_epoch: Option<String>,
}

// Only the exact explicit prefix selects the local identity namespace.
fn local_request(username: &str) -> bool {
    username.starts_with("local\\")
}

fn validate_response(organization: &str, username: &str, response: Response) -> Result<(String, Option<String>), ()> {
    if !response.authenticated || response.principal.as_deref().is_none_or(str::is_empty) {
        return Err(());
    }
    let subject = response.subject_id.ok_or(())?;
    if local_request(username) {
        if username.len() == "local\\".len() { return Err(()); }
        if !subject.starts_with("local:") { return Err(()); }
        kvp_policy::subject_hash(organization, &subject).map_err(|_| ())?;
        let epoch = response.session_epoch.as_ref().ok_or(())?;
        if epoch.len() != 32 || !epoch.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) { return Err(()); }
    } else {
        if response.session_epoch.is_some() { return Err(()); }
        kvp_policy::ad_subject_hash(organization, &subject).map_err(|_| ())?;
    }
    Ok((subject, response.session_epoch))
}

struct Secret(Vec<u8>);
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

#[cfg(any(windows, test))]
fn request_body(token_text: &str, organization: &str, hub: &str, layer: u8, username: &str, password: &str,
    certificate_sha256: Option<&str>) -> Result<Secret, ()> {
    // KVP4 already imposes these limits. Keep them at the broker boundary as
    // well, including for AD, before the scope can consume an entry budget.
    if hub.is_empty() || hub.len() > 64 || !hub.bytes().all(|byte|
        byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') || !matches!(layer, 2 | 3) ||
        (local_request(username) && username.len() == "local\\".len())
    { return Err(()); }
    let mut body = Secret(Vec::new());
    body.0.extend_from_slice(b"{\"token\":");
    serde_json::to_writer(&mut body.0, token_text).map_err(|_| ())?;
    body.0.extend_from_slice(b",\"organizationId\":");
    serde_json::to_writer(&mut body.0, organization).map_err(|_| ())?;
    body.0.extend_from_slice(b",\"username\":");
    serde_json::to_writer(&mut body.0, username).map_err(|_| ())?;
    body.0.extend_from_slice(b",\"password\":");
    serde_json::to_writer(&mut body.0, password).map_err(|_| ())?;
    body.0.extend_from_slice(b",\"hubId\":");
    serde_json::to_writer(&mut body.0, hub).map_err(|_| ())?;
    if local_request(username) {
        body.0.extend_from_slice(b",\"layer\":");
        serde_json::to_writer(&mut body.0, &layer).map_err(|_| ())?;
        if let Some(digest) = certificate_sha256 {
            if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) {
                return Err(());
            }
            body.0.extend_from_slice(b",\"clientCertificateSha256\":");
            serde_json::to_writer(&mut body.0, digest).map_err(|_| ())?;
        }
    }
    body.0.push(b'}');
    if body.0.len() > 8192 {
        return Err(());
    }
    Ok(body)
}

impl Broker {
    #[cfg(not(windows))]
    pub(crate) async fn issue_password_grant(&self, _: &crate::password_network_grant::Request) -> Result<Vec<u8>, &'static str> {
        Err("verified_pipe_unavailable")
    }

    #[cfg(windows)]
    pub(crate) async fn issue_password_grant(&self, request: &crate::password_network_grant::Request) -> Result<Vec<u8>, &'static str> {
        #[cfg(test)]
        {
            if let Some(sign) = &self.fixture_grant_signer {
                return sign(request).map_err(|_| "broker_refused");
            }
            if self.fixture.is_some() {
                let sign = self.fixture_grant.ok_or("broker_refused")?;
                return sign(request).map_err(|_| "broker_refused");
            }
        }
        // The channel is verified using the service identity, signed image
        // and token ACLs. Bound this separately from the request wire exchange,
        // as for the directory authorization recheck channel.
        let mut channel = open_verified_grant_pipe(self.open_access_channel(), std::time::Duration::from_secs(8)).await?;
        let token = std::str::from_utf8(&channel.token.0).map_err(|_| "request_invalid")?;
        let body = encode_password_grant_request(token, request)?;
        exchange_password_grant(&mut channel.pipe, &body.0, std::time::Duration::from_secs(2)).await
    }

    #[cfg(not(windows))]
    pub(crate) async fn open_access_channel(&self) -> Result<AccessChannel, ()> {
        Err(())
    }

    #[cfg(windows)]
    pub(crate) async fn open_access_channel(&self) -> Result<AccessChannel, ()> {
        use std::os::windows::io::AsRawHandle;
        let broker = self.clone();
        // The caller serializes openings; all blocking identity and ACL checks
        // stay off the async executor. No bearer is sent before verification.
        tokio::task::spawn_blocking(move || {
            let pipe = tokio::net::windows::named_pipe::ClientOptions::new()
                .open(&broker.pipe_name).map_err(|_| ())?;
            let guard = windows::verify_server(pipe.as_raw_handle(), &broker.executable, &broker.executable_sha256)?;
            let (token, token_guard) = windows::read_token(&broker.token_file)?;
            if token.0.len() != 64 || !token.0.iter().all(u8::is_ascii_hexdigit) { return Err(()); }
            drop(token_guard);
            Ok(AccessChannel { pipe, _guard: guard, token, expires: tokio::time::Instant::now() + std::time::Duration::from_secs(30), unusable: false })
        }).await.map_err(|_| ())?
    }

    pub fn new(
        pipe_name: String,
        token_file: PathBuf,
        executable: PathBuf,
        executable_sha256: String,
    ) -> Result<Self, ()> {
        let name = pipe_name.strip_prefix(r"\\.\pipe\").ok_or(())?;
        if name.is_empty()
            || name.len() > 120
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            || !token_file.is_absolute()
            || !executable.is_absolute()
            || executable_sha256.len() != 64
            || !executable_sha256.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(());
        }
        Ok(Self {
            pipe_name,
            token_file,
            executable,
            executable_sha256,
            #[cfg(test)]
            fixture: None,
            #[cfg(test)]
            fixture_access: None,
            #[cfg(test)]
            fixture_grant: None,
            #[cfg(all(test, windows))]
            fixture_certificate: None,
            #[cfg(all(test, windows))]
            fixture_grant_signer: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn fixture(username: &str, password: &[u8], sid: &str) -> Self {
        Self { pipe_name: String::new(), token_file: PathBuf::new(), executable: PathBuf::new(), executable_sha256: String::new(),
            fixture: Some((username.into(), password.to_vec(), sid.into())), fixture_access: None,
            fixture_grant: None,
            #[cfg(windows)]
            fixture_certificate: None,
            #[cfg(windows)]
            fixture_grant_signer: None }
    }

    #[cfg(test)]
    pub(crate) fn local_fixture(username: &str, password: &[u8], sid: &str, access: std::sync::Arc<std::sync::Mutex<FixtureAccess>>) -> Self {
        let mut broker = Self::fixture(username, password, sid);
        broker.fixture_access = Some(access);
        broker
    }

    #[cfg(all(test, windows))]
    pub(crate) fn with_fixture_certificate(mut self, digest: String) -> Self {
        self.fixture_certificate = Some(digest);
        self
    }

    #[cfg(all(test, windows))]
    pub(crate) fn with_fixture_grant_signer(mut self, sign: FixtureGrantSigner) -> Self {
        self.fixture_grant_signer = Some(sign);
        self
    }

    #[cfg(test)]
    pub(crate) fn fixture_check(&self, organization: &str, checks: &[LocalAccessCheck]) -> Option<Result<Vec<bool>, ()>> {
        let access = self.fixture_access.as_ref()?;
        let (username, _, subject) = self.fixture.as_ref()?;
        let mut access = access.lock().unwrap();
        if !username.starts_with("local\\") && access.directory_unavailable {
            return Some(Err(()));
        }
        let result = checks.iter().map(|check| {
            let allowed = (organization, check.hub_id.as_str(), check.layer) == access.scope && check.subject_id == *subject
                && if username.starts_with("local\\") {
                    check.session_epoch.as_deref() == Some(access.epoch.as_str())
                } else {
                    access.directory_enabled && check.required_group_sid == access.expected_group_sid && check.session_epoch.is_none()
                };
            if allowed { access.allowed_checks += 1; } else { access.denied_checks += 1; }
            allowed
        }).collect();
        Some(Ok(result))
    }

    pub async fn verify(&self, organization: &str, hub: &str, layer: u8, username: &str, password: &[u8]) -> Result<String, ()> {
        self.verify_with_time(organization, hub, layer, username, password, None).await.map(|(subject, _, _)| subject)
    }

    #[cfg(not(windows))]
    pub(crate) async fn verify_with_time(&self, _: &str, _: &str, _: u8, _: &str, _: &[u8], _: Option<&str>) -> Result<(String, Option<String>, std::time::Instant), ()> {
        Err(())
    }

    #[cfg(windows)]
    pub(crate) async fn verify_with_time(
        &self,
        organization: &str,
        hub: &str,
        layer: u8,
        username: &str,
        password: &[u8],
        certificate_sha256: Option<&str>,
    ) -> Result<(String, Option<String>, std::time::Instant), ()> {
        #[cfg(test)]
        if let Some((expected_user, expected_password, sid)) = &self.fixture {
            return if username == expected_user && password == expected_password.as_slice() &&
                self.fixture_certificate.as_deref().is_none_or(|digest| certificate_sha256 == Some(digest)) {
                let epoch = sid.starts_with("local:").then(|| self.fixture_access.as_ref()
                    .map(|access| access.lock().unwrap().epoch.clone()).unwrap_or_else(|| "a".repeat(32)));
                Ok((sid.clone(), epoch, std::time::Instant::now()))
            } else { Err(()) };
        }
        use std::os::windows::io::AsRawHandle;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut pipe = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&self.pipe_name)
            .map_err(|_| ())?;
        // Nothing, including the bearer, is sent until process identity, pinned
        // executable, signature, and protected ancestors have been verified.
        let guard = windows::verify_server(
            pipe.as_raw_handle(),
            &self.executable,
            &self.executable_sha256,
        )?;
        let (token, _token_guard) = windows::read_token(&self.token_file)?;
        if token.0.len() != 64 || !token.0.iter().all(u8::is_ascii_hexdigit) {
            return Err(());
        }
        let password = std::str::from_utf8(password).map_err(|_| ())?;
        let token_text = std::str::from_utf8(&token.0).map_err(|_| ())?;
        let body = request_body(token_text, organization, hub, layer, username, password, certificate_sha256)?;
        let checked_at = std::time::Instant::now();
        let result = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            pipe.write_all(&(body.0.len() as u32).to_be_bytes())
                .await
                .map_err(|_| ())?;
            pipe.write_all(&body.0).await.map_err(|_| ())?;
            pipe.flush().await.map_err(|_| ())?;
            let mut size = [0; 4];
            pipe.read_exact(&mut size).await.map_err(|_| ())?;
            let size = u32::from_be_bytes(size) as usize;
            if size == 0 || size > 4096 {
                return Err(());
            }
            let mut response = vec![0; size];
            pipe.read_exact(&mut response).await.map_err(|_| ())?;
            let parsed: Response = serde_json::from_slice(&response).map_err(|_| ())?;
            validate_response(organization, username, parsed)
        })
        .await
        .map_err(|_| ())?;
        drop(guard);
        result.map(|(subject, epoch)| (subject, epoch, checked_at))
    }
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        fs::{File, OpenOptions},
        io::Read,
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::RawHandle,
        },
        path::{Component, Path, Prefix},
        process::{Command, Stdio},
    };
    type Handle = *mut c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetNamedPipeServerProcessId(pipe: Handle, pid: *mut u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn LocalFree(memory: Handle) -> Handle;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            class: u32,
            data: Handle,
            length: u32,
            needed: *mut u32,
        ) -> i32;
        fn IsWellKnownSid(sid: Handle, kind: u32) -> i32;
        fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
        fn OpenServiceW(manager: Handle, name: *const u16, access: u32) -> Handle;
        fn QueryServiceStatusEx(
            service: Handle,
            level: u32,
            buffer: *mut u8,
            size: u32,
            needed: *mut u32,
        ) -> i32;
        fn CloseServiceHandle(handle: Handle) -> i32;
        fn QueryServiceConfigW(
            service: Handle,
            config: *mut u8,
            size: u32,
            needed: *mut u32,
        ) -> i32;
    }
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn CommandLineToArgvW(command: *const u16, count: *mut i32) -> *mut *mut u16;
    }
    struct OwnedHandle(Handle);
    // Windows kernel handles are process-wide and may be closed from any thread.
    unsafe impl Send for OwnedHandle {}
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    struct ServiceHandle(Handle);
    impl Drop for ServiceHandle {
        fn drop(&mut self) {
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
    #[repr(C)]
    struct ServiceStatusProcess {
        service_type: u32,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        service_specific_exit_code: u32,
        checkpoint: u32,
        wait_hint: u32,
        process_id: u32,
        service_flags: u32,
    }
    #[repr(C)]
    struct ServiceConfig {
        service_type: u32,
        start_type: u32,
        error_control: u32,
        binary_path: *const u16,
        load_order_group: *const u16,
        tag_id: u32,
        dependencies: *const u16,
        service_start_name: *const u16,
        display_name: *const u16,
    }
    pub struct Guard {
        _process: OwnedHandle,
        _image: File,
        _parents: Vec<File>,
    }
    pub struct TokenGuard {
        _file: File,
        _parents: Vec<File>,
    }

    pub fn read_token(path: &Path) -> Result<(super::Secret, TokenGuard), ()> {
        use std::os::windows::ffi::OsStringExt;
        let mut parts = path.components();
        if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || parts.next() != Some(Component::RootDir)
            || parts.any(|p| !matches!(p, Component::Normal(_)))
        {
            return Err(());
        }
        let text = path.to_str().ok_or(())?;
        if text.len() > 4096
            || text[3..]
                .split(['\\', '/'])
                .any(|s| s.is_empty() || s.ends_with(['.', ' ']) || s.contains(':'))
        {
            return Err(());
        }
        let ancestors: Vec<_> = path.parent().ok_or(())?.ancestors().collect();
        if ancestors.len() > 64 {
            return Err(());
        }
        let mut parents = Vec::new();
        for p in ancestors.into_iter().rev() {
            let f = OpenOptions::new()
                .access_mode(0x81)
                .share_mode(3)
                .custom_flags(0x0220_0000)
                .open(p)
                .map_err(|_| ())?;
            let m = f.metadata().map_err(|_| ())?;
            if !m.is_dir() || m.file_attributes() & 0x400 != 0 {
                return Err(());
            }
            parents.push(f);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(path)
            .map_err(|_| ())?;
        let m = file.metadata().map_err(|_| ())?;
        if !m.is_file() || m.file_attributes() & 0x400 != 0 || m.len() != 64 {
            return Err(());
        }
        let mut system = [0u16; 32768];
        let n = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
        if n == 0 || n >= system.len() {
            return Err(());
        }
        let system = std::path::PathBuf::from(std::ffi::OsString::from_wide(&system[..n]));
        let root = system.parent().ok_or(())?;
        let script = r#"$ErrorActionPreference='Stop'; $f=Get-Item -LiteralPath $env:KVP_BROKER_TOKEN
$trusted=@('S-1-5-18','S-1-5-32-544'); $installer='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$items=@($f);$d=$f.Directory;while($d){$items+=@($d);$d=$d.Parent}
for($i=0;$i -lt $items.Count;$i++){ $x=$items[$i];if(($x.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse'}
$a=Get-Acl -LiteralPath $x.FullName;$o=([Security.Principal.NTAccount]$a.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
if($o -notin $trusted -and -not ($i -gt 1 -and $o -eq $installer)){throw 'owner'}
$raw=[Security.AccessControl.RawSecurityDescriptor]::new($a.GetSecurityDescriptorBinaryForm(),0);if($null -eq $raw.DiscretionaryAcl){throw 'dacl'}
$mask=if($i -gt 1){[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}else{[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}
if($i -eq 0){$mask=$mask -bor [Security.AccessControl.FileSystemRights]::ReadData -bor [Security.AccessControl.FileSystemRights]::ReadExtendedAttributes}
foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq 'Allow' -and ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($r.FileSystemRights -band $mask) -ne 0 -and $r.IdentityReference.Value -notin $trusted -and -not ($i -gt 1 -and $r.IdentityReference.Value -eq $installer)){throw 'acl'}}}"#;
        let status = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
            .env_clear()
            .env("SystemRoot", root)
            .env("WINDIR", root)
            .env("KVP_BROKER_TOKEN", path)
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
            .status()
            .map_err(|_| ())?;
        if !status.success() {
            return Err(());
        }
        let mut bytes = super::Secret(vec![0; 64]);
        file.read_exact(&mut bytes.0).map_err(|_| ())?;
        Ok((
            bytes,
            TokenGuard {
                _file: file,
                _parents: parents,
            },
        ))
    }

    pub fn verify_server(pipe: RawHandle, executable: &Path, expected: &str) -> Result<Guard, ()> {
        use std::os::windows::ffi::OsStringExt;
        let mut parts = executable.components();
        if !matches!(parts.next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)))
            || parts.next() != Some(Component::RootDir)
            || parts.any(|p| !matches!(p, Component::Normal(_)))
        {
            return Err(());
        }
        let text = executable.to_str().ok_or(())?;
        if text.len() > 4096
            || text[3..]
                .split(['\\', '/'])
                .any(|s| s.is_empty() || s.ends_with(['.', ' ']) || s.contains(':'))
        {
            return Err(());
        }
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 || pid == 0 {
            return Err(());
        }
        let manager = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), 1) };
        if manager.is_null() {
            return Err(());
        }
        let manager = ServiceHandle(manager);
        let service_name: Vec<u16> = "KermariaVpnServerManagement\0".encode_utf16().collect();
        let service = unsafe { OpenServiceW(manager.0, service_name.as_ptr(), 5) };
        if service.is_null() {
            return Err(());
        }
        let service = ServiceHandle(service);
        let mut status: ServiceStatusProcess = unsafe { std::mem::zeroed() };
        let mut needed = 0;
        if unsafe {
            QueryServiceStatusEx(
                service.0,
                0,
                (&mut status as *mut ServiceStatusProcess).cast(),
                std::mem::size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        } == 0
            || status.service_type != 0x10
            || status.current_state != 4
            || status.process_id != pid
        {
            return Err(());
        }
        let mut config_len = 0;
        unsafe {
            QueryServiceConfigW(service.0, std::ptr::null_mut(), 0, &mut config_len);
        }
        if config_len == 0 || config_len > 65536 {
            return Err(());
        }
        let mut config_buf =
            vec![0usize; (config_len as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe {
            QueryServiceConfigW(
                service.0,
                config_buf.as_mut_ptr().cast(),
                config_len,
                &mut config_len,
            )
        } == 0
        {
            return Err(());
        }
        let config = unsafe { &*(config_buf.as_ptr().cast::<ServiceConfig>()) };
        if config.service_type != 0x10 || config.binary_path.is_null() {
            return Err(());
        }
        let mut argc = 0;
        let argv = unsafe { CommandLineToArgvW(config.binary_path, &mut argc) };
        if argv.is_null() {
            return Err(());
        }
        let service_path_ok = if argc > 0 {
            let first = unsafe { *argv };
            if first.is_null() {
                false
            } else {
                let mut count = 0usize;
                while count < 32768 && unsafe { *first.add(count) } != 0 {
                    count += 1;
                }
                count < 32768
                    && std::ffi::OsString::from_wide(unsafe {
                        std::slice::from_raw_parts(first, count)
                    })
                    .to_string_lossy()
                    .eq_ignore_ascii_case(text)
            }
        } else {
            false
        };
        unsafe {
            LocalFree(argv.cast());
        }
        if !service_path_ok {
            return Err(());
        }
        let process = unsafe { OpenProcess(0x1000, 0, pid) };
        if process.is_null() {
            return Err(());
        }
        let process = OwnedHandle(process);
        let mut token = std::ptr::null_mut();
        if unsafe { OpenProcessToken(process.0, 8, &mut token) } == 0 {
            return Err(());
        }
        let token = OwnedHandle(token);
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(token.0, 1, std::ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 || needed > 65536 {
            return Err(());
        }
        let mut info = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        if unsafe { GetTokenInformation(token.0, 1, info.as_mut_ptr().cast(), needed, &mut needed) }
            == 0
        {
            return Err(());
        }
        let sid = info[0] as Handle;
        if sid.is_null() || unsafe { IsWellKnownSid(sid, 22) } == 0 {
            return Err(());
        }
        let mut name = vec![0u16; 32768];
        let mut size = name.len() as u32;
        if unsafe { QueryFullProcessImageNameW(process.0, 0, name.as_mut_ptr(), &mut size) } == 0 {
            return Err(());
        }
        let image = std::ffi::OsString::from_wide(&name[..size as usize]);
        if !image.to_string_lossy().eq_ignore_ascii_case(text) {
            return Err(());
        }
        let ancestors: Vec<_> = executable.parent().ok_or(())?.ancestors().collect();
        if ancestors.len() > 64 {
            return Err(());
        }
        let mut parents = Vec::new();
        for path in ancestors.into_iter().rev() {
            let f = OpenOptions::new()
                .access_mode(0x81)
                .share_mode(3)
                .custom_flags(0x0220_0000)
                .open(path)
                .map_err(|_| ())?;
            let m = f.metadata().map_err(|_| ())?;
            if !m.is_dir() || m.file_attributes() & 0x400 != 0 {
                return Err(());
            }
            parents.push(f);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(executable)
            .map_err(|_| ())?;
        let meta = file.metadata().map_err(|_| ())?;
        if !meta.is_file()
            || meta.file_attributes() & 0x400 != 0
            || meta.len() == 0
            || meta.len() > 268435456
        {
            return Err(());
        }
        let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buf = [0u8; 32768];
        loop {
            let n = file.read(&mut buf).map_err(|_| ())?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        let digest: String = hash
            .finish()
            .as_ref()
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        if !digest.eq_ignore_ascii_case(expected) {
            return Err(());
        }
        // System PowerShell is selected without PATH lookup. No policy bypass is used.
        let mut system = [0u16; 32768];
        let n = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
        if n == 0 || n >= system.len() {
            return Err(());
        }
        let system = std::path::PathBuf::from(std::ffi::OsString::from_wide(&system[..n]));
        let root = system.parent().ok_or(())?;
        let script = r#"$ErrorActionPreference='Stop'; $p=$env:KVP_BROKER_IMAGE
if((Get-AuthenticodeSignature -LiteralPath $p).Status -ne 'Valid'){throw 'signature'}
$trusted=@('S-1-5-18','S-1-5-32-544'); $installer='S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$f=Get-Item -LiteralPath $p; $items=@($f); $d=$f.Directory; while($d){$items+=@($d);$d=$d.Parent}
for($i=0;$i -lt $items.Count;$i++){ $x=$items[$i]; if(($x.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse'}
$a=Get-Acl -LiteralPath $x.FullName; $owner=([Security.Principal.NTAccount]$a.Owner).Translate([Security.Principal.SecurityIdentifier]).Value
if($owner -notin $trusted -and -not ($i -gt 1 -and $owner -eq $installer)){throw 'owner'}
$raw=[Security.AccessControl.RawSecurityDescriptor]::new($a.GetSecurityDescriptorBinaryForm(),0); if($null -eq $raw.DiscretionaryAcl){throw 'dacl'}
$mask=if($i -gt 1){[Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}else{[Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership}
foreach($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($r.AccessControlType -eq 'Allow' -and ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and ($r.FileSystemRights -band $mask) -ne 0 -and $r.IdentityReference.Value -notin $trusted -and -not ($i -gt 1 -and $r.IdentityReference.Value -eq $installer)){throw 'acl'}}}"#;
        let status = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
            .env_clear()
            .env("SystemRoot", root)
            .env("WINDIR", root)
            .env("KVP_BROKER_IMAGE", executable)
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
            .status()
            .map_err(|_| ())?;
        if !status.success() {
            return Err(());
        }
        Ok(Guard {
            _process: process,
            _image: file,
            _parents: parents,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    #[ignore = "requires the local DirectoryBrokerBudget.Tests assembly"]
    fn rust_grant_pipe_body_is_accepted_by_the_dotnet_broker() {
        use std::{io::Write, path::PathBuf, process::{Command, Stdio}};
        let here = std::env::current_dir().unwrap();
        let root = here.ancestors().find(|path| path.join("AGENTS.md").is_file()).unwrap();
        let fixture = root.join(".codex").join("frank-ad-verify");
        let assembly = PathBuf::from(std::env::var_os("KVP_GRANT_BODY_VERIFY_DLL").unwrap());
        let checked_root = root.canonicalize().unwrap();
        assert!(fixture.canonicalize().unwrap().starts_with(&checked_root)
            && assembly.canonicalize().unwrap().starts_with(&checked_root));
        assert_eq!(assembly.file_name().unwrap(), "Kermaria.ControlApi.IntegrationTests.dll");
        let synthetic_token = "A".repeat(64);
        let request = crate::password_network_grant::Request::wire_fixture();
        let body = encode_password_grant_request(&synthetic_token, &request).unwrap();
        let mut child = Command::new("dotnet").arg(assembly)
            .arg("--rust-grant-wire-fixture").arg(fixture)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        {
            let mut input = child.stdin.take().unwrap();
            input.write_all(&body.0).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        let diagnostic = String::from_utf8_lossy(&output.stderr);
        let stage = diagnostic.lines().find_map(|line| line.split("Rust fixture refused at stage ").nth(1))
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
            .unwrap_or("fixture_process_failed");
        assert!(output.status.success(), "the .NET broker rejected the production Rust wire body: {stage}");
        assert!(String::from_utf8(output.stdout).unwrap().contains("PASS Rust grant body"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn password_grant_pipe_separates_verification_delay_and_wire_deadline() {
        use ring::rand::{SecureRandom, SystemRandom};
        use std::time::Duration;
        use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::windows::named_pipe::{ClientOptions, ServerOptions}};

        let mut nonce = [0; 8];
        SystemRandom::new().fill(&mut nonce).unwrap();
        let name = format!(r"\\.\pipe\kvp-grant-fixture-{}-{:x}", std::process::id(), u64::from_ne_bytes(nonce));
        let mut server = ServerOptions::new().first_pipe_instance(true).create(&name).unwrap();
        let reply = tokio::spawn(async move {
            server.connect().await.unwrap();
            let header = server.read_u32().await.unwrap();
            assert_eq!(header, PASSWORD_GRANT_FLAG | 7);
            let mut input = [0; 7];
            server.read_exact(&mut input).await.unwrap();
            assert_eq!(&input, b"fixture");
            server.write_u32(5).await.unwrap();
            server.write_all(b"grant").await.unwrap();
            server.flush().await.unwrap();
        });

        // The seam delays a local fixture peer before handing its pipe to the
        // exchange. Production still calls open_access_channel to authenticate.
        let after_verification = || async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            ClientOptions::new().open(&name).map_err(|_| ())
        };
        let former = tokio::time::timeout(Duration::from_millis(40), async {
            let mut pipe = after_verification().await.map_err(|_| "fixture_open_failed")?;
            exchange_password_grant(&mut pipe, b"fixture", Duration::from_secs(2)).await
        }).await;
        assert!(former.is_err(), "the combined budget must expire before the exchange");
        let mut pipe = open_verified_grant_pipe(after_verification(), Duration::from_secs(2)).await.unwrap();
        assert_eq!(exchange_password_grant(&mut pipe, b"fixture", Duration::from_secs(2)).await.unwrap(), b"grant");
        tokio::time::timeout(Duration::from_secs(2), reply).await.unwrap().unwrap();

        let (mut client, mut broker) = tokio::io::duplex(64);
        let refusal = tokio::spawn(async move {
            assert_eq!(broker.read_u32().await.unwrap(), PASSWORD_GRANT_FLAG | 7);
            let mut data = [0; 7];
            broker.read_exact(&mut data).await.unwrap();
            broker.write_u32(0).await.unwrap();
        });
        assert_eq!(exchange_password_grant(&mut client, b"fixture", Duration::from_secs(2)).await, Err("broker_refused"));
        refusal.await.unwrap();
        let (mut client, _silent) = tokio::io::duplex(64);
        assert_eq!(exchange_password_grant(&mut client, b"fixture", Duration::from_millis(40)).await, Err("exchange_timeout"));
    }

    fn check(hub: &str, subject: &str, layer: u8) -> LocalAccessCheck {
        LocalAccessCheck { hub_id: hub.into(), subject_id: subject.into(), layer, required_group_sid: None, session_epoch: None }
    }

    #[test]
    fn local_session_epoch_is_required_and_sent_to_the_authority() {
        let subject = "local:abcdef0123456789abcdef0123456789";
        let mut login = response(subject);
        login.session_epoch = None;
        assert!(validate_response("org", r"local\alice", login).is_err());
        let mut login = response(subject);
        login.session_epoch = Some("invalid".into());
        assert!(validate_response("org", r"local\alice", login).is_err());
        let mut entry = check("hub", subject, 2);
        entry.session_epoch = Some("a".repeat(32));
        let request = access_request("token", "org", &[entry]).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&request.0).unwrap();
        assert_eq!(json["checks"][0]["sessionEpoch"], "a".repeat(32));
    }
    #[test]
    fn access_request_format_scope_and_bounds() {
        let checks = [check("hub", "local:subject", 2), check("other", "local:other", 3)];
        let body = access_request("token", "org", &checks).unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body.0).unwrap(), serde_json::json!({
            "token": "token", "organizationId": "org", "checks": [
                {"hubId": "hub", "subjectId": "local:subject", "layer": 2},
                {"hubId": "other", "subjectId": "local:other", "layer": 3}
            ]
        }));
        assert_eq!((ACCESS_FLAG | body.0.len() as u32).to_be_bytes()[0] & 0x80, 0x80);
        assert!(access_request("token", "", &checks).is_err());
        assert!(access_request("token", "org", &[]).is_err());
        assert!(access_request("token", "org", &[check("", "subject", 2)]).is_err());
        assert!(access_request("token", "org", &[check("hub", "", 2)]).is_err());
        assert!(access_request("token", "org", &[check("hub", "subject", 4)]).is_err());
        let max: Vec<_> = (0..256).map(|_| check("hub", "subject", 2)).collect();
        assert!(access_request("token", "org", &max).is_ok());
        let too_many: Vec<_> = (0..257).map(|_| check("hub", "subject", 2)).collect();
        assert!(access_request("token", "org", &too_many).is_err());
        let baseline = access_request("token", "org", &[check("hub", "subject", 2)]).unwrap().0.len();
        let exact = "x".repeat(ACCESS_MAX_REQUEST - baseline + 3);
        assert_eq!(access_request("token", "org", &[check(&exact, "subject", 2)]).unwrap().0.len(), ACCESS_MAX_REQUEST);
        assert!(access_request("token", "org", &[check(&(exact + "x"), "subject", 2)]).is_err());
    }

    #[test]
    fn full_mixed_session_set_is_split_into_ordered_bounded_frames() {
        let long_group = format!("S-1-5{}", "-4294967295".repeat(14));
        let checks: Vec<_> = (0..256).map(|index| {
            let hub = format!("{}-{index}", "hub".repeat(18));
            if index % 2 == 0 {
                let mut local = check(&hub, &format!("local:{:032x}", index + 1), 2);
                local.session_epoch = Some(format!("{:032x}", index + 2));
                local
            } else {
                let mut ad = check(&hub, &format!("{long_group}-{index}"), 3);
                ad.required_group_sid = Some(long_group.clone());
                ad
            }
        }).collect();
        assert!(access_request("token", "org", &checks).is_err());
        let frames = access_requests("token", "org", &checks).unwrap();
        assert!(frames.len() > 1);
        assert_eq!(frames.iter().map(|(_, count)| count).sum::<usize>(), checks.len());
        let sent: Vec<_> = frames.iter().flat_map(|(body, count)| {
            assert!(body.0.len() <= ACCESS_MAX_REQUEST);
            let request: serde_json::Value = serde_json::from_slice(&body.0).unwrap();
            let checks = request["checks"].as_array().unwrap();
            assert_eq!(checks.len(), *count);
            checks.iter().map(|item| item["hubId"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
        }).collect();
        assert_eq!(sent, checks.iter().map(|check| check.hub_id.clone()).collect::<Vec<_>>());
    }

    #[test]
    fn ad_group_request_is_exact_and_never_sent_for_local_identity() {
        let mut ad = check("hub", "S-1-5-21-1-2-3-1001", 2);
        ad.required_group_sid = Some("S-1-5-21-1-2-3-1234".into());
        let body = access_request("token", "org", &[ad]).unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body.0).unwrap(), serde_json::json!({
            "token":"token","organizationId":"org","checks":[{"hubId":"hub",
                "subjectId":"S-1-5-21-1-2-3-1001","layer":2,"requiredGroupSid":"S-1-5-21-1-2-3-1234"}]}));
        let mut local = check("hub", "local:0123456789abcdef0123456789abcdef", 2);
        local.required_group_sid = Some("S-1-5-21-1-2-3-1234".into());
        assert!(access_request("token", "org", &[local]).is_err());
        let mut invalid = check("hub", "S-1-5-21-1-2-3-1001", 2);
        invalid.required_group_sid = Some("S-1-5-021-1".into());
        assert!(access_request("token", "org", &[invalid]).is_err());
    }

    #[test]
    fn access_response_is_strict_and_fail_closed() {
        assert_eq!(access_response(br#"{"available":true,"allowed":[true,false]}"#, 2).unwrap(), vec![true, false]);
        for data in [
            &br#"{"available":false,"allowed":[true]}"#[..],
            &br#"{"available":true,"allowed":[]}"#[..],
            &br#"{"available":true,"allowed":[true],"extra":0}"#[..],
            &br#"{"available":true,"available":true,"allowed":[true]}"#[..],
            &br#"{"available":true,"allowed":[true],"allowed":[true]}"#[..],
            &br#"{"available":true}"#[..],
            &br#"{"available":true,"allowed":[1]}"#[..],
            &b""[..],
        ] { assert!(access_response(data, 1).is_err()); }
        assert!(access_response(&vec![b' '; 4097], 1).is_err());
    }

    fn response(id: &str) -> Response {
        Response { authenticated: true, principal: Some("principal".into()), subject_id: Some(id.into()), session_epoch: id.starts_with("local:").then(|| "a".repeat(32)) }
    }
    #[test]
    fn local_and_ad_requests_include_validated_hub_scope() {
        let local = request_body("token", "org", "hub", 3, r"local\alice", "password", None).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&local.0).unwrap();
        assert_eq!(parsed, serde_json::json!({"token":"token", "organizationId":"org", "hubId":"hub",
            "layer":3, "username":r"local\alice", "password":"password"}));
        let ad = request_body("token", "org", "hub", 2, "alice", "password", None).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&ad.0).unwrap();
        assert_eq!(parsed, serde_json::json!({"token":"token", "organizationId":"org", "hubId":"hub", "username":"alice", "password":"password"}));
        assert!(request_body("token", "org", "hub", 4, r"local\alice", "password", None).is_err());
        assert!(request_body("token", "org", "hub", 4, "alice", "password", None).is_err());
        let oversized_hub = "a".repeat(65);
        for username in [r"local\alice", "alice"] {
            for hub in ["", "invalid hub", "invalid/hub", "invalid.hub", "hub\0other", "é", oversized_hub.as_str()] {
                assert!(request_body("token", "org", hub, 2, username, "password", None).is_err());
            }
            assert!(request_body("token", "org", &"a".repeat(64), 2, username, "password", None).is_ok());
            assert!(request_body("token", "org", "hub", 0, username, "password", None).is_err());
            assert!(request_body("token", "org", "hub", 2, username, &"x".repeat(8192), None).is_err());
        }
        assert!(request_body("token", "org", "hub", 2, r"local\", "password", None).is_err());
        let digest = "a".repeat(64);
        let combined = request_body("token", "org", "hub", 2, r"local\alice", "password", Some(&digest)).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&combined.0).unwrap();
        assert_eq!(value["clientCertificateSha256"].as_str(), Some(digest.as_str()));
        assert!(request_body("token", "org", "hub", 2, r"local\alice", "password", Some("invalid")).is_err());
        // AD has always ignored an optional TLS client-certificate digest;
        // do not accidentally turn it into a local combined-auth request.
        let ad_with_certificate = request_body("token", "org", "hub", 2, "alice", "password", Some("invalid")).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&ad_with_certificate.0).unwrap();
        assert_eq!(value["hubId"], "hub");
        assert!(value.get("clientCertificateSha256").is_none());
        assert!(value.get("layer").is_none());
    }
    #[test]
    fn authentication_namespace_is_selected_only_by_explicit_prefix() {
        let local = "local:0123456789abcdef0123456789abcdef";
        let sid = "S-1-5-21-1-2-3-1001";
        assert!(validate_response("org", r"local\alice", response(local)).is_ok());
        assert!(validate_response("org", r"local\alice", response(sid)).is_err());
        for name in ["alice", r"DOMAIN\alice", r"LOCAL\alice"] {
            assert!(validate_response("org", name, response(local)).is_err());
            assert!(validate_response("org", name, response(sid)).is_ok());
        }
        assert!(validate_response("org", r"local\", response(local)).is_err());
        assert!(validate_response("org", r"local\", response(sid)).is_err());
        assert!(validate_response("org", r"local\alice", Response { authenticated: false, ..response(local) }).is_err());
        assert!(validate_response("org", r"local\alice", Response { principal: Some("".into()), ..response(local) }).is_err());
    }
}
