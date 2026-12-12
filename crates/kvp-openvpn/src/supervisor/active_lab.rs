//! Contrôleur positif de banc seulement. Aucune autorité/admission produit.
//! L'ancre est fournie hors document signé par le laboratoire de confiance.
use super::{lifecycle::ManagedBackend, wait_for_hold, LabConfig};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::{digest, signature};
use serde::Deserialize;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Only exact external builds used by the isolated active lab are accepted.
fn image_version(sha256: &str) -> io::Result<&'static str> {
    match sha256 {
        "41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b" => Ok("OpenVPN 2.7.8 "),
        "06d101129eec1816fe2f79910c292a33da2779e06e073dbc4de295ad6dc93ff6" => Ok("OpenVPN 2.7.0 "),
        _ => Err(denied()),
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "LAB_ONLY authority refused",
    )
}

fn expired() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "LAB_ONLY signed lease expired")
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| denied())?
        .as_secs())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn file_bytes(file: &File, limit: usize) -> io::Result<Vec<u8>> {
    let len = usize::try_from(file.metadata()?.len()).map_err(|_| denied())?;
    if len > limit {
        return Err(denied());
    }
    let mut bytes = vec![0; len];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

/// Lecture privée bornée sans suivre de lien final, FIFO refusée sans blocage.
pub fn private_bytes(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o4000)
        .open(path)?;
    let meta = file.metadata()?;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { geteuid() } {
        return Err(denied());
    }
    file_bytes(&file, limit)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    scope: String,
    organization: String,
    principal: String,
    permission: String,
    role: u8,
    netns_device: u64,
    netns_inode: u64,
    issued: u64,
    expires: u64,
    nonce: String,
    config_sha256: String,
    own_cert_sha256: String,
    peer_cert_sha256: String,
    route: String,
    dns: Vec<String>,
}

fn validate_grant(grant: &Grant, time: u64) -> io::Result<()> {
    if grant.scope != "KVP_OPENVPN_ACTIVE_LAB_V1"
        || grant.organization != "LAB_ONLY"
        || !(1..=2).contains(&grant.role)
        || grant.principal != format!("LAB_ONLY-peer-{}", grant.role)
        || grant.permission != "isolated-p2p-only"
        || grant.issued > time
        || grant.expires <= time
        || grant
            .expires
            .checked_sub(grant.issued)
            .is_none_or(|ttl| ttl == 0 || ttl > 60)
        || grant.route != format!("10.254.0.{}/32", 3 - grant.role)
        || !grant.dns.is_empty()
        || [
            &grant.nonce,
            &grant.config_sha256,
            &grant.own_cert_sha256,
            &grant.peer_cert_sha256,
        ]
        .iter()
        .any(|s| {
            s.len() != 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        || grant.own_cert_sha256 == grant.peer_cert_sha256
    {
        return Err(denied());
    }
    Ok(())
}

fn pem<'a>(text: &'a str, tag: &str) -> io::Result<(&'a str, Vec<u8>)> {
    let begin = format!("-----BEGIN {tag}-----\n");
    let end = format!("-----END {tag}-----\n");
    let start = text.find(&begin).ok_or_else(denied)?;
    let stop = start + text[start..].find(&end).ok_or_else(denied)? + end.len();
    let block = &text[start..stop];
    let body = &block[begin.len()..block.len() - end.len()];
    if block.len() > 4096 || body.lines().any(|l| l.is_empty() || l.len() > 64) {
        return Err(denied());
    }
    let der = STANDARD
        .decode(body.replace('\n', ""))
        .map_err(|_| denied())?;
    if der.is_empty() {
        return Err(denied());
    }
    Ok((block, der))
}

fn validate_config(bytes: &[u8], grant: &Grant) -> io::Result<()> {
    if hash(bytes) != grant.config_sha256 {
        return Err(denied());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| denied())?;
    let (cert, der) = pem(text, "CERTIFICATE")?;
    let (key, _) = pem(text, "PRIVATE KEY")?;
    if hash(&der) != grant.own_cert_sha256 {
        return Err(denied());
    }
    let own = grant.role;
    let other = 3 - own;
    let role = if own == 1 {
        "tls-server\ndh none"
    } else {
        "tls-client"
    };
    let eku = if own == 1 { "client" } else { "server" };
    let pin = grant
        .peer_cert_sha256
        .as_bytes()
        .chunks_exact(2)
        .map(|b| std::str::from_utf8(b).unwrap())
        .collect::<Vec<_>>()
        .join(":");
    let expected = format!(
        "dev kvptun\ndev-type tun\ntopology p2p\nproto udp4\n\
         local 192.0.2.{own}\nlport 21194\nremote 192.0.2.{other} 21194\n\
         {role}\nifconfig 10.253.0.{own} 10.253.0.{other}\n\
         route 10.254.0.{other} 255.255.255.255\nroute-noexec\n\
         <cert>\n{cert}</cert>\n<key>\n{key}</key>\n\
         peer-fingerprint {pin}\nremote-cert-tls {eku}\n\
         tls-version-min 1.3\ntls-version-max 1.3\nverify-client-cert require\n\
         data-ciphers AES-256-GCM\nallow-compression no\nscript-security 1\n\
         reneg-sec 0\nverb 3\nmute 0\nmanagement-log-cache 100\n"
    );
    if text != expected {
        return Err(denied());
    }
    // OpenSSL vérifie le décodage, la durée restante et le couple clé/feuille.
    // EKU, chaîne/signature TLS et possession distante sont contrôlés par OpenVPN.
    command(
        "/usr/bin/openssl",
        &["x509", "-checkend", "60", "-noout"],
        Some(cert.as_bytes()),
    )?;
    let public = command(
        "/usr/bin/openssl",
        &["x509", "-pubkey", "-noout"],
        Some(cert.as_bytes()),
    )?;
    let public = command(
        "/usr/bin/openssl",
        &["pkey", "-pubin", "-outform", "DER"],
        Some(&public),
    )?;
    let from_key = command(
        "/usr/bin/openssl",
        &["pkey", "-pubout", "-outform", "DER"],
        Some(key.as_bytes()),
    )?;
    if public != from_key {
        return Err(denied());
    }
    Ok(())
}

/// Commandes fixes, sans shell ; sortie privée bornée et enfant toujours récolté.
fn command(program: &str, args: &[&str], input: Option<&[u8]>) -> io::Result<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        if let Some(bytes) = input {
            child.stdin.take().ok_or_else(denied)?.write_all(bytes)?;
        }
        let end = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= end {
                return Err(denied());
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        if !status.success() {
            return Err(denied());
        }
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .ok_or_else(denied)?
            .take(65537)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 65536 {
            return Err(denied());
        }
        Ok(bytes)
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    child.wait()?;
    result
}

fn ip(args: &[&str]) -> io::Result<Value> {
    serde_json::from_slice(&command("/usr/sbin/ip", args, None)?).map_err(|_| denied())
}

fn isolated_transport(own: u8) -> io::Result<()> {
    let links = ip(&["-d", "-j", "link", "show"])?;
    let links = links.as_array().ok_or_else(denied)?;
    if links.len() != 2
        || !links.iter().any(|l| l["ifname"] == "lo")
        || !links
            .iter()
            .any(|l| l["ifname"] == "wire" && l["linkinfo"]["info_kind"] == "veth")
    {
        return Err(denied());
    }
    let routes = ip(&["-j", "-4", "route", "show", "table", "main"])?;
    let rows = routes.as_array().ok_or_else(denied)?;
    if rows.len() != 1
        || rows[0]["dst"] != "192.0.2.0/30"
        || rows[0]["dev"] != "wire"
        || rows[0].get("gateway").is_some()
        || rows[0].get("multipath").is_some()
    {
        return Err(denied());
    }
    for family in ["-4", "-6"] {
        if !ip(&["-j", family, "route", "show", "table", "all", "default"])?
            .as_array()
            .ok_or_else(denied)?
            .is_empty()
        {
            return Err(denied());
        }
    }
    let addresses = ip(&["-j", "address", "show"])?;
    let mut actual = Vec::new();
    for link in addresses.as_array().ok_or_else(denied)? {
        for address in link["addr_info"].as_array().ok_or_else(denied)? {
            if address["family"] == "inet" {
                actual.push((
                    link["ifname"].as_str().ok_or_else(denied)?.to_owned(),
                    address["local"].as_str().ok_or_else(denied)?.to_owned(),
                    address["prefixlen"].as_u64().ok_or_else(denied)?,
                ));
            } else if address["scope"] != "host" && address["scope"] != "link" {
                return Err(denied());
            }
        }
    }
    actual.sort();
    let expected = vec![
        ("lo".into(), format!("10.254.0.{own}"), 32),
        ("lo".into(), "127.0.0.1".into(), 8),
        ("wire".into(), format!("192.0.2.{own}"), 30),
    ];
    if actual != expected {
        return Err(denied());
    }
    Ok(())
}

/// Session active du banc. Chaque erreur consomme et arrête le backend.
/// Le binaire de banc appelle poll en continu et impose aussi sa propre échéance.
pub struct LabTunnel {
    backend: Option<ManagedBackend>,
    expires: u64,
    deadline: Instant,
    tls13_observed: bool,
}

impl LabTunnel {
    pub fn launch(
        config: &LabConfig<'_>,
        document: &[u8],
        sig: &[u8],
        anchor: &[u8],
    ) -> io::Result<Self> {
        if std::env::var("KVP_OPENVPN_RUST_ACTIVE").as_deref() != Ok("LAB_ONLY")
            || document.len() > 4096
            || anchor.len() != 32
            || sig.len() != 64
        {
            return Err(denied());
        }
        let grant = authenticate(document, sig, anchor, now()?)?;
        let remaining = (UNIX_EPOCH + Duration::from_secs(grant.expires))
            .duration_since(SystemTime::now())
            .map_err(|_| denied())?;
        let deadline = Instant::now() + remaining;
        let mut expected_version = None;
        let mut backend =
            ManagedBackend::launch_checked(config, &mut |_| {}, false, |image, sealed, ns| {
                expected_version =
                    Some(image_version(&hash(&file_bytes(image, 32 * 1024 * 1024)?))?);
                let meta = ns.metadata()?;
                if meta.dev() != grant.netns_device
                    || meta.ino() != grant.netns_inode
                    || meta.ino() == fs::metadata("/proc/1/ns/net")?.ino()
                {
                    return Err(denied());
                }
                validate_config(&file_bytes(sealed, 65536)?, &grant)?;
                isolated_transport(grant.role)?;
                validate_grant(&grant, now()?)?;
                // Marqueur à usage unique, conservé jusqu'au nettoyage du banc.
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(config.socket_parent.join(format!("used-{}", grant.nonce)))?;
                Ok(())
            })?;
        backend.bound_deadline(deadline);
        let result = (|| {
            wait_for_hold(&mut backend)?;
            backend.verify_no_datapath()?;
            let version = crate::version_probe::query(&mut backend.input, &mut backend.output)?;
            if !version
                .description
                .starts_with(expected_version.ok_or_else(denied)?)
            {
                return Err(denied());
            }
            validate_grant(&grant, now()?)?;
            backend.verify_identity()?;
            backend.output.write_all(b"hold release\n")?;
            backend.output.flush()?;
            if line(&mut backend)? != "SUCCESS: hold release succeeded" {
                return Err(denied());
            }
            Ok(())
        })();
        if let Err(error) = result {
            backend.stop()?;
            return Err(error);
        }
        Ok(Self {
            backend: Some(backend),
            expires: grant.expires,
            deadline,
            tls13_observed: false,
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.backend.as_ref().map(ManagedBackend::pid)
    }

    pub fn poll(&mut self) -> io::Result<bool> {
        let mut backend = self.backend.take().ok_or_else(denied)?;
        let result = (|| {
            if now()? >= self.expires || Instant::now() >= self.deadline {
                return Err(expired());
            }
            backend.verify_identity()?;
            backend.output.write_all(b"log 100\n")?;
            backend.output.flush()?;
            let mut tls = false;
            let mut ended = false;
            let mut rejected_pin = false;
            let mut failed = false;
            for _ in 0..128 {
                let line = line(&mut backend)?;
                if line == "END" {
                    ended = true;
                    break;
                }
                rejected_pin |= line.contains("certificate hash verification failed.");
                // On collecte jusqu'à END pour conserver le diagnostic précis
                // de rejet, même si un redémarrage en HOLD est déjà annoncé.
                failed |= line.starts_with('>')
                    || line.contains("TLS Error")
                    || line.contains("VERIFY ERROR");
                tls |= line.contains("Control Channel: TLSv1.3");
            }
            if !ended {
                return Err(denied());
            }
            if rejected_pin {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LAB_ONLY peer pin rejected",
                ));
            }
            if failed {
                return Err(denied());
            }
            let state = crate::state_probe::query(&mut backend.input, &mut backend.output)?;
            if matches!(
                state.state,
                crate::state_probe::BackendState::Reconnecting
                    | crate::state_probe::BackendState::Exiting
            ) {
                return Err(denied());
            }
            backend.verify_identity()?;
            // Le cache circulaire peut évincer la ligne de handshake. La preuve
            // reste attachée à cette session détenue, sans reconnexion permise.
            self.tls13_observed |= tls;
            Ok(state.state == crate::state_probe::BackendState::Connected && self.tls13_observed)
        })();
        match result {
            Ok(value) => {
                self.backend = Some(backend);
                Ok(value)
            }
            Err(error) => {
                backend.stop()?;
                if now()? >= self.expires || Instant::now() >= self.deadline {
                    Err(expired())
                } else {
                    Err(error)
                }
            }
        }
    }

    pub fn stop(mut self) -> io::Result<()> {
        if let Some(mut backend) = self.backend.take() {
            backend.stop()?;
        }
        Ok(())
    }
}

fn authenticate(document: &[u8], sig: &[u8], anchor: &[u8], time: u64) -> io::Result<Grant> {
    if document.len() > 4096 || sig.len() != 64 || anchor.len() != 32 {
        return Err(denied());
    }
    signature::UnparsedPublicKey::new(&signature::ED25519, anchor)
        .verify(document, sig)
        .map_err(|_| denied())?;
    let grant: Grant = serde_json::from_slice(document).map_err(|_| denied())?;
    validate_grant(&grant, time)?;
    Ok(grant)
}

fn line(backend: &mut ManagedBackend) -> io::Result<String> {
    let mut bytes = Vec::new();
    let n = Read::take(&mut backend.input, 4097).read_until(b'\n', &mut bytes)?;
    if n == 0 || n > 4096 || bytes.pop() != Some(b'\n') {
        return Err(denied());
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(denied());
    }
    String::from_utf8(bytes).map_err(|_| denied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{
        rand::SystemRandom,
        signature::{Ed25519KeyPair, KeyPair},
    };

    fn fixture() -> Value {
        serde_json::json!({"scope":"KVP_OPENVPN_ACTIVE_LAB_V1", "organization":"LAB_ONLY",
            "principal":"LAB_ONLY-peer-1", "permission":"isolated-p2p-only", "role":1,
            "netns_device":4, "netns_inode":1234, "issued":1000, "expires":1055,
            "nonce":"aa".repeat(32), "config_sha256":"bb".repeat(32),
            "own_cert_sha256":"cc".repeat(32), "peer_cert_sha256":"dd".repeat(32),
            "route":"10.254.0.2/32", "dns":[]})
    }

    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap()
    }

    #[test]
    fn signature_is_required_on_exact_bytes_under_independent_anchor() {
        let issuer = pair();
        let document = serde_json::to_vec(&fixture()).unwrap();
        let sig = issuer.sign(&document);
        assert!(authenticate(&document, sig.as_ref(), issuer.public_key().as_ref(), 1001).is_ok());
        assert!(authenticate(&document, sig.as_ref(), pair().public_key().as_ref(), 1001).is_err());
        let mut changed = document.clone();
        changed.push(b' ');
        assert!(authenticate(&changed, sig.as_ref(), issuer.public_key().as_ref(), 1001).is_err());
        assert!(authenticate(&document, &[], issuer.public_key().as_ref(), 1001).is_err());
    }

    #[test]
    fn signed_but_out_of_scope_grants_are_denied() {
        let issuer = pair();
        for (name, value) in [
            ("scope", Value::from("KERMARIA_PRODUCT")),
            ("organization", Value::from("other-org")),
            ("principal", Value::from("LAB_ONLY-peer-2")),
            ("permission", Value::from("allow-all")),
            ("role", Value::from(0)),
            ("role", Value::from(3)),
            ("issued", Value::from(1002)),
            ("expires", Value::from(1001)),
            ("expires", Value::from(1061)),
            ("route", Value::from("0.0.0.0/0")),
            ("dns", serde_json::json!(["192.0.2.1"])),
            ("nonce", Value::from("../escape")),
            ("peer_cert_sha256", Value::from("cc".repeat(32))),
            ("extra", Value::from(true)),
        ] {
            let mut grant = fixture();
            grant[name] = value;
            let bytes = serde_json::to_vec(&grant).unwrap();
            assert!(
                authenticate(
                    &bytes,
                    issuer.sign(&bytes).as_ref(),
                    issuer.public_key().as_ref(),
                    1001
                )
                .is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn duplicate_signed_fields_and_truncated_pem_fail_closed() {
        let issuer = pair();
        let mut text = serde_json::to_string(&fixture()).unwrap();
        text.insert_str(1, "\"role\":1,");
        assert!(authenticate(
            text.as_bytes(),
            issuer.sign(text.as_bytes()).as_ref(),
            issuer.public_key().as_ref(),
            1001
        )
        .is_err());
        assert!(pem("-----BEGIN CERTIFICATE-----\nAA==\n", "CERTIFICATE").is_err());
        assert!(pem(
            "-----BEGIN PRIVATE KEY-----\nup /bin/false\n-----END PRIVATE KEY-----\n",
            "PRIVATE KEY"
        )
        .is_err());
    }
}
