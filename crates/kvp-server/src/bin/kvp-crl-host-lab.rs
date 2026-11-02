//! Serveur HTTP CRL autonome, LAB_ONLY. Aucun répertoire n'est exposé.
use axum::{
    body::Body,
    extract::State,
    http::{header, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    Router,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{net::TcpListener, sync::watch};

const MAX_CRL: u64 = 1_048_576;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    mode: String,
    urls: Vec<String>,
}
#[derive(Clone)]
struct App {
    bytes: Arc<Vec<u8>>,
    path: Arc<String>,
    address: IpAddr,
}

fn plain(path: &Path, directory: bool) -> Result<fs::Metadata, Box<dyn std::error::Error>> {
    let m = fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() || (directory && !m.is_dir()) || (!directory && !m.is_file()) {
        return Err("objet public invalide".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err("point de réanalyse refusé".into());
        }
    }
    Ok(m)
}
fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if plain(path, false)?.len() > max {
        return Err("fichier public trop grand".into());
    }
    let mut data = Vec::new();
    fs::File::open(path)?.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err("fichier public trop grand".into());
    }
    Ok(data)
}
fn parse_url(
    url: &str,
    allowed: &[Ipv4Addr],
) -> Result<(SocketAddr, String), Box<dyn std::error::Error>> {
    let rest = url.strip_prefix("http://").ok_or("URL HTTP requise")?;
    let (endpoint, path) = rest.split_once('/').ok_or("chemin absent")?;
    let addr: SocketAddr = endpoint.parse()?;
    if !matches!(addr.ip(), IpAddr::V4(v) if allowed.contains(&v))
        || addr.port() == 0
        || endpoint != addr.to_string()
    {
        return Err("adresse LAB_ONLY refusée".into());
    }
    let hex = path
        .strip_prefix("kvp-p10-")
        .and_then(|s| s.strip_suffix(".crl"))
        .ok_or("chemin CRL invalide")?;
    if hex.len() != 32
        || !hex
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("chemin CRL invalide".into());
    }
    Ok((addr, format!("/{path}")))
}
fn prepare(
    dir: &Path,
    expected: &str,
    loopback: bool,
) -> Result<(Vec<u8>, String, Vec<SocketAddr>, String), Box<dyn std::error::Error>> {
    plain(dir, true)?;
    let mut names = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    if names != ["ca.crl", "crl-endpoints.json"].map(std::ffi::OsString::from) {
        return Err("répertoire public dédié requis".into());
    }
    let bytes = read_limited(&dir.join("ca.crl"), MAX_CRL)?;
    if bytes.is_empty() || expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("CRL ou empreinte invalide".into());
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    let actual: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err("empreinte CRL différente".into());
    }
    let manifest: Manifest =
        serde_json::from_slice(&read_limited(&dir.join("crl-endpoints.json"), 4096)?)?;
    if manifest.mode != "LAB_ONLY" || manifest.urls.len() != 2 {
        return Err("manifeste CRL invalide".into());
    }
    let allowed = if loopback {
        [Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(127, 0, 0, 2)]
    } else {
        [Ipv4Addr::new(198, 18, 10, 1), Ipv4Addr::new(198, 18, 20, 1)]
    };
    let (a, path) = parse_url(&manifest.urls[0], &allowed)?;
    let (b, path2) = parse_url(&manifest.urls[1], &allowed)?;
    if a.ip() == b.ip() || a.port() != b.port() || path != path2 {
        return Err("écoutes CRL incohérentes".into());
    }
    Ok((bytes, path, vec![a, b], actual))
}
async fn handle(State(state): State<App>, method: Method, uri: Uri) -> Response {
    if method != Method::GET
        || uri.path_and_query().map(|p| p.as_str()) != Some(state.path.as_str())
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    println!(
        "{{\"event\":\"crl_served\",\"local\":\"{}\"}}",
        state.address
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/pkix-crl"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(state.bytes.as_ref().clone()),
    )
        .into_response()
}
fn args() -> Result<(PathBuf, String, bool, bool), Box<dyn std::error::Error>> {
    let mut values = BTreeMap::new();
    let mut loopback = false;
    let mut eof = false;
    let mut input = std::env::args().skip(1);
    while let Some(key) = input.next() {
        match key.as_str() {
            "--loopback-test" if !loopback => loopback = true,
            "--stop-on-stdin-eof" if !eof => eof = true,
            "--lab-only" | "--public-dir" | "--sha256" | "--provisioning-authorization" => {
                let value = input.next().ok_or("valeur manquante")?;
                if values.insert(key, value).is_some() {
                    return Err("argument répété".into());
                }
            }
            _ => return Err("argument inconnu ou répété".into()),
        }
    }
    if values.get("--lab-only").map(String::as_str) != Some("LAB_ONLY") {
        return Err("LAB_ONLY requis".into());
    }
    if !loopback
        && !values.get("--provisioning-authorization").is_some_and(|s| {
            !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
        })
    {
        return Err("autorisation de provisionnement requise".into());
    }
    Ok((
        PathBuf::from(
            values
                .get("--public-dir")
                .ok_or("répertoire public requis")?,
        ),
        values.get("--sha256").ok_or("empreinte requise")?.clone(),
        loopback,
        eof,
    ))
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (dir, expected, loopback, eof) = args()?;
    let (bytes, path, addresses, digest) = prepare(&dir, &expected, loopback)?;
    // Bind both before reporting readiness or spawning any serving task.
    let a = TcpListener::bind(addresses[0]).await?;
    let b = TcpListener::bind(addresses[1]).await?;
    let (shutdown, mut rx) = watch::channel(false);
    if eof {
        let stop = shutdown.clone();
        std::thread::spawn(move || {
            let mut input = io::stdin().lock();
            let mut buf = [0u8; 1024];
            while let Ok(n) = input.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
            let _ = stop.send(true);
        });
    }
    let data = Arc::new(bytes);
    let path = Arc::new(path);
    let serve = |listener: TcpListener, addr: SocketAddr, mut rx: watch::Receiver<bool>| {
        let app = Router::new().fallback(handle).with_state(App {
            bytes: data.clone(),
            path: path.clone(),
            address: addr.ip(),
        });
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
        })
    };
    let mut one = serve(a, addresses[0], shutdown.subscribe());
    let mut two = serve(b, addresses[1], shutdown.subscribe());
    println!(
        "{}",
        serde_json::json!({"event":"ready", "mode":"LAB_ONLY", "sha256":digest, "listeners":addresses.iter().map(ToString::to_string).collect::<Vec<_>>(), "path":path.as_str()})
    );
    let mut one_done = false;
    let mut two_done = false;
    let mut unexpected = false;
    tokio::select! {
        result = tokio::signal::ctrl_c() => { result?; },
        _ = async { while !*rx.borrow() { if rx.changed().await.is_err() { break; } } } => {},
        result = &mut one => { one_done = true; result??; unexpected = !*shutdown.borrow(); },
        result = &mut two => { two_done = true; result??; unexpected = !*shutdown.borrow(); },
    }
    let _ = shutdown.send(true);
    match tokio::time::timeout(std::time::Duration::from_secs(5), async {
        if !one_done {
            (&mut one).await??;
        }
        if !two_done {
            (&mut two).await??;
        }
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await
    {
        Ok(result) => result?,
        Err(_) => {
            one.abort();
            two.abort();
            return Err("délai de fermeture HTTP dépassé".into());
        }
    }
    if unexpected {
        return Err("écoute arrêtée avant demande".into());
    }
    println!("{{\"event\":\"stopped\",\"listeners_closed\":2}}");
    Ok(())
}
