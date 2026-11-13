//! Photographie bornée du namespace privé, jamais une autorité de propriété OS.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const QUERIES: &[&[&str]] = &[
    &["-j", "-d", "link", "show"],
    &["-j", "address", "show"],
    &["-j", "-4", "route", "show", "table", "all"],
    &["-j", "-6", "route", "show", "table", "all"],
    &["-j", "-4", "rule", "show"],
    &["-j", "-6", "rule", "show"],
];

fn refused() -> io::Error {
    io::Error::other("baseline réseau privé indisponible ou divergent")
}

// Récolte aussi la sonde si lecture, décodage ou délai échouent.
struct Probe(Child);
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn query(args: &[&str], deadline: Instant) -> io::Result<serde_json::Value> {
    let mut child = Probe(
        Command::new("/usr/sbin/ip")
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let mut pipe = child.0.stdout.take().ok_or_else(refused)?;
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        if Instant::now() >= deadline {
            return Err(refused());
        }
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if bytes.len() + n > 65536 {
                    return Err(refused());
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    loop {
        if Instant::now() >= deadline {
            return Err(refused());
        }
        if let Some(status) = child.0.try_wait()? {
            if !status.success() {
                return Err(refused());
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| refused())?;
    if !value.is_array() {
        return Err(refused());
    }
    Ok(value)
}

fn identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

fn resolver() -> io::Result<serde_json::Value> {
    let path = fs::canonicalize("/etc/resolv.conf")?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    file.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(refused());
    }
    Ok(serde_json::json!({
        "device":meta.dev(), "inode":meta.ino(),
        "sha256":ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()
    }))
}

pub(super) struct NetworkBaseline {
    // Les handles empêchent la réutilisation des identifiants de namespace.
    net: File,
    mount: File,
    values: Vec<serde_json::Value>,
}

impl NetworkBaseline {
    pub(super) fn capture() -> io::Result<Self> {
        let mut baseline = Self {
            net: File::open("/proc/thread-self/ns/net")?,
            mount: File::open("/proc/thread-self/ns/mnt")?,
            values: Vec::new(),
        };
        for (file, name) in [(&baseline.net, "net"), (&baseline.mount, "mnt")] {
            if identity(file)? == identity(&File::open(format!("/proc/1/ns/{name}"))?)? {
                return Err(refused());
            }
        }
        baseline.values = baseline.collect()?;
        if !baseline.values[0]
            .as_array()
            .is_some_and(|links| links.len() == 1 && links[0]["ifname"] == "lo")
        {
            return Err(refused());
        }
        Ok(baseline)
    }

    fn check_namespaces(&self) -> io::Result<()> {
        for (file, name) in [(&self.net, "net"), (&self.mount, "mnt")] {
            if identity(file)? != identity(&File::open(format!("/proc/thread-self/ns/{name}"))?)? {
                return Err(refused());
            }
        }
        Ok(())
    }

    fn collect(&self) -> io::Result<Vec<serde_json::Value>> {
        self.check_namespaces()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut values = QUERIES
            .iter()
            .map(|args| query(args, deadline))
            .collect::<io::Result<Vec<_>>>()?;
        values.push(resolver()?);
        self.check_namespaces()?;
        Ok(values)
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        if self.collect()? != self.values {
            return Err(refused());
        }
        Ok(())
    }
}
