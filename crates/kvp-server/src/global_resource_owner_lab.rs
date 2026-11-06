//! Autorité de ressources commune aux participants d'un namespace LAB Linux.
//! Une réservation n'est ni un grant signé ni une admission VPN. Aucun snapshot
//! machine complet ou état Connected ne sort de ce module.
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read},
    marker::PhantomData,
    net::Ipv4Addr,
    os::{
        fd::AsRawFd,
        linux::net::SocketAddrExt,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::{SocketAddr, UnixDatagram},
        },
    },
    process::{Child, Command, Stdio},
    rc::Rc,
    time::{Duration, Instant},
};

const LOCK: &[u8] = b"kermaria-vpn.lab.resource-owner.v1";
const MARKER: &str = "kvpguard0";
const QUERIES: &[&[&str]] = &[
    &["-j", "-d", "link", "show"],
    &["-j", "address", "show"],
    &["-j", "-4", "route", "show", "table", "all"],
    &["-j", "-6", "route", "show", "table", "all"],
    &["-j", "-4", "rule", "show"],
    &["-j", "-6", "rule", "show"],
];

fn refused(reason: &'static str) -> io::Error {
    io::Error::other(reason)
}
fn random() -> io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| refused("random_unavailable"))?;
    Ok(bytes)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn identity(file: &File) -> io::Result<(u64, u64)> {
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

// Toutes les commandes sont fixes et locales. Lecture non bloquante bornée,
// deadline absolue et récolte même en cas d'erreur de lecture ou de décodage.
struct Probe(Child);
impl Drop for Probe {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut child = Probe(
        Command::new("/usr/sbin/ip")
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let mut pipe = child.0.stdout.take().ok_or_else(|| refused("probe_pipe"))?;
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(refused("probe_flags"));
    }
    let mut result = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        if Instant::now() >= deadline {
            return Err(refused("probe_timeout"));
        }
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) if result.len() + n <= 65536 => result.extend_from_slice(&buffer[..n]),
            Ok(_) => return Err(refused("probe_size")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    loop {
        if Instant::now() >= deadline {
            return Err(refused("probe_timeout"));
        }
        if let Some(status) = child.0.try_wait()? {
            return if status.success() {
                Ok(result)
            } else {
                Err(refused("native_ip_failed"))
            };
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn capture() -> io::Result<Vec<Value>> {
    let mut values = Vec::new();
    for args in QUERIES {
        let value: Value = serde_json::from_slice(&ip(args)?)?;
        if !value.is_array() {
            return Err(refused("invalid_native_inventory"));
        }
        values.push(value);
    }
    let resolver = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/etc/resolv.conf")?;
    let meta = resolver.metadata()?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(refused("resolver_unavailable"));
    }
    let mut bytes = Vec::new();
    resolver.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err(refused("resolver_unavailable"));
    }
    values.push(json!({"device":meta.dev(), "inode":meta.ino(),
        "sha256":hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref())}));
    Ok(values)
}

#[derive(Clone, Debug)]
pub struct ResourceRequest {
    pub organization: String,
    pub provider: String,
    /// Corrélation fournie par le moteur ; pas une preuve d'authentification.
    pub generation: String,
    pub interface: String,
    pub routes: Vec<String>,
    /// DNS refusé : aucune fausse attestation de réservation de résolveur.
    pub dns: Vec<String>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Prefix {
    network: u32,
    bits: u8,
}
impl Prefix {
    fn parse(value: &str) -> io::Result<Self> {
        let (address, bits) = value
            .split_once('/')
            .ok_or_else(|| refused("invalid_route"))?;
        let ip: Ipv4Addr = address.parse().map_err(|_| refused("invalid_route"))?;
        let bits: u8 = bits.parse().map_err(|_| refused("invalid_route"))?;
        if bits == 0 || bits > 32 || format!("{ip}/{bits}") != value {
            return Err(refused("invalid_route"));
        }
        let network = u32::from(ip);
        if network & (u32::MAX << (32 - bits)) != network
            || ![(0x0a000000, 8), (0xac100000, 12), (0xc0a80000, 16)]
                .iter()
                .any(|(base, size)| bits >= *size && network >> (32 - size) == base >> (32 - size))
        {
            return Err(refused("private_canonical_route_required"));
        }
        Ok(Self { network, bits })
    }
    fn overlaps(self, other: Self) -> bool {
        let mask = u32::MAX << (32 - self.bits.min(other.bits));
        self.network & mask == other.network & mask
    }
}
impl ResourceRequest {
    fn validate(&self) -> io::Result<Vec<Prefix>> {
        if !crate::valid_id(&self.organization)
            || !crate::valid_id(&self.provider)
            || self.generation.len() != 32
            || self.generation == "0".repeat(32)
            || !self
                .generation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !self.interface.starts_with("kvpt")
            || self.interface.len() > 15
            || !self.interface.bytes().all(|b| b.is_ascii_alphanumeric())
            || self.routes.is_empty()
            || self.routes.len() > 32
            || !self.dns.is_empty()
        {
            return Err(refused("invalid_resource_request"));
        }
        let mut prefixes = Vec::new();
        for route in &self.routes {
            let prefix = Prefix::parse(route)?;
            if prefixes.iter().any(|p| prefix.overlaps(*p)) {
                return Err(refused("overlapping_routes"));
            }
            prefixes.push(prefix);
        }
        Ok(prefixes)
    }
}

/// Capacité opaque, non clonable et liée à cette incarnation de propriétaire.
/// Aucune conversion depuis une valeur HTTP, PID, nom d'interface ou grant.
pub struct Reservation {
    key: [u8; 16],
    owner: [u8; 16],
}
struct Claim {
    request: ResourceRequest,
    prefixes: Vec<Prefix>,
    tun: Option<File>,
}

/// Un seul propriétaire par namespace réseau, indépendamment du répertoire,
/// namespace de montage, provider ou organisation. L'abstract socket est une
/// exclusion noyau des autres instances, pas une barrière contre root hostile.
/// Le témoin sans adresse reste après crash ou Drop sans finish explicite.
/// Objet lié au thread : setns d'un autre thread ne change pas sa portée.
pub struct GlobalResourceOwner {
    _lock: UnixDatagram,
    net: File,
    mount: File,
    source: [u8; 16],
    baseline: Vec<Value>,
    expected: Vec<Value>,
    claims: BTreeMap<[u8; 16], Claim>,
    seen: BTreeSet<(String, String, String)>,
    poisoned: bool,
    finished: bool,
    _thread_bound: PhantomData<Rc<()>>,
}
impl GlobalResourceOwner {
    pub fn open() -> io::Result<Self> {
        if std::env::var("KVPN_GLOBAL_OWNER_LAB").as_deref() != Ok("LAB_ONLY")
            || unsafe { libc::geteuid() } != 0
        {
            return Err(refused("private_lab_opt_in_required"));
        }
        let net = File::open("/proc/thread-self/ns/net")?;
        let mount = File::open("/proc/thread-self/ns/mnt")?;
        for (file, name) in [(&net, "net"), (&mount, "mnt")] {
            if identity(file)? == identity(&File::open(format!("/proc/1/ns/{name}"))?)? {
                return Err(refused("private_namespaces_required"));
            }
        }
        if fs::read_to_string("/proc/thread-self/mountinfo")?
            .split_whitespace()
            .any(|s| s.starts_with("shared:") || s.starts_with("master:"))
        {
            return Err(refused("private_mount_propagation_required"));
        }
        let lock = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(LOCK)?)
            .map_err(|_| refused("global_owner_busy"))?;
        let baseline = capture()?;
        // Toute ressource préexistante (dont témoin de crash) interdit la reprise.
        if baseline[0]
            .as_array()
            .is_none_or(|v| v.len() != 1 || v[0]["ifname"] != "lo")
            || baseline[2] != json!([])
            || baseline[3] != json!([])
            || baseline[4]
                != json!([{"priority":0,"src":"all","table":"local"},
                {"priority":32766,"src":"all","table":"main"},
                {"priority":32767,"src":"all","table":"default"}])
            || baseline[5]
                != json!([{"priority":0,"src":"all","table":"local"},
                {"priority":32766,"src":"all","table":"main"}])
        {
            return Err(refused("fresh_namespace_required_or_quarantine"));
        }
        let source = random()?;
        // Création exclusive du témoin AVANT tout TUN/route. Échec ultérieur :
        // aucun effacement automatique du témoin, même sans effet de données.
        ip(&["link", "add", MARKER, "type", "dummy"])?;
        ip(&[
            "link",
            "set",
            "dev",
            MARKER,
            "alias",
            &format!("KVP-LAB-{}", hex(&source)),
        ])?;
        let expected = capture()?;
        let owner = Self {
            _lock: lock,
            net,
            mount,
            source,
            baseline,
            expected,
            claims: BTreeMap::new(),
            seen: BTreeSet::new(),
            poisoned: false,
            finished: false,
            _thread_bound: PhantomData,
        };
        if without_interface(&owner.expected, MARKER) != owner.baseline {
            return Err(refused("marker_baseline_changed"));
        }
        owner.check_scope()?;
        Ok(owner)
    }
    fn check_scope(&self) -> io::Result<()> {
        for (file, name) in [(&self.net, "net"), (&self.mount, "mnt")] {
            if identity(file)? != identity(&File::open(format!("/proc/thread-self/ns/{name}"))?)? {
                return Err(refused("owner_namespace_changed"));
            }
        }
        Ok(())
    }
    pub fn verify(&mut self) -> io::Result<()> {
        if self.poisoned || self.finished {
            return Err(refused("owner_quarantine_or_finished"));
        }
        let checked = (|| {
            self.check_scope()?;
            let actual = capture()?;
            self.check_scope()?;
            if actual != self.expected {
                return Err(refused("owner_native_drift"));
            }
            Ok(())
        })();
        if checked.is_err() {
            self.poisoned = true;
        }
        checked
    }
    /// Réserve le tuple entier sous l'autorité unique, avant le premier effet.
    /// TUN monofile non persistant, sans adresse, scripts, DNS ou forwarding.
    /// Ses routes restent inutilisables pour un VPN : aucun backend ni paquet.
    pub fn reserve(&mut self, request: ResourceRequest) -> io::Result<Reservation> {
        let prefixes = request.validate()?;
        self.verify()?;
        let replay = (
            request.organization.clone(),
            request.provider.clone(),
            request.generation.clone(),
        );
        if self.claims.len() >= 64
            || self.seen.len() >= 256
            || self.seen.contains(&replay)
            || self.claims.values().any(|claim| {
                claim.request.interface == request.interface
                    || (claim.request.organization == request.organization
                        && claim.request.provider == request.provider)
                    || claim
                        .prefixes
                        .iter()
                        .any(|a| prefixes.iter().any(|b| a.overlaps(*b)))
            })
        {
            return Err(refused("global_resource_conflict_or_replay"));
        }
        let key = random()?;
        if self.claims.contains_key(&key) {
            return Err(refused("reservation_collision"));
        }
        self.seen.insert(replay);
        self.claims.insert(
            key,
            Claim {
                request,
                prefixes,
                tun: None,
            },
        );
        // Toute erreur après réservation empoisonne le domaine. Pas de retry
        // d'un effet partiel ou de suppression au nom d'un objet supposé absent.
        self.poisoned = true;
        let claim = self
            .claims
            .get_mut(&key)
            .ok_or_else(|| refused("claim_missing"))?;
        let tun = create_tun(&claim.request.interface)?;
        claim.tun = Some(tun);
        // Une route via un lien administrativement DOWN est refusée par Linux.
        // Lever uniquement le TUN détenu, sans adresse automatique IPv6.
        ip(&[
            "link",
            "set",
            "dev",
            &claim.request.interface,
            "addrgenmode",
            "none",
        ])?;
        ip(&["link", "set", "dev", &claim.request.interface, "up"])?;
        for route in &claim.request.routes {
            ip(&[
                "-4",
                "route",
                "add",
                route,
                "dev",
                &claim.request.interface,
                "proto",
                "242",
            ])?;
        }
        let actual = capture()?;
        if without_interface(&actual, &claim.request.interface) != self.expected {
            return Err(refused("resource_apply_unexpected_effect"));
        }
        // Vérification de chaque cible effectivement observée, pas seulement de
        // l'absence d'autres effets. Les /32 sont normalisés par iproute2.
        let links = actual[0]
            .as_array()
            .ok_or_else(|| refused("links_unavailable"))?;
        if !links
            .iter()
            .any(|v| v["ifname"] == claim.request.interface && v["linkinfo"]["info_kind"] == "tun")
        {
            return Err(refused("tun_not_observed"));
        }
        let routes: Vec<_> = actual[2]
            .as_array()
            .ok_or_else(|| refused("routes_unavailable"))?
            .iter()
            .filter(|v| v["dev"] == claim.request.interface)
            .collect();
        if routes.len() != claim.request.routes.len()
            || claim.request.routes.iter().any(|route| {
                !routes.iter().any(|v| {
                    (v["dst"] == route.as_str()
                        || (route.ends_with("/32") && v["dst"] == route.trim_end_matches("/32")))
                        && v["protocol"] == "242"
                        && v["scope"] == "link"
                        && v.get("gateway").is_none()
                        && v.get("prefsrc").is_none()
                        && v.get("expires").is_none()
                        && v.get("table").is_none()
                })
            })
        {
            return Err(refused("reserved_routes_not_observed"));
        }
        if actual[1].as_array().is_none_or(|items| {
            !items
                .iter()
                .any(|v| v["ifname"] == claim.request.interface && v["addr_info"] == json!([]))
        }) || actual[3].as_array().is_none_or(|items| {
            items
                .iter()
                .filter(|v| v["dev"] == claim.request.interface)
                .any(|v| {
                    v["type"] != "multicast"
                        || v["dst"] != "ff00::/8"
                        || v["table"] != "local"
                        || v["protocol"] != "kernel"
                })
        }) {
            return Err(refused("unexpected_tun_address_or_ipv6_route"));
        }
        self.check_scope()?;
        self.expected = actual;
        self.poisoned = false;
        Ok(Reservation {
            key,
            owner: self.source,
        })
    }
    pub fn release(&mut self, reservation: &Reservation) -> io::Result<()> {
        if reservation.owner != self.source || !self.claims.contains_key(&reservation.key) {
            return Err(refused("reservation_identity_mismatch"));
        }
        self.verify()?;
        self.poisoned = true;
        let claim = self
            .claims
            .get_mut(&reservation.key)
            .ok_or_else(|| refused("claim_missing"))?;
        let expected = without_interface(&self.expected, &claim.request.interface);
        // Fermeture du FD possédé : retrait par le noyau de CE TUN non persistant
        // et de ses routes. Aucune suppression de route par nom/texte mutable.
        drop(claim.tun.take());
        let actual = capture()?;
        self.check_scope()?;
        if actual != expected {
            return Err(refused("owned_tun_cleanup_unconfirmed"));
        }
        self.claims.remove(&reservation.key);
        self.expected = actual;
        self.poisoned = false;
        Ok(())
    }
    /// Seule cette fin explicite retire le témoin, après tous les baux. Un
    /// Drop/crash le conserve et interdit la reprise dans le même namespace.
    pub fn finish(&mut self) -> io::Result<()> {
        if !self.claims.is_empty() {
            return Err(refused("reservations_still_active"));
        }
        self.verify()?;
        self.poisoned = true;
        ip(&["link", "del", "dev", MARKER])?;
        let actual = capture()?;
        self.check_scope()?;
        if actual != self.baseline {
            return Err(refused("owner_cleanup_unconfirmed"));
        }
        self.finished = true;
        Ok(())
    }
}
fn without_interface(values: &[Value], interface: &str) -> Vec<Value> {
    let mut result = values.to_vec();
    for (index, field) in [(0, "ifname"), (1, "ifname"), (2, "dev"), (3, "dev")] {
        if let Some(items) = result[index].as_array_mut() {
            items.retain(|v| v[field] != interface);
        }
    }
    result
}
fn create_tun(name: &str) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open("/dev/net/tun")?;
    let meta = file.metadata()?;
    use std::os::unix::fs::FileTypeExt;
    if !meta.file_type().is_char_device() || meta.rdev() != libc::makedev(10, 200) {
        return Err(refused("native_tun_device_required"));
    }
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    request.ifr_ifru.ifru_flags =
        (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    // TUNSETIFF UAPI linux/if_tun.h ; aucune persistance, multiqueue ou TAP.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_canonical_prefixes_and_overlap() {
        for bad in [
            "0.0.0.0/0",
            "10.1.1.1/24",
            "10.0.0.0/7",
            "172.0.0.0/8",
            "192.168.1.1/032",
            "2001:db8::/64",
            "8.8.8.8/32",
        ] {
            assert!(Prefix::parse(bad).is_err(), "{bad}");
        }
        assert!(Prefix::parse("10.0.0.0/8")
            .unwrap()
            .overlaps(Prefix::parse("10.2.0.0/16").unwrap()));
        assert!(!Prefix::parse("172.16.0.0/16")
            .unwrap()
            .overlaps(Prefix::parse("172.17.0.0/16").unwrap()));
    }
    #[test]
    fn rejects_invalid_tuple_before_any_native_effect() {
        let mut request = ResourceRequest {
            organization: "LAB_ONLY".into(),
            provider: "openvpn".into(),
            generation: "11".repeat(16),
            interface: "kvpt1".into(),
            routes: vec!["10.254.232.1/32".into()],
            dns: vec![],
        };
        assert!(request.validate().is_ok());
        request.routes.push("10.254.232.0/24".into());
        assert!(request.validate().is_err());
        request.routes.pop();
        request.dns.push("lab.invalid".into());
        assert!(request.validate().is_err());
        request.dns.clear();
        request.interface = "dummy0".into();
        assert!(request.validate().is_err());
    }
}
