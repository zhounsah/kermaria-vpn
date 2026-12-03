//! Port Wintun local LAB_ONLY. L'appelant doit vérifier la liaison signée hub/port,
//! l'autorisation et arrêter cette tâche à chaque révocation ou changement de politique.
//! Aucune authentification de transport n'est assurée par ce module.
use serde::{Deserialize, Serialize};
use std::{net::Ipv4Addr, path::PathBuf};
use tokio::sync::{mpsc, oneshot, watch};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub dll_path: PathBuf,
    pub adapter_name: String,
    pub adapter_guid: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub local_mac: [u8; 6],
    pub peer_mac: [u8; 6],
    pub hub_id: String,
    pub port_id: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("configuration ou paquet refusé : {0}")]
    Invalid(&'static str),
    #[error("port Wintun indisponible : {0}")]
    Runtime(String),
}

pub const LAB_ADAPTER_GUID: &str = "7a91355a-5023-443b-9fec-d71845eb17ab";
pub const LAB_ADAPTER_NAME: &str = "KVP Speed8 LAB 7a91355a5023443b9fecd71845eb17ab";

impl Spec {
    pub fn validate(&self) -> Result<(), Error> {
        if self.local_ip != Ipv4Addr::new(10, 254, 88, 1)
            || self.peer_ip != Ipv4Addr::new(10, 254, 88, 2)
        {
            return Err(Error::Invalid(
                "adresses LAB_ONLY attendues : 10.254.88.1 et 10.254.88.2 /30",
            ));
        }
        if !self.dll_path.is_absolute()
            || self.adapter_name != LAB_ADAPTER_NAME
            || self.adapter_name.len() > 100
            || !self
                .adapter_name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" -_".contains(&c))
            || self.hub_id.is_empty()
            || self.port_id == 0
        {
            return Err(Error::Invalid("chemin, nom de carte ou liaison"));
        }
        let valid_mac = |m: &[u8; 6]| m[0] & 1 == 0 && *m != [0; 6];
        if !valid_mac(&self.local_mac)
            || !valid_mac(&self.peer_mac)
            || self.local_mac == self.peer_mac
        {
            return Err(Error::Invalid("MAC"));
        }
        if parse_guid(&self.adapter_guid)? != parse_guid(LAB_ADAPTER_GUID)? {
            return Err(Error::Invalid("GUID hors lot LAB_ONLY"));
        }
        Ok(())
    }
}

fn parse_guid(s: &str) -> Result<[u8; 16], Error> {
    let s = s
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(s);
    if s.len() != 36 || ![8, 13, 18, 23].iter().all(|&i| s.as_bytes()[i] == b'-') {
        return Err(Error::Invalid("GUID"));
    }
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::Invalid("GUID"));
    }
    let mut b = [0u8; 16];
    for (i, v) in b.iter_mut().enumerate() {
        *v = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid("GUID"))?;
    }
    if b == [0; 16] {
        return Err(Error::Invalid("GUID nul"));
    }
    Ok(b)
}

fn validate_ip(packet: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> Result<(), Error> {
    if packet.len() < 20
        || packet.len() > 1500
        || packet[0] != 0x45
        || u16::from_be_bytes([packet[2], packet[3]]) as usize != packet.len()
        || packet[8] == 0
        || packet[9] == 0
        || packet[12..16] != src.octets()
        || packet[16..20] != dst.octets()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0xbfff != 0
    {
        return Err(Error::Invalid("IPv4"));
    }
    let mut sum: u32 = packet[..20]
        .chunks_exact(2)
        .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum != 0xffff {
        return Err(Error::Invalid("checksum IPv4"));
    }
    Ok(())
}

pub fn encode_packet(spec: &Spec, packet: &[u8]) -> Result<Vec<u8>, Error> {
    spec.validate()?;
    validate_ip(packet, spec.local_ip, spec.peer_ip)?;
    let mut frame = vec![0; (14 + packet.len()).max(60)];
    frame[..6].copy_from_slice(&spec.peer_mac);
    frame[6..12].copy_from_slice(&spec.local_mac);
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14..14 + packet.len()].copy_from_slice(packet);
    Ok(frame)
}

pub fn decode_frame(spec: &Spec, frame: &[u8]) -> Result<Vec<u8>, Error> {
    spec.validate()?;
    if !(60..=1514).contains(&frame.len())
        || frame[..6] != spec.local_mac
        || frame[6..12] != spec.peer_mac
        || frame[12..14] != [8, 0]
    {
        return Err(Error::Invalid("enveloppe Ethernet"));
    }
    let payload = &frame[14..];
    let n = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if !(20..=1500).contains(&n)
        || frame.len() != (14 + n).max(60)
        || payload[n..].iter().any(|&b| b != 0)
    {
        return Err(Error::Invalid("longueur ou bourrage"));
    }
    validate_ip(&payload[..n], spec.peer_ip, spec.local_ip)?;
    Ok(payload[..n].to_vec())
}

/// `to_switch` reçoit les trames issues de l'OS ; `from_switch` fournit les trames
/// destinées à l'OS. `shutdown=true` arrête le port et effectue le retour arrière.
/// `ready` reçoit () après configuration et vérification du MTU et de l’adresse Preferred.
/// Le résultat doit être attendu : un abandon brutal de la tâche n'est pas un arrêt propre.
#[cfg(not(windows))]
pub async fn run(
    _spec: Spec,
    _to_switch: mpsc::Sender<Vec<u8>>,
    _from_switch: mpsc::Receiver<Vec<u8>>,
    _shutdown: watch::Receiver<bool>,
    _ready: Option<oneshot::Sender<()>>,
) -> Result<(), Error> {
    Err(Error::Runtime("Windows requis".into()))
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        ffi::{c_char, c_void, OsStr},
        fs::OpenOptions,
        io::Read,
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, process::CommandExt},
        ptr, thread,
        time::{Duration, Instant},
    };
    type Handle = *mut c_void;
    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Guid {
        a: u32,
        b: u16,
        c: u16,
        d: [u8; 8],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(path: *const u16, file: Handle, flags: u32) -> Handle;
        fn GetProcAddress(module: Handle, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(module: Handle) -> i32;
        fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
    }
    #[link(name = "iphlpapi")]
    extern "system" {
        fn ConvertInterfaceLuidToGuid(luid: *const u64, guid: *mut Guid) -> u32;
    }
    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }
    fn err(context: &str) -> Error {
        Error::Runtime(format!("{} : {}", context, std::io::Error::last_os_error()))
    }
    fn guid(bytes: [u8; 16]) -> Guid {
        Guid {
            a: u32::from_be_bytes(bytes[0..4].try_into().unwrap()),
            b: u16::from_be_bytes(bytes[4..6].try_into().unwrap()),
            c: u16::from_be_bytes(bytes[6..8].try_into().unwrap()),
            d: bytes[8..16].try_into().unwrap(),
        }
    }
    type Create = unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Handle;
    type Close = unsafe extern "system" fn(Handle);
    type Luid = unsafe extern "system" fn(Handle, *mut u64);
    type Start = unsafe extern "system" fn(Handle, u32) -> Handle;
    type End = unsafe extern "system" fn(Handle);
    type Receive = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
    type Release = unsafe extern "system" fn(Handle, *const u8);
    type Allocate = unsafe extern "system" fn(Handle, u32) -> *mut u8;
    type Send = unsafe extern "system" fn(Handle, *const u8);
    struct Api {
        module: Handle,
        create: Create,
        close: Close,
        luid: Luid,
        start: Start,
        end: End,
        receive: Receive,
        release: Release,
        allocate: Allocate,
        send: Send,
    }
    impl Drop for Api {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
    impl Api {
        fn load(path: &std::path::Path) -> Result<Self, Error> {
            // Share-read only: maintient le fichier épinglé non modifiable pendant LoadLibrary.
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(path)
                .map_err(|e| Error::Runtime(format!("DLL : {e}")))?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|e| Error::Runtime(format!("lecture DLL : {e}")))?;
            let expected = [
                0xe5, 0xda, 0x84, 0x47, 0xdc, 0x2c, 0x32, 0x0e, 0xdc, 0x0f, 0xc5, 0x2f, 0xa0, 0x18,
                0x85, 0xc1, 0x03, 0xde, 0x8c, 0x11, 0x84, 0x81, 0xf6, 0x83, 0x64, 0x3c, 0xac, 0xc3,
                0x22, 0x0d, 0xaf, 0xce,
            ];
            if ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref() != expected {
                return Err(Error::Invalid("empreinte DLL"));
            }
            // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
            let module = unsafe {
                LoadLibraryExW(
                    wide(path.as_os_str()).as_ptr(),
                    ptr::null_mut(),
                    0x100 | 0x800,
                )
            };
            if module.is_null() {
                return Err(err("LoadLibraryExW"));
            }
            macro_rules! get {
                ($name:literal,$ty:ty) => {{
                    let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr().cast()) };
                    if p.is_null() {
                        unsafe {
                            FreeLibrary(module);
                        }
                        return Err(err($name));
                    }
                    unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
                }};
            }
            Ok(Self {
                module,
                create: get!("WintunCreateAdapter", Create),
                close: get!("WintunCloseAdapter", Close),
                luid: get!("WintunGetAdapterLUID", Luid),
                start: get!("WintunStartSession", Start),
                end: get!("WintunEndSession", End),
                receive: get!("WintunReceivePacket", Receive),
                release: get!("WintunReleaseReceivePacket", Release),
                allocate: get!("WintunAllocateSendPacket", Allocate),
                send: get!("WintunSendPacket", Send),
            })
        }
    }
    struct Adapter<'a> {
        api: &'a Api,
        handle: Handle,
        session: Handle,
    }
    impl Drop for Adapter<'_> {
        fn drop(&mut self) {
            unsafe {
                if !self.session.is_null() {
                    (self.api.end)(self.session);
                }
                (self.api.close)(self.handle);
            }
        }
    }

    // Exclut les instances de ce backend dans les sessions Windows différentes.
    // Une création par un autre programme ne respectant pas ce verrou reste une course externe.
    struct PortLock(Handle);
    impl PortLock {
        fn acquire() -> Result<Self, Error> {
            let name = wide(OsStr::new(
                r"Global\KermariaSpeed8HostPort7a91355a5023443b9fecd71845eb17ab",
            ));
            let h = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
            let status = std::io::Error::last_os_error();
            if h.is_null() {
                return Err(Error::Runtime(format!("verrou du port : {status}")));
            }
            if status.raw_os_error() == Some(183) {
                unsafe {
                    CloseHandle(h);
                }
                return Err(Error::Runtime(
                    "une instance du port est déjà active".into(),
                ));
            }
            Ok(Self(h))
        }
    }
    impl Drop for PortLock {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    // Prévol en lecture seule, refus fermé si CIM/NetTCPIP ne répondent pas.
    // Codes 41 à 45 : nom, UUID, domaine, carte, adresse ; 46 : lecture impossible.
    fn preflight() -> Result<(), Error> {
        let script = r#"$ErrorActionPreference='Stop'; try {
            $computer=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            $product=Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction Stop
            if ($computer.Name -ine 'KVP-MCTRL-LAB' -or [System.Net.Dns]::GetHostName() -ine 'KVP-MCTRL-LAB') { exit 41 }
            if ($product.UUID -ine '28A326A2-2BB1-4480-899E-71825C2B9405') { exit 42 }
            if ($computer.PartOfDomain -ne $false) { exit 43 }
            $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
            if (@($adapters | Where-Object { $_.Name -ieq 'KVP Speed8 LAB 7a91355a5023443b9fecd71845eb17ab' -or [guid]$_.InterfaceGuid -eq [guid]'7a91355a-5023-443b-9fec-d71845eb17ab' }).Count -ne 0) { exit 44 }
            $addresses=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)
            if (@($addresses | Where-Object { $_.IPAddress -eq '10.254.88.1' }).Count -ne 0) { exit 45 }
            exit 0
        } catch { exit 46 }"#;
        run_powershell(script, "prévol LAB_ONLY")
    }

    struct Counters<'a> {
        spec: &'a Spec,
        rx_packets: u64,
        rx_bytes: u64,
        tx_packets: u64,
        tx_bytes: u64,
        drop_rx: u64,
        drop_tx: u64,
    }
    impl<'a> Counters<'a> {
        fn new(spec: &'a Spec) -> Self {
            Self {
                spec,
                rx_packets: 0,
                rx_bytes: 0,
                tx_packets: 0,
                tx_bytes: 0,
                drop_rx: 0,
                drop_tx: 0,
            }
        }
        // RX : OS -> switch ; TX : switch -> OS. Compteurs cumulatifs, sans contenu réseau.
        fn log(&self, event: &str) {
            eprintln!(
                "{}",
                serde_json::json!({"event": event, "mode": "LAB_ONLY", "hub_id": self.spec.hub_id, "port_id": self.spec.port_id,
                "timestamp_unix_ms": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                "rx_packets": self.rx_packets, "rx_bytes": self.rx_bytes, "tx_packets": self.tx_packets, "tx_bytes": self.tx_bytes,
                "drop_rx": self.drop_rx, "drop_tx": self.drop_tx})
            );
        }
    }

    impl Drop for Counters<'_> {
        fn drop(&mut self) {
            self.log("windows_host_port_counters_final");
        }
    }

    // Paramètres validés localement ; aucun script ou valeur externe interpolable.
    // Processus borné et terminé en cas de dépassement, sans profil PowerShell.
    fn configure(spec: &Spec, add: bool) -> Result<(), Error> {
        let id = spec.adapter_guid.trim_matches(|c| c == '{' || c == '}');
        let common = format!(
            r#"
$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$stage='locate_adapter'
try {{
  $a=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {{ [guid]$_.InterfaceGuid -eq [guid]'{{{id}}}' }})
  if ($a.Count -ne 1) {{ throw "GUID introuvable ou ambigu (nombre=$($a.Count))" }}
  $a=$a[0]
  $stage='adapter_identity'
  if ($a.Name -cne 'KVP Speed8 LAB 7a91355a5023443b9fecd71845eb17ab' -or $a.InterfaceDescription -cne 'KermariaSpeed8 Tunnel') {{
    throw "Identité inattendue : nom=$($a.Name); description=$($a.InterfaceDescription); ifIndex=$($a.ifIndex)"
  }}
"#
        );
        let body = if add {
            r#"
  $stage='check_address'
  $existing=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $a.ifIndex -and $_.IPAddress -eq '10.254.88.1' })
  if ($existing.Count -ne 0) { throw 'Adresse déjà présente' }
  $stage='set_mtu'
  Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -NlMtuBytes 1500 -PolicyStore ActiveStore -ErrorAction Stop
  $stage='verify_mtu'
  if ((Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop).NlMtu -ne 1500) { throw 'MTU inattendu' }
  $stage='add_address'
  New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress 10.254.88.1 -PrefixLength 30 -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
  $stage='check_default_route'
  if (@(Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -ne 0) { throw 'Route par défaut interdite' }
  $stage='check_dns'
  if (@((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses | Where-Object { $_ }).Count -ne 0) { throw 'DNS interdit sur la carte LAB' }
  $stage='address_preferred'
  $ok=$false
  for ($i=0; $i -lt 30; $i++) {
    if (@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress 10.254.88.1 -ErrorAction SilentlyContinue | Where-Object { $_.AddressState -eq 'Preferred' }).Count -eq 1) { $ok=$true; break }
    Start-Sleep -Milliseconds 200
  }
  if (-not $ok) { throw 'Adresse IP non prête' }
"#
        } else {
            r#"
  $stage='remove_address'
  $addresses=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $a.ifIndex -and $_.IPAddress -eq '10.254.88.1' -and $_.PrefixLength -eq 30 })
  foreach ($address in $addresses) { $address | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop }
  $stage='verify_address_removed'
  if (@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceIndex -eq $a.ifIndex -and $_.IPAddress -eq '10.254.88.1' }).Count -ne 0) { throw 'Adresse IP toujours présente' }
"#
        };
        let script = format!("{common}{body}\n}} catch {{ [Console]::Error.WriteLine(('stage={{0}}; error={{1}}; category={{2}}' -f $stage,$_.Exception.Message,$_.FullyQualifiedErrorId)); exit 1 }}");
        run_powershell(
            &script,
            if add {
                "configuration IP"
            } else {
                "retour arrière IP"
            },
        )
    }

    const STDERR_LIMIT: usize = 2048;
    fn read_stderr_bounded(mut input: impl Read) -> (Vec<u8>, bool) {
        let mut captured = Vec::new();
        let mut truncated = false;
        let mut buffer = [0u8; 1024];
        loop {
            match input.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let keep = n.min(STDERR_LIMIT.saturating_sub(captured.len()));
                    captured.extend_from_slice(&buffer[..keep]);
                    truncated |= keep < n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    truncated = true;
                    break;
                }
            }
        }
        (captured, truncated)
    }
    fn run_powershell(script: &str, context: &str) -> Result<(), Error> {
        let system_root = std::env::var_os("SystemRoot")
            .ok_or_else(|| Error::Runtime("SystemRoot absent".into()))?;
        let exe = PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let mut child = std::process::Command::new(exe)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .creation_flags(0x0800_0000)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| Error::Runtime(format!("PowerShell : {e}")))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| Error::Runtime("stderr PowerShell absent".into()))?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        thread::spawn(move || {
            let _ = tx.send(read_stderr_bounded(stderr));
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    break if status.success() {
                        Ok(())
                    } else {
                        Err(format!("code={:?}", status.code()))
                    }
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("délai expiré".into());
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!("attente : {e}"));
                }
            }
        };
        let (bytes, truncated) = rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or((Vec::new(), true));
        if let Err(status) = outcome {
            // Aucun contenu de paquet, paramètre secret ni script dans cet événement.
            let detail: String = String::from_utf8_lossy(&bytes)
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(STDERR_LIMIT)
                .collect();
            eprintln!(
                "{}",
                serde_json::json!({"event":"windows_host_port_powershell_error", "mode":"LAB_ONLY",
                "context":context, "status":status, "stderr":detail, "stderr_truncated":truncated})
            );
            return Err(Error::Runtime(format!(
                "{context} : {status}; stderr={detail}{}",
                if truncated { " [tronqué]" } else { "" }
            )));
        }
        Ok(())
    }
    pub(super) fn run_blocking<T, F>(
        spec: Spec,
        to_switch: mpsc::Sender<Vec<u8>>,
        mut from_switch: mpsc::Receiver<T>,
        shutdown: watch::Receiver<bool>,
        ready: Option<oneshot::Sender<()>>,
        mut deliver: F,
    ) -> Result<(), Error>
    where F: FnMut(T, &mut dyn FnMut(&[u8]) -> Result<(), Error>) -> Result<(), Error> {
        let mut counters = Counters::new(&spec);
        spec.validate()?;
        if *shutdown.borrow() {
            return Ok(());
        }
        let _lock = PortLock::acquire()?;
        preflight()?;
        let api = Api::load(&spec.dll_path)?;
        preflight()?;
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return Ok(());
        }
        let requested = guid(parse_guid(&spec.adapter_guid)?);
        let handle = unsafe {
            (api.create)(
                wide(OsStr::new(&spec.adapter_name)).as_ptr(),
                wide(OsStr::new("KermariaSpeed8")).as_ptr(),
                &requested,
            )
        };
        if handle.is_null() {
            return Err(err("WintunCreateAdapter"));
        }
        let mut adapter = Adapter {
            api: &api,
            handle,
            session: ptr::null_mut(),
        };
        let mut luid = 0u64;
        unsafe {
            (api.luid)(handle, &mut luid);
        }
        let mut actual = Guid {
            a: 0,
            b: 0,
            c: 0,
            d: [0; 8],
        };
        if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut actual) } != 0 || actual != requested {
            return Err(Error::Invalid("GUID effectif différent du GUID demandé"));
        }
        adapter.session = unsafe { (api.start)(handle, 0x400000) };
        if adapter.session.is_null() {
            return Err(err("WintunStartSession"));
        }
        // La carte vient d'être créée : l'adresse éventuelle appartient à cette instance.
        // Nettoyer également après échec partiel ou expiration de la commande.
        if let Err(e) = configure(&spec, true) {
            let cleanup = configure(&spec, false);
            return match cleanup {
                Ok(()) => Err(e),
                Err(c) => Err(Error::Runtime(format!("{e}; retour arrière IP : {c}"))),
            };
        }
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return configure(&spec, false);
        }
        if let Some(ready) = ready {
            let _ = ready.send(());
        }
        let mut next_log = Instant::now() + Duration::from_secs(5);
        let result = (|| -> Result<(), Error> {
            loop {
                if Instant::now() >= next_log {
                    counters.log("windows_host_port_counters");
                    next_log = Instant::now() + Duration::from_secs(5);
                }
                if *shutdown.borrow() || shutdown.has_changed().is_err() {
                    return Ok(());
                }
                match from_switch.try_recv() {
                    Ok(frame) => {
                        let mut inject = |bytes: &[u8]| -> Result<(), Error> {
                        if let Ok(packet) = decode_frame(&spec, bytes) {
                            let p = unsafe { (api.allocate)(adapter.session, packet.len() as u32) };
                            if p.is_null() {
                                counters.drop_tx += 1;
                                return Err(err("WintunAllocateSendPacket"));
                            }
                            unsafe {
                                ptr::copy_nonoverlapping(packet.as_ptr(), p, packet.len());
                                (api.send)(adapter.session, p);
                            }
                            counters.tx_packets += 1;
                            counters.tx_bytes += packet.len() as u64;
                        } else {
                            counters.drop_tx += 1;
                        }
                        Ok(())
                        };
                        deliver(frame, &mut inject)?;
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => return Ok(()),
                    Err(mpsc::error::TryRecvError::Empty) => {}
                }
                let mut len = 0u32;
                let p = unsafe { (api.receive)(adapter.session, &mut len) };
                if !p.is_null() {
                    let frame = if len <= 1500 {
                        encode_packet(&spec, unsafe {
                            std::slice::from_raw_parts(p, len as usize)
                        })
                        .ok()
                    } else {
                        None
                    };
                    unsafe {
                        (api.release)(adapter.session, p);
                    }
                    if let Some(frame) = frame {
                        if let Err(e) = to_switch.try_send(frame) {
                            counters.drop_rx += 1;
                            return Err(Error::Runtime(format!("canal vers switch : {e}")));
                        }
                        counters.rx_packets += 1;
                        counters.rx_bytes += len as u64;
                    } else {
                        counters.drop_rx += 1;
                    }
                } else {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() != Some(259) {
                        return Err(Error::Runtime(format!("WintunReceivePacket : {e}")));
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            }
        })();
        let cleanup = configure(&spec, false);
        match (result, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(e), Ok(())) => Err(e),
            (Ok(()), Err(e)) => Err(Error::Runtime(format!("retour arrière IP : {e}"))),
            (Err(e), Err(c)) => Err(Error::Runtime(format!("{e}; retour arrière IP : {c}"))),
        }
    }
    #[cfg(test)]
    mod diagnostic_tests {
        use super::*;
        #[test]
        fn stderr_is_bounded_and_drained() {
            let source = vec![b'x'; STDERR_LIMIT + 5000];
            let mut cursor = std::io::Cursor::new(source);
            let (text, truncated) = read_stderr_bounded(&mut cursor);
            assert_eq!(text.len(), STDERR_LIMIT);
            assert!(truncated);
            assert_eq!(cursor.position(), (STDERR_LIMIT + 5000) as u64);
        }
        #[test]
        fn powershell_matches_guid_stored_as_braced_string() {
            let script = r#"$ErrorActionPreference='Stop'
                $items=@([pscustomobject]@{InterfaceGuid='{7A91355A-5023-443B-9FEC-D71845EB17AB}'},
                         [pscustomobject]@{InterfaceGuid='{11111111-1111-1111-1111-111111111111}'})
                $found=@($items | Where-Object { [guid]$_.InterfaceGuid -eq [guid]'7a91355a-5023-443b-9fec-d71845eb17ab' })
                if ($found.Count -ne 1) { throw 'GUID comparison failed' }
            "#;
            run_powershell(script, "test GUID").unwrap();
        }
        #[test]
        fn powershell_error_is_returned_with_bounded_stderr() {
            let err = run_powershell(
                "[Console]::Error.Write('SYNTHETIC_DIAGNOSTIC'); exit 17",
                "test",
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("17"));
            assert!(err.contains("SYNTHETIC_DIAGNOSTIC"));
            let err = run_powershell("[Console]::Error.Write(('x' * 3000)); exit 18", "test")
                .unwrap_err()
                .to_string();
            assert!(err.contains("tronqué"));
            assert!(err.len() < STDERR_LIMIT + 150);
        }
    }
}

#[cfg(windows)]
pub async fn run(
    spec: Spec,
    to_switch: mpsc::Sender<Vec<u8>>,
    from_switch: mpsc::Receiver<Vec<u8>>,
    shutdown: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<()>>,
) -> Result<(), Error> {
    tokio::task::spawn_blocking(move || {
        windows::run_blocking(spec, to_switch, from_switch, shutdown, ready,
            |frame: Vec<u8>, inject| inject(&frame))
    })
    .await
    .map_err(|e| Error::Runtime(format!("tâche Wintun : {e}")))?
}

#[cfg(windows)]
pub(crate) async fn run_guarded(
    spec: Spec, to_switch: mpsc::Sender<Vec<u8>>, from_switch: mpsc::Receiver<crate::QueuedFrame>,
    shutdown: watch::Receiver<bool>, ready: Option<oneshot::Sender<()>>,
    state: std::sync::Arc<std::sync::Mutex<crate::State>>, key: crate::Key, epoch: u64, generation: [u8; 16],
) -> Result<(), Error> {
    tokio::task::spawn_blocking(move || {
        windows::run_blocking(spec, to_switch, from_switch, shutdown, ready, move |frame: crate::QueuedFrame, inject| {
            let shared = state.lock().expect("state lock");
            if shared.epoch != epoch || crate::unix_now().is_none_or(|now| now < shared.policy.issued_at || now >= shared.policy.expires_at)
                || shared.sessions.get(&key).is_none_or(|entry| entry.generation != generation || !entry.is_admitted_now())
                || frame.origin.organization() != key.0 || !frame.origin.is_current(&shared) { return Ok(()); }
            inject(&frame.bytes)
        })
    }).await.map_err(|e| Error::Runtime(format!("tâche Wintun : {e}")))?
}

#[cfg(not(windows))]
pub(crate) async fn run_guarded(
    _spec: Spec, _to_switch: mpsc::Sender<Vec<u8>>, _from_switch: mpsc::Receiver<crate::QueuedFrame>,
    _shutdown: watch::Receiver<bool>, _ready: Option<oneshot::Sender<()>>,
    _state: std::sync::Arc<std::sync::Mutex<crate::State>>, _key: crate::Key, _epoch: u64, _generation: [u8; 16],
) -> Result<(), Error> { Err(Error::Runtime("Windows requis".into())) }

#[cfg(test)]
mod tests {
    use super::*;
    fn spec() -> Spec {
        Spec {
            dll_path: PathBuf::from(if cfg!(windows) {
                r"C:\lab\wintun.dll"
            } else {
                "/lab/wintun.dll"
            }),
            adapter_name: LAB_ADAPTER_NAME.into(),
            adapter_guid: LAB_ADAPTER_GUID.into(),
            local_ip: Ipv4Addr::new(10, 254, 88, 1),
            peer_ip: Ipv4Addr::new(10, 254, 88, 2),
            local_mac: [2, 0, 0, 0, 0, 1],
            peer_mac: [2, 0, 0, 0, 0, 2],
            hub_id: "hub".into(),
            port_id: 1,
        }
    }
    fn packet(src: Ipv4Addr, dst: Ipv4Addr, n: usize) -> Vec<u8> {
        let mut p = vec![0u8; n];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        checksum(&mut p);
        p
    }
    fn checksum(p: &mut [u8]) {
        p[10] = 0;
        p[11] = 0;
        let mut sum: u32 = p[..20]
            .chunks_exact(2)
            .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
            .sum();
        while sum > 65535 {
            sum = (sum & 65535) + (sum >> 16);
        }
        p[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }
    #[test]
    fn encode_and_decode_real_ipv4_and_padding() {
        let s = spec();
        let p = packet(s.local_ip, s.peer_ip, 28);
        let f = encode_packet(&s, &p).unwrap();
        assert_eq!(f.len(), 60);
        assert_eq!(&f[..6], &s.peer_mac);
        // Le port serveur impose les adresses du labo ; inverser une trame entrante explicitement.
        let mut inbound = f.clone();
        inbound[..6].copy_from_slice(&s.local_mac);
        inbound[6..12].copy_from_slice(&s.peer_mac);
        let q = packet(s.peer_ip, s.local_ip, 28);
        inbound[14..42].copy_from_slice(&q);
        assert_eq!(decode_frame(&s, &inbound).unwrap(), q);
        inbound[59] = 1;
        assert!(decode_frame(&s, &inbound).is_err());
    }
    #[test]
    fn rejects_invalid_headers_fragments_macs_lengths_and_checksum() {
        let s = spec();
        let p = packet(s.local_ip, s.peer_ip, 40);
        assert!(encode_packet(&s, &p).is_ok());
        for (idx, val) in [(0, 0x46), (8, 0), (9, 0), (10, 1), (12, 11)] {
            let mut x = p.clone();
            x[idx] = val;
            assert!(encode_packet(&s, &x).is_err());
        }
        let mut x = p.clone();
        x[6] = 0x20;
        checksum(&mut x);
        assert!(encode_packet(&s, &x).is_err());
        let mut x = p.clone();
        x[6] = 0x40;
        checksum(&mut x);
        assert!(encode_packet(&s, &x).is_ok());
        let mut f = encode_packet(&s, &p).unwrap();
        f[0] ^= 1;
        assert!(decode_frame(&s, &f).is_err());
        assert!(decode_frame(&s, &f[..59]).is_err());
    }
    #[test]
    fn spec_denies_wrong_lab_guid_and_mac() {
        let mut s = spec();
        assert!(s.validate().is_ok());
        s.peer_ip = Ipv4Addr::new(8, 8, 8, 8);
        assert!(s.validate().is_err());
        s = spec();
        s.adapter_guid = "12345678-1234-1234-1234-123456789ab-".into();
        assert!(s.validate().is_err());
        s = spec();
        s.local_mac = [1, 0, 0, 0, 0, 1];
        assert!(s.validate().is_err());
    }
}
