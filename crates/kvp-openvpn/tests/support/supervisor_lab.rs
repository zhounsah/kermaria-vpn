//! Préconditions d'exécution de l'essai réel, en espace LAB isolé.
use std::{fs, path::Path, process::Command};

const QUALIFIED_BINARY_SHA256: &str =
    "41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b";

pub fn preflight() -> String {
    assert_eq!(
        std::env::var("KVP_OPENVPN_REAL_VERSION").as_deref(),
        Ok("LAB_ONLY")
    );
    let host_ns = std::env::var("KVP_LAB_HOST_NETNS").expect("namespace hôte requis");
    assert!(host_ns.starts_with("net:[") && host_ns.ends_with(']'));
    assert_ne!(
        fs::read_link("/proc/self/ns/net")
            .unwrap()
            .to_string_lossy(),
        host_ns
    );
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    let mut lo = false;
    for line in interfaces.lines().skip(2) {
        assert_eq!(line.split_once(':').unwrap().0.trim(), "lo");
        lo = true;
    }
    assert!(lo);
    let routes = fs::read_to_string("/proc/net/route").unwrap();
    assert!(routes.lines().next().is_some());
    assert_eq!(
        routes
            .lines()
            .skip(1)
            .filter(|s| !s.trim().is_empty())
            .count(),
        0
    );
    for line in fs::read_to_string("/proc/net/ipv6_route")
        .unwrap()
        .lines()
        .filter(|s| !s.trim().is_empty())
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 10);
        assert_eq!(fields[9], "lo");
        let flags = u32::from_str_radix(fields[8], 16).unwrap();
        assert!(
            flags & 0x200 != 0
                || (fields[0] == "00000000000000000000000000000001" && fields[1] == "80")
        );
    }
    assert!(!Path::new("/dev/net/tun").exists(), "TUN interdit");
    let binary = std::env::var("KVP_OPENVPN_BINARY").expect("binaire requis");
    assert!(Path::new(&binary).is_absolute());
    assert_eq!(
        std::env::var("KVP_OPENVPN_BINARY_SHA256").as_deref(),
        Ok(QUALIFIED_BINARY_SHA256)
    );
    let digest = Command::new("/usr/bin/sha256sum")
        .arg("--")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(digest.status.success());
    assert_eq!(
        std::str::from_utf8(&digest.stdout)
            .unwrap()
            .split_whitespace()
            .next(),
        Some(QUALIFIED_BINARY_SHA256)
    );
    binary
}
