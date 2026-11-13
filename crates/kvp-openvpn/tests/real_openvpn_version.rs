//! Test opt-in LAB_ONLY d'un binaire externe déjà qualifié, jamais du code embarqué.
#![cfg(target_os = "linux")]
use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "exige LAB_ONLY, binaire vérifié et espace de noms réseau isolé"]
fn official_openvpn_version_in_isolated_namespace() {
    assert_eq!(
        std::env::var("KVP_OPENVPN_REAL_VERSION").as_deref(),
        Ok("LAB_ONLY")
    );
    let host_ns = std::env::var("KVP_LAB_HOST_NETNS").expect("namespace hôte requis");
    assert!(host_ns.starts_with("net:[") && host_ns.ends_with(']'));
    let current_ns = fs::read_link("/proc/self/ns/net").expect("namespace courant");
    assert_ne!(
        current_ns.to_string_lossy(),
        host_ns,
        "namespace réseau hôte interdit"
    );
    let devices = fs::read_to_string("/proc/net/dev").expect("interfaces indisponibles");
    let mut loopback = false;
    for line in devices.lines().skip(2) {
        let name = line.split_once(':').expect("interface mal formée").0.trim();
        assert_eq!(name, "lo", "interface non loopback interdite");
        loopback = true;
    }
    assert!(loopback);
    let routes = fs::read_to_string("/proc/net/route").expect("routes IPv4 indisponibles");
    assert!(
        routes.lines().next().is_some(),
        "table IPv4 vide ou invalide"
    );
    assert_eq!(
        routes
            .lines()
            .skip(1)
            .filter(|line| !line.trim().is_empty())
            .count(),
        0,
        "route IPv4 interdite"
    );
    let routes6 = fs::read_to_string("/proc/net/ipv6_route").expect("routes IPv6 indisponibles");
    for line in routes6.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!(fields.len(), 10, "route IPv6 mal formée");
        assert_eq!(fields[9], "lo", "route IPv6 hors loopback interdite");
        let flags = u32::from_str_radix(fields[8], 16).expect("drapeaux IPv6 invalides");
        let rejected = flags & 0x200 != 0; // RTF_REJECT
        let loopback_host = fields[0] == "00000000000000000000000000000001" && fields[1] == "80";
        assert!(
            rejected || loopback_host,
            "route IPv6 active non locale interdite"
        );
    }

    let binary = std::env::var("KVP_OPENVPN_BINARY").expect("binaire LAB_ONLY requis");
    assert!(Path::new(&binary).is_absolute());
    let expected =
        std::env::var("KVP_OPENVPN_BINARY_SHA256").expect("empreinte du binaire requise");
    assert_eq!(expected.len(), 64);
    assert!(expected
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let digest = Command::new("/usr/bin/sha256sum")
        .arg("--")
        .arg(&binary)
        .output()
        .expect("sha256sum absent");
    assert!(digest.status.success());
    let digest_text = std::str::from_utf8(&digest.stdout).expect("sortie SHA-256 invalide");
    assert_eq!(
        digest_text.split_whitespace().next(),
        Some(expected.as_str())
    );
    let output = Command::new("/usr/bin/timeout")
        .arg("5s")
        .arg(&binary)
        .arg("--version")
        .output()
        .expect("échec exécution --version");
    assert!(output.status.success(), "--version a échoué ou expiré");
    let version = std::str::from_utf8(&output.stdout).expect("version non UTF-8");
    assert!(
        version
            .lines()
            .next()
            .is_some_and(|s| s.starts_with("OpenVPN 2.7.8 ")),
        "version attendue absente"
    );
    assert!(
        version.contains("enable_management=yes"),
        "management non compilé"
    );
}
