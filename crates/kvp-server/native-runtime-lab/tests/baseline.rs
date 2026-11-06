//! Opt-in natif : dérives étrangères réelles, aucun double de backend.
#![cfg(target_os = "linux")]
use kvp_server::provider_runtime::HeldBackend;
use kvp_server_native_runtime_lab::{HoldIdentity, NativeHeld};
use std::{fs, os::fd::AsRawFd, path::Path, process::Command};

fn ip(args: &[&str]) -> Vec<u8> {
    let output = Command::new("/usr/sbin/ip").args(args).output().unwrap();
    assert!(output.status.success());
    output.stdout
}

#[test]
#[ignore = "requires qualified OpenVPN, root private namespaces, private resolver and LAB_ONLY opt-in"]
fn native_baseline_drift_preserved_and_cleanup_failure_sticky() {
    let kind = std::env::var("KVPN_NATIVE_DRIFT_KIND").unwrap();
    assert!(matches!(
        kind.as_str(),
        "route" | "rule" | "address" | "resolver" | "stop_only" | "namespace"
    ));
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.example".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut held = NativeHeld::launch(
        Path::new(&std::env::var("KVPN_NATIVE_OPENVPN_IMAGE").unwrap()),
        &std::env::var("KVPN_NATIVE_OPENVPN_SHA256").unwrap(),
        dir.path(),
        HoldIdentity {
            certificate_der: cert.der(),
            private_key_pkcs8_der: &key.serialize_der(),
        },
    )
    .unwrap();
    let pid = held.observe_held().unwrap();
    if kind == "namespace" {
        // Le thread de test quitte uniquement le namespace privé du runner.
        // Les autres threads restent dans ce dernier : /proc/self est insuffisant.
        let original = fs::File::open("/proc/thread-self/ns/net").unwrap();
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        assert!(held.observe_held().is_err());
        assert!(held.stop().is_err());
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert_eq!(
            unsafe { libc::setns(original.as_raw_fd(), libc::CLONE_NEWNET) },
            0
        );
        assert!(held.stop().is_err());
        return;
    }
    let original_resolver = fs::read("/etc/resolv.conf").unwrap();
    let injected = match kind.as_str() {
        "route" | "stop_only" => {
            ip(&[
                "route",
                "add",
                "blackhole",
                "198.18.0.77/32",
                "table",
                "4242",
            ]);
            ip(&["-j", "route", "show", "table", "4242"])
        }
        "rule" => {
            ip(&["rule", "add", "priority", "1234", "lookup", "4242"]);
            ip(&["-j", "rule", "show"])
        }
        "address" => {
            ip(&["address", "add", "198.18.0.77/32", "dev", "lo"]);
            ip(&["-j", "address", "show"])
        }
        "resolver" => {
            // Le runner monte ce fichier privé avant tout lancement du test.
            assert_eq!(
                std::env::var("KVPN_PRIVATE_RESOLVER_LAB").as_deref(),
                Ok("LAB_ONLY")
            );
            let changed = [original_resolver.as_slice(), b"# injected drift LAB_ONLY\n"].concat();
            fs::write("/etc/resolv.conf", &changed).unwrap();
            changed
        }
        _ => unreachable!(),
    };
    if kind != "stop_only" {
        assert!(held.observe_held().is_err());
    }
    assert!(held.stop().is_err());
    assert!(held.stop().is_err());
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    let remaining = match kind.as_str() {
        "route" | "stop_only" => ip(&["-j", "route", "show", "table", "4242"]),
        "rule" => ip(&["-j", "rule", "show"]),
        "address" => ip(&["-j", "address", "show"]),
        "resolver" => fs::read("/etc/resolv.conf").unwrap(),
        _ => unreachable!(),
    };
    assert_eq!(
        remaining, injected,
        "l'adaptateur a touché un objet étranger"
    );
    // L'injecteur retire uniquement son propre défaut, après preuve de conservation.
    // Ce retour au baseline ne doit jamais blanchir le stop précédemment refusé.
    match kind.as_str() {
        "route" | "stop_only" => {
            ip(&[
                "route",
                "del",
                "blackhole",
                "198.18.0.77/32",
                "table",
                "4242",
            ]);
        }
        "rule" => {
            ip(&["rule", "del", "priority", "1234", "lookup", "4242"]);
        }
        "address" => {
            ip(&["address", "del", "198.18.0.77/32", "dev", "lo"]);
        }
        "resolver" => fs::write("/etc/resolv.conf", original_resolver).unwrap(),
        _ => unreachable!(),
    }
    assert!(held.stop().is_err());
    assert!(held.observe_held().is_err());
}
