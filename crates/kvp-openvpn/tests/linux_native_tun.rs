//! Banc du vrai OpenVPN externe ; aucune autorité/admission produit n'est raccordée.
#![cfg(target_os = "linux")]
use std::{path::Path, process::Command};

fn script(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/support")
        .join(name)
}

#[test]
fn native_tun_contract_fixtures_without_privileges() {
    let output = Command::new("/usr/bin/python3")
        .arg(script("native_tun_fixtures.py"))
        .output()
        .expect("Python stdlib Linux requis");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    println!("OpenVPN TUN: 8 groupes de fixtures Python réussis, sans tunnel ni certificat.");
}

fn native(fault: &str, refusal: Option<&str>) {
    assert_eq!(
        std::env::var("KVP_OPENVPN_NATIVE_TUN").as_deref(),
        Ok("LAB_ONLY")
    );
    let output = Command::new("/usr/bin/timeout")
        .args([
            "--signal=TERM",
            "--kill-after=8s",
            "75s",
            "/usr/bin/python3",
        ])
        .arg(script("native_tun_lab.py"))
        .arg(fault)
        .output()
        .expect("outils LAB Linux requis");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Le script n'émet que des motifs constants et résultats bornés, jamais le flux management.
    print!("{stdout}");
    assert!(
        stdout.contains("rollback_verified=true material_removed=true"),
        "rollback non prouvé: {stderr}"
    );
    if let Some(reason) = refusal {
        assert_eq!(output.status.code(), Some(1), "échec attendu: {stderr}");
        assert!(stderr.contains(reason), "motif inattendu: {stderr}");
        assert!(!stdout.contains("icmp_each_direction="));
        println!("LAB_ONLY fault={fault} refusal_verified=true");
    } else {
        assert!(output.status.success(), "banc refusé: {stderr}");
        assert!(stdout.contains(
            "tls=1.3 handshakes=2 tun_owned=2 icmp_each_direction=2/2 product_admission=false"
        ));
    }
}

#[test]
#[ignore = "LAB_ONLY opt-in, root, TUN, OpenSSL et binaire externe épinglé requis"]
fn real_tls13_tun_bidirectional_and_verified_teardown() {
    native("none", None);
}

#[test]
#[ignore = "LAB_ONLY : vraies créations/démontages et refus TLS, aucune PKI Kermaria"]
fn real_partial_setup_and_channel_failures_roll_back() {
    for (fault, reason) in [
        ("after-material", "injected-after-material"),
        ("after-server", "injected-after-server"),
        ("after-routes", "injected-after-routes"),
        ("wrong-peer", "wrong-peer-rejected"),
        ("backend-exit", "backend-exited"),
        ("management-loss", "injected-management-loss"),
        ("no-client", "handshake-deadline"),
    ] {
        native(fault, Some(reason));
    }
}
