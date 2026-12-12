//! Essais natifs distincts des fixtures ; aucun état Connected du produit.
#![cfg(all(target_os = "linux", feature = "lab-probe"))]
use std::{path::Path, process::Command};

fn native(fault: &str, refusal: Option<&str>) {
    assert_eq!(
        std::env::var("KVP_OPENVPN_RUST_ACTIVE").as_deref(),
        Ok("LAB_ONLY")
    );
    let output = Command::new("/usr/bin/timeout")
        .args([
            "--signal=TERM",
            "--kill-after=8s",
            "75s",
            "/usr/bin/python3",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/rust_active_lab.py"))
        .arg(env!("CARGO_BIN_EXE_kvp-openvpn-active-lab"))
        .arg(fault)
        .output()
        .expect("outils LAB Linux requis");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    print!("{stdout}");
    assert!(
        stdout.contains("rollback_verified=true material_removed=true"),
        "{stderr}"
    );
    if let Some(reason) = refusal {
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(reason), "{stderr}");
        if fault == "active-expiry" {
            assert!(stdout
                .contains("active_traffic_before_expiry=true tls13=true icmp_each_direction=2/2"));
        } else {
            assert!(!stdout.contains("icmp_each_direction="));
        }
        println!("LAB_ONLY fault={fault} refusal_verified=true");
    } else {
        assert!(output.status.success(), "{stderr}");
        assert!(stdout.contains(
            "tls=1.3 handshakes=2 tun_owned=2 icmp_each_direction=2/2 product_admission=false"
        ));
        assert!(stdout.contains("rust_active=true management_python=false"));
    }
}

#[test]
fn active_binary_requires_opt_in_before_loading_any_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_kvp-openvpn-active-lab"))
        .env_remove("KVP_OPENVPN_RUST_ACTIVE")
        .args(["/absent"; 6])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"LAB_ONLY rust_active_refused=true\n");
}

#[test]
#[ignore = "LAB_ONLY, root, namespaces neufs, OpenSSL et OpenVPN Community épinglé"]
fn rust_signed_authority_tls13_tun_icmp_and_teardown() {
    native("none", None);
}

#[test]
#[ignore = "LAB_ONLY : refus signés et défauts de processus réels, avec rollback"]
fn rust_authority_and_native_failures_roll_back() {
    for (fault, reason) in [
        ("tampered-signature", "authority-refused"),
        ("wrong-signer", "authority-refused"),
        ("expired", "authority-refused"),
        ("route-grant", "authority-refused"),
        ("dns-grant", "authority-refused"),
        ("namespace-grant", "authority-refused"),
        ("cert-grant", "authority-refused"),
        ("config-injection", "authority-refused"),
        ("replay", "authority-refused"),
        ("after-server", "injected-after-server"),
        ("after-routes", "injected-after-routes"),
        ("wrong-peer", "wrong-peer-rejected"),
        ("backend-exit", "backend-exited"),
        ("expiry", "signed-lease-expired"),
        ("no-client", "rust-handshake-deadline"),
        ("key-mismatch", "authority-refused"),
        ("tampered-config", "authority-refused"),
        ("controller-eof", "controller-eof-stopped"),
        ("active-expiry", "active-signed-lease-expired"),
        ("unqualified-binary", "authority-refused"),
    ] {
        native(fault, Some(reason));
    }
}
