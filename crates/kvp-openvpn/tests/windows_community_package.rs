#![cfg(windows)]

use kvp_openvpn::{
    windows_community_package::{CommunityPackagePins, VerifiedCommunityPackage},
    windows_probe::Event,
};
use std::{path::PathBuf, time::Duration};

fn pin(name: &str) -> [u8; 32] {
    let source = std::env::var(name).expect("approved package SHA-256 required");
    assert_eq!(source.len(), 64);
    assert!(source.bytes().all(|b| b.is_ascii_hexdigit()));
    std::array::from_fn(|i| u8::from_str_radix(&source[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
#[ignore = "Opt-in version-only probe of a separately approved Community Windows package"]
fn official_community_package_with_exact_dependencies_executes_version_only() {
    let path = PathBuf::from(std::env::var_os("KVP_OPENVPN_WINDOWS_IMAGE").unwrap());
    let mut pins = CommunityPackagePins {
        executable: pin("KVP_OPENVPN_WINDOWS_IMAGE_SHA256"),
        openssl_crypto: pin("KVP_OPENVPN_WINDOWS_CRYPTO_SHA256"),
        openssl_tls: pin("KVP_OPENVPN_WINDOWS_SSL_SHA256"),
        pkcs11: pin("KVP_OPENVPN_WINDOWS_PKCS11_SHA256"),
        vc_runtime: pin("KVP_OPENVPN_WINDOWS_VCRUNTIME_SHA256"),
    };
    let timeout = Duration::from_secs(8);
    let package =
        VerifiedCommunityPackage::open(&path, &pins, timeout).expect("approved package preflight");
    let mut observed = Vec::new();
    package
        .probe_version(timeout, |event| observed.push(event))
        .unwrap();
    assert!(
        matches!(observed.as_slice(), [Event::Started { pid }, Event::Stopped { success: true }] if *pid != 0)
    );
    drop(package);

    pins.openssl_tls[0] ^= 1;
    assert!(VerifiedCommunityPackage::open(&path, &pins, timeout).is_err());
    pins.openssl_tls[0] ^= 1;
    pins.executable[0] ^= 1;
    assert!(VerifiedCommunityPackage::open(&path, &pins, timeout).is_err());
}
