//! Opt-in real wg + kernel test. No fixture can satisfy this test.
#![cfg(target_os = "linux")]
use kvp_wireguard::linux_lab_adapter::{sealed_wg_image, LinuxLabPair};
use std::{io::Read, path::PathBuf};

// Independently qualified Ubuntu wireguard-tools 1.0.20250521-1ubuntu1.
const HASH: &str = "8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4";

#[test]
#[ignore = "LAB_ONLY: root, loaded WireGuard kernel module and verified external wg required"]
fn real_kernel_pair_traffic_and_verified_teardown() {
    assert_eq!(
        std::env::var("KVP_WG_NATIVE_ADAPTER").as_deref(),
        Ok("LAB_ONLY")
    );
    let path = PathBuf::from(std::env::var_os("KVP_WG_LAB_BINARY").expect("external wg required"));
    let mut image = Vec::new();
    std::fs::File::open(path)
        .expect("external wg unavailable")
        .take(2_000_001)
        .read_to_end(&mut image)
        .expect("external wg unreadable");
    let mut expected = [0u8; 32];
    for (i, byte) in expected.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&HASH[2 * i..2 * i + 2], 16).unwrap();
    }
    // Read-only provenance check then sealed immutable FD, even on drvfs. The
    // hash above, not the untrusted artifact's own digest, is the authority.
    let wg = sealed_wg_image(&image, &expected).expect("external wg digest mismatch");
    let mut pair = LinuxLabPair::start_sealed(wg, &expected, "LAB_ONLY").expect("LAB setup failed");
    let traffic = pair.exercise().expect("actual WireGuard traffic failed");
    assert_eq!(traffic.correlated_handshakes, 2);
    assert!(traffic.bidirectional_transfer && traffic.bidirectional_icmp);
    let teardown = pair
        .close()
        .expect("teardown incomplete, qualification refused");
    assert!(teardown.verified());
    println!("native_adapter handshakes=2 icmp=bidirectional transfer=bidirectional teardown=verified admission=closed");
}
