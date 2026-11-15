#![cfg(windows)]
use kvp_transport_quic::windows_chain::probe_exclusive_crls;
use std::{env, fs, path::Path};
#[test]
#[ignore = "requires public DER generated with generate_cryptoapi_fixtures.py and KVP_CRYPTOAPI_FIXTURES"]
fn cryptoapi_memory_store_fixture_observations() {
    let dir = env::var("KVP_CRYPTOAPI_FIXTURES")
        .expect("set KVP_CRYPTOAPI_FIXTURES to generated public DER directory");
    let read = |name: &str| fs::read(Path::new(&dir).join(name)).unwrap();
    let (root, leaf, base, base_only, base_revoked, delta, revoked, expired) = (
        read("root.der"),
        read("leaf.der"),
        read("base.der"),
        read("base-only.der"),
        read("base-revoked.der"),
        read("delta.der"),
        read("delta-revoked.der"),
        read("delta-expired.der"),
    );
    for (name, b, d, accepted) in [
        ("base_only", &base_only, None, true),
        ("base_revoked", &base_revoked, None, false),
        ("delta_valid", &base, Some(delta.as_slice()), true),
        ("delta_missing", &base, None, false),
        ("delta_revoked", &base, Some(revoked.as_slice()), false),
        ("delta_expired", &base, Some(expired.as_slice()), false),
    ] {
        let result = probe_exclusive_crls(&leaf, &root, b, d);
        println!("{name}: {result:?}");
        assert_eq!(result.accepted, accepted, "unexpected result for {name}");
        assert_eq!(result.delta_required, name.starts_with("delta_"));
        if accepted {
            assert_eq!(result.trust_error, 0);
            assert!(result.base_sha256.is_some());
        }
        if name == "delta_valid" {
            assert!(result.delta_sha256.is_some());
        }
    }
    let wrong_root = read("wrong-root.der");
    let leaf_freshest = read("leaf-freshest.der");
    let result = probe_exclusive_crls(&leaf_freshest, &root, &base_only, None);
    println!("leaf_freshest_delta_missing: {result:?}");
    assert!(result.delta_required, "leaf FreshestCRL must require delta");
    assert!(!result.accepted, "missing delta must fail closed");
    let result = probe_exclusive_crls(&leaf, &wrong_root, &base, None);
    println!("wrong_root: {result:?}");
    assert!(!result.accepted);
    for name in ["base-expired.der", "base-bad-signature.der"] {
        let result = probe_exclusive_crls(&leaf, &root, &read(name), None);
        println!("{name}: {result:?}");
        assert!(!result.accepted, "{name} must fail closed");
    }
    let mut malformed = delta.clone();
    malformed[0] = 0;
    let result = probe_exclusive_crls(&leaf, &root, &base, Some(&malformed));
    println!("malformed_delta: {result:?}");
    assert!(!result.accepted);
}
