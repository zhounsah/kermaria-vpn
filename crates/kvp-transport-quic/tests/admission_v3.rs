use kvp_transport_quic::{encode_admission_v3, AdmissionBindingV3};

fn valid<'a>() -> AdmissionBindingV3<'a> {
    AdmissionBindingV3 {
        nonce: [1; 16],
        mac: [2, 0, 0, 0, 0, 1],
        vlan: 10,
        port: 7,
        revision: 2,
        expires_at: 99,
        session_id: [3; 16],
        certificate_sha256: [4; 32],
        organization_id: "org-a",
        hub_id: "lab",
    }
}

#[test]
fn response_has_exact_network_order_and_scope() {
    let actual = encode_admission_v3(&valid()).unwrap();
    assert_eq!(actual.len(), 110);
    assert_eq!(&actual[..8], b"KVA3\x03\x01\x00\x00");
    assert_eq!(&actual[8..24], &[1; 16]);
    assert_eq!(&actual[24..30], &[2, 0, 0, 0, 0, 1]);
    assert_eq!(&actual[30..32], &10u16.to_be_bytes());
    assert_eq!(&actual[32..36], &7u32.to_be_bytes());
    assert_eq!(&actual[36..44], &2u64.to_be_bytes());
    assert_eq!(&actual[44..52], &99u64.to_be_bytes());
    assert_eq!(&actual[52..68], &[3; 16]);
    assert_eq!(&actual[68..100], &[4; 32]);
    assert_eq!(&actual[100..102], &[5, 3]);
    assert_eq!(&actual[102..], b"org-alab");
}

#[test]
fn invalid_fields_never_generate_success() {
    let mut x = valid();
    x.nonce = [0; 16];
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.session_id = [0; 16];
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.certificate_sha256 = [0; 32];
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.mac = [1, 0, 0, 0, 0, 1];
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.vlan = 4095;
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.port = 0;
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.revision = 0;
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.expires_at = 0;
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.organization_id = "org/a";
    assert!(encode_admission_v3(&x).is_err());
    let mut x = valid();
    x.hub_id = "";
    assert!(encode_admission_v3(&x).is_err());
}
