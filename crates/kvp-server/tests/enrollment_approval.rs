use base64::Engine as _;
use kvp_policy::{Binding, Policy};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn approval_recovers_after_publication_interruption() {
    exercise_approval(false);
}

#[test]
fn approval_accepts_pkcs8_v1_and_rejects_wrong_public_key() {
    exercise_approval(true);
}

fn exercise_approval(v1: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (key, key_doc) = if v1 {
        // RFC 8410 PrivateKeyInfo, matching Python cryptography's PKCS#8 DER.
        let mut seed = [0u8; 32];
        SystemRandom::new().fill(&mut seed).unwrap();
        let key = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&seed);
        assert!(Ed25519KeyPair::from_pkcs8(&der).is_err());
        (key, der)
    } else {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        (
            Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
            doc.as_ref().to_vec(),
        )
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let policy = Policy {
        version: 2,
        lab_only: true,
        organization_id: "org-a".into(),
        revision: 1,
        issued_at: now - 5,
        expires_at: now + 500,
        max_sessions: 4,
        queue_capacity: 4,
        bindings: vec![Binding {
            certificate_der: vec![1],
            organization_id: "org-a".into(),
            hub_id: "hub".into(),
            port_id: 1,
            vlan_id: 10,
            source_mac: [2, 0, 0, 0, 0, 1],
            max_unicast_frames_per_second: None,
        }],
        rules: vec![],
        revoked_subjects: vec![],
        router: None,
        ethernet_segments: Vec::new(),
        local_account_freshness: Vec::new(),
        ip_access_rules: None,
        peer_unicast_quotas: Vec::new(),
    };
    let doc = serde_json::to_vec(&policy).unwrap();
    let cert_key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.test".into()])
        .unwrap()
        .self_signed(&cert_key)
        .unwrap();
    let cert_der = cert.der().as_ref();
    let request = serde_json::json!({"organization":"org-a", "hubId":"hub", "portId":2, "vlanId":10,
        "clientId":"client-a", "mac":"02:00:00:00:00:02", "certificateThumbprint":kvp_policy::fingerprint(cert_der),
        "certificateDerBase64":base64::engine::general_purpose::STANDARD.encode(cert_der),
        "acl":[{"fromPort":1,"toPort":2},{"fromPort":2,"toPort":1}],
        "idempotencyKey":"491a568f-bec0-4924-badd-94c5fa0b8caa", "reasonHash":"a".repeat(64)});
    for (name, bytes) in [
        ("request", serde_json::to_vec(&request).unwrap()),
        ("policy", doc.clone()),
        ("signature", key.sign(&doc).as_ref().to_vec()),
        ("public", key.public_key().as_ref().to_vec()),
        ("private", key_doc),
        ("journal", vec![]),
        ("secret", vec![7; 32]),
    ] {
        fs::write(dir.path().join(name), bytes).unwrap();
    }
    let expiry = (now + 1000).to_string();
    let invoke = || {
        Command::new(env!("CARGO_BIN_EXE_kvp-enrollment-approve-lab"))
            .current_dir(dir.path())
            .args([
                "request",
                "policy",
                "signature",
                "public",
                "private",
                "journal",
                "secret",
                &expiry,
                "out",
                "out.sig",
            ])
            .output()
            .unwrap()
    };
    // Even a valid signature cannot authorize an expired base policy.
    let mut expired = policy.clone();
    expired.expires_at = now - 1;
    let expired_doc = serde_json::to_vec(&expired).unwrap();
    fs::write(dir.path().join("policy"), &expired_doc).unwrap();
    fs::write(
        dir.path().join("signature"),
        key.sign(&expired_doc).as_ref(),
    )
    .unwrap();
    assert!(!invoke().status.success());
    assert_eq!(fs::metadata(dir.path().join("journal")).unwrap().len(), 0);
    fs::write(dir.path().join("policy"), &doc).unwrap();
    fs::write(dir.path().join("signature"), [0u8; 64]).unwrap();
    assert!(!invoke().status.success());
    assert_eq!(fs::metadata(dir.path().join("journal")).unwrap().len(), 0);
    fs::write(dir.path().join("signature"), key.sign(&doc).as_ref()).unwrap();
    if v1 {
        fs::write(dir.path().join("public"), [42u8; 32]).unwrap();
        let rejected = invoke();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("clé publique différente"));
        assert!(!dir.path().join("out").exists());
        assert_eq!(fs::metadata(dir.path().join("journal")).unwrap().len(), 0);
        fs::write(dir.path().join("public"), key.public_key().as_ref()).unwrap();
    }
    let first = invoke();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let signed_policy = fs::read(dir.path().join("out")).unwrap();
    let signed_signature = fs::read(dir.path().join("out.sig")).unwrap();
    // A pending sealed artifact cannot bypass base-signature verification.
    fs::write(dir.path().join("signature"), [0u8; 64]).unwrap();
    assert!(!invoke().status.success());
    fs::write(dir.path().join("signature"), key.sign(&doc).as_ref()).unwrap();
    fs::remove_file(dir.path().join("out.sig")).unwrap();
    let retry = invoke();
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(fs::read(dir.path().join("out")).unwrap(), signed_policy);
    assert_eq!(
        fs::read(dir.path().join("out.sig")).unwrap(),
        signed_signature
    );
    let journal = fs::read_to_string(dir.path().join("journal")).unwrap();
    let first_record = journal.lines().next().unwrap();
    fs::write(dir.path().join("journal"), format!("{first_record}\n")).unwrap();
    fs::remove_file(dir.path().join("out")).unwrap();
    fs::remove_file(dir.path().join("out.sig")).unwrap();
    let before_commit = invoke();
    assert!(
        before_commit.status.success(),
        "{}",
        String::from_utf8_lossy(&before_commit.stderr)
    );
    assert_eq!(fs::read(dir.path().join("out")).unwrap(), signed_policy);
    assert_eq!(
        fs::read(dir.path().join("out.sig")).unwrap(),
        signed_signature
    );
    let mut altered = request.clone();
    altered["clientId"] = "different".into();
    fs::write(
        dir.path().join("request"),
        serde_json::to_vec(&altered).unwrap(),
    )
    .unwrap();
    assert!(!invoke().status.success());
}
