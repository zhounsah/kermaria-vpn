use kvp_policy::{RevisionStore, VerifiedPolicy};
use kvp_wireguard::{
    proof::{verify_binding, Denial},
    Peer, Prefix,
};
use ring::{
    digest,
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;

fn fingerprint() -> String {
    digest::digest(&digest::SHA256, &[1])
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn policy(revoked: bool) -> VerifiedPolicy {
    let thumb = fingerprint();
    let mut document = json!({
        "version": 2, "lab_only": true, "organization_id": "org-a",
        "revision": 2, "issued_at": 10, "expires_at": 100,
        "max_sessions": 4, "queue_capacity": 4,
        "bindings": [{"certificate_der":[1], "organization_id":"org-a", "hub_id":"hub-a",
          "port_id":1, "vlan_id":10, "source_mac":[2,0,0,0,0,1]},
          {"certificate_der":[2], "organization_id":"org-a", "hub_id":"hub-b",
          "port_id":2, "vlan_id":10, "source_mac":[2,0,0,0,0,2]}],
        "rules": [
          {"organization_id":"org-a","hub_id":"hub-a","from_port":1,"to_port":100},
          {"organization_id":"org-a","hub_id":"hub-a","from_port":100,"to_port":1}
        ],
        "revoked_subjects":[],
        "router": {
          "interfaces":[
            {"id":"a","hub_id":"hub-a","port_id":100,"vlan_id":10,
             "address":"10.1.0.1","network":"10.1.0.0","prefix":24,
             "mac":[2,0,0,0,1,1],"mtu":1500,
             "neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]}]},
            {"id":"b","hub_id":"hub-b","port_id":200,"vlan_id":10,
             "address":"10.2.0.1","network":"10.2.0.0","prefix":24,
             "mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}
          ],
          "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],
          "client_networks":[{"hub_id":"hub-a","port_id":1,
            "certificate_sha256":thumb,
            "routes":[{"prefix":"10.2.0.0/24","next_hop":"10.1.0.1"}],"dns":[]}]
        }
    });
    if revoked {
        document["revoked_subjects"] = json!([thumb]);
        document["router"]["client_networks"] = json!([]);
    }
    let bytes = serde_json::to_vec(&document).unwrap();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revision");
    std::fs::write(&path, []).unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[4; 32]).unwrap();
    VerifiedPolicy::verify_and_commit(
        &bytes,
        signer.sign(&bytes).as_ref(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store,
    )
    .unwrap()
}

fn peer(org: &str, network: &str) -> Peer {
    let route = Prefix::new(network.parse().unwrap(), 24).unwrap();
    Peer::propose(org, [3; 32], vec![route], org, &[route]).unwrap()
}
#[test]
fn refuses_missing_signed_wireguard_key_binding() {
    let p = policy(false);
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[1], "hub-a", 1, 20),
        Denial::MissingWireGuardBindingAndRevocation
    );
}
#[test]
fn refuses_cross_org_revoked_identity_and_ungranted_routes() {
    let p = policy(false);
    assert_eq!(
        verify_binding(&p, &peer("org-b", "10.2.0.0"), &[1], "hub-a", 1, 20),
        Denial::OrganizationMismatch
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.3.0.0"), &[1], "hub-a", 1, 20),
        Denial::RouteNotGranted
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[2], "hub-a", 1, 20),
        Denial::PrincipalNotBound
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[1], "hub-a", 1, 100),
        Denial::PolicyTime
    );
    assert_eq!(
        verify_binding(&p, &peer("org-a", "10.2.0.0"), &[], "hub-a", 1, 20),
        Denial::InvalidRequest
    );
    let revoked = policy(true);
    assert_eq!(
        verify_binding(&revoked, &peer("org-a", "10.2.0.0"), &[1], "hub-a", 1, 20),
        Denial::PrincipalRevoked
    );
}

#[test]
fn altered_signed_policy_is_rejected_before_proof_check() {
    let verified = policy(false);
    let mut document = verified.document().to_vec();
    document.push(b' ');
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revision");
    std::fs::write(&path, []).unwrap();
    let mut store =
        RevisionStore::open(&path, "org-a", signer.public_key().as_ref(), &[4; 32]).unwrap();
    assert!(VerifiedPolicy::verify_and_commit(
        &document,
        verified.signature(),
        signer.public_key().as_ref(),
        "org-a",
        20,
        &mut store
    )
    .is_err());
}

use base64::{engine::general_purpose::STANDARD, Engine};
use kvp_wireguard::proof::{
    verify_signed_binding, Candidate, CurrentPolicyAndReplayGuard, GuardError, ProofError,
    ProofRequest, SIGNING_DOMAIN,
};

#[derive(Default)]
struct Guard {
    current_policy: [u8; 32],
    revision: u64,
    hash: [u8; 32],
    unavailable: bool,
}
impl CurrentPolicyAndReplayGuard for Guard {
    fn check_and_commit(
        &mut self,
        org: &str,
        principal: &str,
        policy_hash: &[u8; 32],
        revision: u64,
        grant_hash: &[u8; 32],
    ) -> Result<(), GuardError> {
        if self.unavailable
            || org != "org-a"
            || principal != "principal-a"
            || policy_hash != &self.current_policy
            || revision < self.revision
            || (revision == self.revision && grant_hash != &self.hash)
        {
            return Err(GuardError);
        }
        self.revision = revision;
        self.hash = *grant_hash;
        Ok(())
    }
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut result = [0; 32];
    result.copy_from_slice(digest::digest(&digest::SHA256, bytes).as_ref());
    result
}
fn hex(bytes: &[u8]) -> String {
    hash(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
fn grant(p: &VerifiedPolicy) -> serde_json::Value {
    json!({"version":1,"lab_only":true,"organization":"org-a","principal":"principal-a",
        "certificate_sha256":fingerprint(),"public_key":STANDARD.encode([3;32]),
        "policy_sha256":hex(p.document()),"policy_revision":2,"revision":1,
        "issued_at":10,"expires_at":90,"revoked":false,"hub":"hub-a","port":1,
        "allowed_ips":["10.2.0.0/24"],
        "acl":[{"from_port":1,"to_port":100},{"from_port":100,"to_port":1}]})
}
fn signed(value: &serde_json::Value, signer: &Ed25519KeyPair) -> (Vec<u8>, Vec<u8>) {
    let bytes = serde_json::to_vec(value).unwrap();
    let mut message = SIGNING_DOMAIN.to_vec();
    message.extend_from_slice(&bytes);
    let signature = signer.sign(&message).as_ref().to_vec();
    (bytes, signature)
}
fn signing_key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[55; 32]).unwrap()
}
fn signer_public(signer: &Ed25519KeyPair) -> [u8; 32] {
    signer.public_key().as_ref().try_into().unwrap()
}
fn request<'a>(p: &'a VerifiedPolicy, peer: &'a Peer, key: &'a [u8; 32]) -> ProofRequest<'a> {
    ProofRequest {
        policy: p,
        peer,
        principal: "principal-a",
        certificate_der: &[1],
        hub: "hub-a",
        port: 1,
        now: 20,
        trusted_signer: key,
    }
}
#[test]
fn signed_candidate_then_revocation_blocks_replay_and_equivocation() {
    let p = policy(false);
    let peer = peer("org-a", "10.2.0.0");
    let signer = signing_key();
    let key = signer_public(&signer);
    let req = request(&p, &peer, &key);
    let mut guard = Guard {
        current_policy: hash(p.document()),
        ..Default::default()
    };
    let mut value = grant(&p);
    let (first, sig) = signed(&value, &signer);
    let expected = Ok(Candidate {
        policy_revision: 2,
        grant_revision: 1,
        expires_at: 90,
    });
    assert_eq!(
        verify_signed_binding(&req, &first, &sig, &mut guard),
        expected
    );
    assert_eq!(
        verify_signed_binding(&req, &first, &sig, &mut guard),
        expected
    );
    value["revision"] = json!(2);
    value["revoked"] = json!(true);
    let (revoked, revoked_sig) = signed(&value, &signer);
    assert_eq!(
        verify_signed_binding(&req, &revoked, &revoked_sig, &mut guard),
        Err(ProofError::KeyRevoked)
    );
    assert_eq!(guard.revision, 2);
    // Reconstruct the double from its stored state to model a restart; this is
    // not proof of durable storage or crash recovery in a real authority.
    let mut restarted = Guard {
        current_policy: guard.current_policy,
        revision: guard.revision,
        hash: guard.hash,
        unavailable: false,
    };
    assert_eq!(
        verify_signed_binding(&req, &first, &sig, &mut restarted),
        Err(ProofError::ReplayOrAuthorityUnavailable)
    );
    assert_eq!(
        verify_signed_binding(&req, &first, &sig, &mut guard),
        Err(ProofError::ReplayOrAuthorityUnavailable)
    );
    value["revoked"] = json!(false);
    let (equivocation, eqsig) = signed(&value, &signer);
    assert_eq!(
        verify_signed_binding(&req, &equivocation, &eqsig, &mut guard),
        Err(ProofError::ReplayOrAuthorityUnavailable)
    );
}
#[test]
fn signed_grant_rejects_tampering_missing_fields_scope_policy_acl_expiry() {
    let p = policy(false);
    let peer = peer("org-a", "10.2.0.0");
    let signer = signing_key();
    let key = signer_public(&signer);
    let req = request(&p, &peer, &key);
    let mut guard = Guard {
        current_policy: hash(p.document()),
        ..Default::default()
    };
    let (mut bytes, sig) = signed(&grant(&p), &signer);
    bytes.push(b' ');
    assert_eq!(
        verify_signed_binding(&req, &bytes, &sig, &mut guard),
        Err(ProofError::InvalidSignature)
    );
    let wrong = signer_public(&Ed25519KeyPair::from_seed_unchecked(&[56; 32]).unwrap());
    assert_eq!(
        verify_signed_binding(
            &request(&p, &peer, &wrong),
            &signed(&grant(&p), &signer).0,
            &sig,
            &mut guard
        ),
        Err(ProofError::InvalidSignature)
    );
    for (field, value, expected) in [
        ("organization", json!("org-b"), ProofError::ScopeMismatch),
        ("principal", json!("principal-b"), ProofError::ScopeMismatch),
        ("certificate_sha256", json!("00"), ProofError::ScopeMismatch),
        (
            "public_key",
            json!(STANDARD.encode([4; 32])),
            ProofError::ScopeMismatch,
        ),
        ("policy_sha256", json!("00"), ProofError::PolicyMismatch),
        ("policy_revision", json!(3), ProofError::PolicyMismatch),
        ("expires_at", json!(20), ProofError::InvalidTime),
        (
            "allowed_ips",
            json!(["10.3.0.0/24"]),
            ProofError::ScopeMismatch,
        ),
        (
            "acl",
            json!([{"from_port":1,"to_port":100}]),
            ProofError::AclMismatch,
        ),
    ] {
        let mut v = grant(&p);
        v[field] = value;
        let (doc, sig) = signed(&v, &signer);
        assert_eq!(
            verify_signed_binding(&req, &doc, &sig, &mut guard),
            Err(expected),
            "{field}"
        );
    }
    let mut v = grant(&p);
    v.as_object_mut().unwrap().remove("revoked");
    let (doc, sig) = signed(&v, &signer);
    assert_eq!(
        verify_signed_binding(&req, &doc, &sig, &mut guard),
        Err(ProofError::InvalidDocument)
    );
    assert_eq!(guard.revision, 0);
}
#[test]
fn guard_and_revoked_principal_fail_closed() {
    let p = policy(false);
    let peer = peer("org-a", "10.2.0.0");
    let signer = signing_key();
    let key = signer_public(&signer);
    let req = request(&p, &peer, &key);
    let (doc, sig) = signed(&grant(&p), &signer);
    let mut guard = Guard {
        current_policy: hash(p.document()),
        unavailable: true,
        ..Default::default()
    };
    assert_eq!(
        verify_signed_binding(&req, &doc, &sig, &mut guard),
        Err(ProofError::ReplayOrAuthorityUnavailable)
    );
    guard.unavailable = false;
    guard.current_policy = [0; 32];
    assert_eq!(
        verify_signed_binding(&req, &doc, &sig, &mut guard),
        Err(ProofError::ReplayOrAuthorityUnavailable)
    );
    let revoked = policy(true);
    let req_revoked = request(&revoked, &peer, &key);
    let (doc, sig) = signed(&grant(&revoked), &signer);
    assert_eq!(
        verify_signed_binding(&req_revoked, &doc, &sig, &mut guard),
        Err(ProofError::ExistingPolicy(Denial::PrincipalRevoked))
    );
}
