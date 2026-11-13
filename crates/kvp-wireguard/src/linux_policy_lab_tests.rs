//! Signed fixtures use an ephemeral issuer and fake certificates/anchor/clock.
//! Only explicitly ignored tests create real native namespaces and devices.
use super::*;
use crate::lab_key_registry::{initialize_new_lab, LabRegistry, RegistryError};
use base64::{engine::general_purpose::STANDARD, Engine};
use kvp_policy::{fingerprint, ClientDns, ClientRoute, ProviderProtocol};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

#[derive(Clone)]
struct Anchor(Rc<RefCell<([u8; 32], u64, String, bool)>>);
impl RegistryAnchor for Anchor {
    fn verify_head(&mut self, head: &[u8; 32]) -> Result<(), RegistryError> {
        let state = self.0.borrow();
        if state.3 && &state.0 == head {
            Ok(())
        } else {
            Err(RegistryError)
        }
    }
    fn verify_policy(&mut self, org: &str, revision: u64, hash: &str) -> Result<(), RegistryError> {
        let state = self.0.borrow();
        if state.3 && org == "org-lab" && state.1 == revision && state.2 == hash {
            Ok(())
        } else {
            Err(RegistryError)
        }
    }
    fn advance(
        &mut self,
        before: &[u8; 32],
        after: &[u8; 32],
        org: &str,
        revision: u64,
        hash: &str,
    ) -> Result<(), RegistryError> {
        self.verify_head(before)?;
        self.verify_policy(org, revision, hash)?;
        self.0.borrow_mut().0 = *after;
        Ok(())
    }
}
#[derive(Clone)]
struct Clock(
    Rc<Cell<Option<u64>>>,
    Rc<Cell<usize>>,
    Rc<Cell<Option<usize>>>,
);
impl LabClock for Clock {
    fn now(&mut self) -> Result<u64, ClockUnavailable> {
        self.1.set(self.1.get() + 1);
        if self.2.get().is_some_and(|limit| self.1.get() >= limit) {
            return Ok(100);
        }
        self.0.get().ok_or(ClockUnavailable)
    }
}
fn clock() -> Clock {
    Clock(
        Rc::new(Cell::new(Some(20))),
        Rc::new(Cell::new(0)),
        Rc::new(Cell::new(None)),
    )
}

struct Fixture {
    _tmp: tempfile::TempDir,
    policy: VerifiedPolicy,
    store: RevisionStore,
    lease: LabKeyLease<Anchor>,
    anchor: Anchor,
}
impl Fixture {
    fn new(keys: [[u8; 32]; 2]) -> Self {
        Self::at(keys, 20)
    }
    fn at(keys: [[u8; 32]; 2], now: u64) -> Self {
        let mut bindings: Vec<_> = (1..=2).map(|n| json!({
            "certificate_der":[n], "organization_id":"org-lab", "hub_id":"hub-lab", "port_id":n,
            "vlan_id":10, "source_mac":[2,0,0,0,0,n]
        })).collect();
        bindings.push(json!({"certificate_der":[3],"organization_id":"org-lab",
            "hub_id":"hub-destination","port_id":3,"vlan_id":10,"source_mac":[2,0,0,0,0,3]}));
        let rules: Vec<_> = (1..=2).flat_map(|n| [
            json!({"organization_id":"org-lab","hub_id":"hub-lab","from_port":n,"to_port":100}),
            json!({"organization_id":"org-lab","hub_id":"hub-lab","from_port":100,"to_port":n})
        ]).collect();
        let networks: Vec<_> = (1u8..=2)
            .map(|n| {
                json!({
                    "hub_id":"hub-lab","port_id":n,"certificate_sha256":fingerprint(&[n]),
                    "routes":[{"prefix":format!("10.254.68.{n}/32"),"next_hop":"10.1.0.1"}],"dns":[]
                })
            })
            .collect();
        let grants: Vec<_> = (1u8..=2).map(|n| json!({
            "organization_id":"org-lab", "certificate_sha256":fingerprint(&[n]),
            "hub_id":"hub-lab","port_id":n,"provider_id":"wg-lab","protocol":"wireguard","layer":"l3",
            "wireguard_public_key":STANDARD.encode(keys[usize::from(n)-1]),
            "routes":networks[usize::from(n)-1]["routes"],"dns":[],"policy_revision":2,"policy_expires_at":now+80
        })).collect();
        let doc = json!({"version":2,"lab_only":true,"organization_id":"org-lab","revision":2,
            "issued_at":now-10,"expires_at":now+80,"max_sessions":4,"queue_capacity":4,
            "bindings":bindings,"rules":rules,"revoked_subjects":[],
            "router":{"interfaces":[
                {"id":"a","hub_id":"hub-lab","port_id":100,"vlan_id":10,
                 "address":"10.1.0.1","network":"10.1.0.0","prefix":24,"mac":[2,0,0,0,1,1],"mtu":1500,
                 "neighbors":[{"address":"10.1.0.2","mac":[2,0,0,0,0,1]},{"address":"10.1.0.3","mac":[2,0,0,0,0,2]}]},
                {"id":"b","hub_id":"hub-destination","port_id":200,"vlan_id":10,
                 "address":"10.254.68.254","network":"10.254.68.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,"neighbors":[]}],
                "permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}],"client_networks":networks},
            "provider_grants":grants});
        let signer = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("revision");
        std::fs::write(&path, []).unwrap();
        let mut secret = [0u8; 32];
        SystemRandom::new().fill(&mut secret).unwrap();
        let mut store =
            RevisionStore::open(&path, "org-lab", signer.public_key().as_ref(), &secret).unwrap();
        let bytes = serde_json::to_vec(&doc).unwrap();
        let policy = VerifiedPolicy::verify_and_commit(
            &bytes,
            signer.sign(&bytes).as_ref(),
            signer.public_key().as_ref(),
            "org-lab",
            now,
            &mut store,
        )
        .unwrap();
        let registry_path = tmp.path().join("keys");
        SystemRandom::new().fill(&mut secret).unwrap();
        let head = initialize_new_lab(&registry_path, &secret).unwrap();
        let anchor = Anchor(Rc::new(RefCell::new((
            head,
            2,
            fingerprint(policy.document()),
            true,
        ))));
        let mut registry = LabRegistry::open(&registry_path, &secret, anchor.clone()).unwrap();
        registry.install_verified(&policy, &store, now).unwrap();
        Self {
            _tmp: tmp,
            policy,
            store,
            lease: registry.into_lease().unwrap(),
            anchor,
        }
    }
}
fn requests(policy: &VerifiedPolicy) -> [ProviderRequest<'_>; 2] {
    std::array::from_fn(|i| {
        let grant = &policy.provider_grants()[i];
        ProviderRequest {
            organization_id: "org-lab",
            certificate_der: if i == 0 { &[1] } else { &[2] },
            hub_id: "hub-lab",
            port_id: grant.port_id,
            provider_id: "wg-lab",
            protocol: ProviderProtocol::Wireguard,
            layer: ProviderLayer::L3,
            routes: &grant.routes,
            dns: &grant.dns,
        }
    })
}

#[test]
fn exact_generated_keys_signed_selectors_and_held_registry_are_required() {
    let keys = [[3; 32], [4; 32]]; // public fixture values, not private keys
    let mut fixture = Fixture::new(keys);
    let req = requests(&fixture.policy);
    let peers = peers_for_fixed_lab(keys, &req).unwrap();
    let mut authority = Authority {
        policy: &fixture.policy,
        requests: req,
        store: &fixture.store,
        lease: &mut fixture.lease,
        peers,
        clock: clock(),
        last_now: None,
    };
    assert!(authority.check().is_ok());
    assert!(fixture
        .policy
        .authorize_provider(&authority.requests[0], 20, &fixture.store)
        .is_err());
    authority.peers.swap(0, 1);
    assert_eq!(authority.check().unwrap_err().stage, Stage::PolicyBinding);
}

#[test]
fn configuration_rejects_context_widening_and_route_substitution() {
    let fixture = Fixture::new([[3; 32], [4; 32]]);
    let keys = [[3; 32], [4; 32]];
    for case in 0..10 {
        let mut req = requests(&fixture.policy);
        let routes = [ClientRoute {
            prefix: "10.254.68.0/24".into(),
            next_hop: "10.1.0.1".parse().unwrap(),
        }];
        let dns = [ClientDns {
            suffix: "lab.test".into(),
            servers: vec!["10.254.68.1".parse().unwrap()],
        }];
        match case {
            0 => req[1].organization_id = "other-org",
            1 => req[1].hub_id = "other-hub",
            2 => req[1].provider_id = "other-provider",
            3 => req[1].port_id = req[0].port_id,
            4 => req[1].certificate_der = req[0].certificate_der,
            5 => req[1].layer = ProviderLayer::L2,
            6 => req[1].routes = &routes,
            7 => req[1].routes = &[],
            8 => req[1].dns = &dns,
            _ => req.swap(0, 1),
        }
        assert!(peers_for_fixed_lab(keys, &req).is_err(), "case {case}");
    }
    assert!(peers_for_fixed_lab([[3; 32]; 2], &requests(&fixture.policy)).is_err());
    assert!(peers_for_fixed_lab([[0; 32], [4; 32]], &requests(&fixture.policy)).is_err());
}

#[test]
fn authority_refuses_wrong_certificate_protocol_clock_expiry_and_anchor() {
    for case in 0..7 {
        let mut fixture = Fixture::new([[3; 32], [4; 32]]);
        let mut req = requests(&fixture.policy);
        let peers = peers_for_fixed_lab([[3; 32], [4; 32]], &req).unwrap();
        let time = clock();
        if case == 0 {
            req[0].certificate_der = &[99];
        }
        if case == 1 {
            req[0].protocol = ProviderProtocol::Openvpn;
        }
        let mut authority = Authority {
            policy: &fixture.policy,
            requests: req,
            store: &fixture.store,
            lease: &mut fixture.lease,
            peers,
            clock: time.clone(),
            last_now: None,
        };
        if case >= 2 {
            assert!(authority.check().is_ok());
        }
        match case {
            2 => time.0.set(Some(19)),
            3 => time.0.set(Some(100)),
            4 => time.0.set(None),
            5 => fixture.anchor.0.borrow_mut().3 = false,
            6 => fixture.anchor.0.borrow_mut().1 = 3,
            _ => {}
        }
        assert!(authority.check().is_err(), "case {case}");
    }
}

fn native_preparation() -> PreparedLinuxLabPair {
    use crate::linux_lab_adapter::sealed_wg_image;
    assert_eq!(
        std::env::var("KVP_WG_NATIVE_ADAPTER").as_deref(),
        Ok("LAB_ONLY")
    );
    let image = std::fs::read(
        std::env::var_os("KVP_WG_LAB_BINARY").expect("external verified wg required"),
    )
    .unwrap();
    let hex = "8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4";
    let expected: [u8; 32] =
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
    LinuxLabPair::prepare_sealed(
        sealed_wg_image(&image, &expected).unwrap(),
        &expected,
        "LAB_ONLY",
    )
    .unwrap()
}

#[test]
#[ignore = "LAB_ONLY: real wg/kernel/namespaces; synthetic issuer, certificates and anchor"]
fn native_signed_configuration_traffic_and_verified_rollback() {
    let prepared = native_preparation();
    let now = SystemLabClock.now().unwrap();
    let mut fixture = Fixture::at(prepared.public_keys(), now);
    let mut bound = prepared
        .activate_signed_lab(
            &fixture.policy,
            requests(&fixture.policy),
            &fixture.store,
            &mut fixture.lease,
            SystemLabClock,
        )
        .unwrap();
    let traffic = bound.exercise().unwrap();
    assert_eq!(traffic.correlated_handshakes, 2);
    assert!(traffic.bidirectional_icmp && traffic.bidirectional_transfer);
    assert!(bound.close().unwrap().verified());
    println!("native_signed_lab handshakes=2 icmp=bidirectional teardown=verified authority=fixture admission=closed");
}

#[test]
#[ignore = "LAB_ONLY: real wg/kernel/namespaces and rollback; synthetic authority faults"]
fn native_policy_faults_close_before_configuration_or_traffic() {
    // Every iteration owns new namespaces; there are no retries on existing resources.
    for case in 0..9 {
        let prepared = native_preparation();
        let mut keys = prepared.public_keys();
        if case == 0 {
            keys.swap(0, 1);
        }
        let mut fixture = Fixture::new(keys);
        let time = clock();
        if case == 1 {
            time.0.set(Some(100));
        }
        if case == 6 {
            time.2.set(Some(4));
        } // expires during underlay configuration
        if case == 7 {
            time.2.set(Some(12));
        } // expires with a configured WG device
        let result = prepared.activate_signed_lab(
            &fixture.policy,
            requests(&fixture.policy),
            &fixture.store,
            &mut fixture.lease,
            time.clone(),
        );
        if case <= 1 || case == 6 || case == 7 {
            let error = result.err().expect("wrong key or expired policy must fail");
            assert_eq!(error.stage, Stage::PolicyBinding);
            assert!(error.rollback.verified());
        } else {
            let mut bound = result.unwrap();
            match case {
                2 => time.0.set(Some(100)),
                3 => time.0.set(Some(19)),
                4 => time.0.set(None),
                8 => time.2.set(Some(time.1.get() + 3)), // expires after first native ping
                _ => fixture.anchor.0.borrow_mut().3 = false,
            }
            let error = bound.exercise().unwrap_err();
            assert_eq!(error.stage, Stage::PolicyBinding);
            assert!(error.rollback.verified());
            time.0.set(Some(20));
            assert!(bound.exercise().is_err()); // permanent close, never resurrected
        }
        println!("native_signed_lab fault={case} rollback=verified admission=closed");
    }
}
