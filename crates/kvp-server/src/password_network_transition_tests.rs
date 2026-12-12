use crate::{ActiveSession, AuditMode, PolicyUpdate, Server, SessionIdentity, dispatch_frame, listeners, unix_now};
use kvp_policy::VerifiedPolicy;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::sync::mpsc;

const SID: &str = "S-1-5-21-1-2-3-1001";

fn policy(now: u64) -> Value {
    json!({
        "version": 2, "lab_only": false, "organization_id": "fixture",
        "revision": 1, "issued_at": now - 2, "expires_at": now + 600,
        "max_sessions": 4, "queue_capacity": 6,
        "bindings": [
            {"certificate_der":[2],"organization_id":"fixture","hub_id":"peer","port_id":2,"vlan_id":10,"source_mac":[2,0,0,0,0,2]},
            {"certificate_der":[3],"organization_id":"fixture","hub_id":"peer","port_id":3,"vlan_id":10,"source_mac":[2,0,0,0,0,3]}
        ],
        "subject_bindings": [
            {"organization_id":"fixture","subject_sid":SID,"hub_id":"client","port_id":1,"vlan_id":10,"source_mac":[2,0,0,0,0,1],"allowed_modes":["l3"]}
        ],
        "rules":[
            {"organization_id":"fixture","hub_id":"client","from_port":1,"to_port":100},
            {"organization_id":"fixture","hub_id":"client","from_port":100,"to_port":1},
            {"organization_id":"fixture","hub_id":"peer","from_port":2,"to_port":3},
            {"organization_id":"fixture","hub_id":"peer","from_port":3,"to_port":2},
            {"organization_id":"fixture","hub_id":"peer","from_port":2,"to_port":200},
            {"organization_id":"fixture","hub_id":"peer","from_port":200,"to_port":2}
        ],
        "revoked_subjects":[],
        "router":{"interfaces":[
            {"id":"a","hub_id":"client","port_id":100,"vlan_id":10,"address":"10.70.0.1","network":"10.70.0.0","prefix":30,"mac":[2,0,0,0,1,1],"mtu":1500,
             "neighbors":[{"address":"10.70.0.2","mac":[2,0,0,0,0,1]}]},
            {"id":"b","hub_id":"peer","port_id":200,"vlan_id":10,"address":"10.70.1.1","network":"10.70.1.0","prefix":24,"mac":[2,0,0,0,1,2],"mtu":1500,
             "neighbors":[{"address":"10.70.1.2","mac":[2,0,0,0,0,2]}]}
        ],"permits":[{"from":"a","to":"b"},{"from":"b","to":"a"}]}
    })
}

fn verify(document: &Value, now: u64, key: &Ed25519KeyPair) -> VerifiedPolicy {
    let document = serde_json::to_vec(document).unwrap();
    VerifiedPolicy::verify_active_candidate_readonly(&document, key.sign(&document).as_ref(), key.public_key().as_ref(),
        "fixture", now, |_| Ok(())).unwrap()
}

fn session(sender: mpsc::Sender<crate::QueuedFrame>, generation: [u8; 16], identity: SessionIdentity) -> ActiveSession {
    ActiveSession {
        sender, generation, identity, certificate_sha256: None, admitted: true, admission_expires_at: None,
        closer: None, transport: "tls_tcp", listener_id: "ssl-tls-0".into(),
    }
}

#[test]
fn private_route_and_dns_changes_preserve_l2_generations_and_pending_delivery() {
    let now = unix_now().unwrap();
    let mut document = policy(now);
    let key = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).unwrap();
    let mut server = Server::new_commercial(verify(&document, now, &key)).unwrap();
    let loopback = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = loopback.local_addr().unwrap();
    server.register_commercial_listener(listeners::ListenerConfig::ssl_tls(&[address]), address).unwrap();
    let observed = server.state.lock().unwrap().commercial_listener.clone().unwrap();
    let (left, _left_read) = mpsc::channel(8);
    let (right, mut right_read) = mpsc::channel(8);
    let left_key = ("fixture".into(), "peer".into(), 2);
    let right_key = ("fixture".into(), "peer".into(), 3);
    let l3_key = ("fixture".into(), "client".into(), 1);
    let frame = {
        let mut frame = vec![0; 60];
        frame[..14].copy_from_slice(&[2,0,0,0,0,3, 2,0,0,0,0,2, 0x88,0xb5]);
        frame[14..22].copy_from_slice(b"keep-l2!");
        frame
    };
    let l2 = SessionIdentity::CommercialCertificate { layer: 2, local_account_id: None };
    let epoch = {
        let mut state = server.state.lock().unwrap();
        state.sessions.insert(left_key.clone(), session(left, [2; 16], l2.clone()));
        state.sessions.insert(right_key.clone(), session(right, [3; 16], l2));
        state.epoch
    };
    for (revision, network) in [
        (2, Some(json!([{"hub_id":"client","port_id":1,"subject_sid":SID,
            "routes":[{"prefix":"10.70.1.0/24","next_hop":"10.70.0.1"}],
            "dns":[{"suffix":"fixture.example","servers":["10.70.1.2"]}]}]))),
        (3, Some(json!([{"hub_id":"client","port_id":1,"subject_sid":SID,
            "routes":[{"prefix":"10.70.1.2/32","next_hop":"10.70.0.1"}],
            "dns":[{"suffix":"new.fixture.example","servers":["10.70.1.2"]}]}]))),
        (4, None),
    ] {
        let (sender, mut removed) = mpsc::channel(4);
        let identity = SessionIdentity::Directory { subject_hash: [9; 32], sid: SID.into(), layer: 3,
            required_group_sid: None, session_epoch: None, local_access: None };
        {
            let mut state = server.state.lock().unwrap();
            state.sessions.insert(l3_key.clone(), session(sender, [revision as u8; 16], identity));
            dispatch_frame(&mut state, AuditMode::Commercial, "fixture", "peer", 2, [2; 16], frame.clone(), revision * 2, "tls_tcp");
        }
        document["revision"] = revision.into();
        match network {
            Some(rights) => document["router"]["subject_networks"] = rights,
            None => { document["router"].as_object_mut().unwrap().remove("subject_networks"); }
        }
        let verified = verify(&document, now, &key);
        assert!(verified.is_subject_network_only_successor(&server.policy, now));
        server.install_commercial_policy(PolicyUpdate { verified, local_withdrawal: false }, &observed).unwrap();
        let mut state = server.state.lock().unwrap();
        assert_eq!(state.epoch, epoch);
        assert_eq!(state.policy.revision, revision);
        assert!(!state.sessions.contains_key(&l3_key));
        assert!(matches!(removed.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        assert_eq!(state.sessions[&left_key].generation, [2; 16]);
        assert_eq!(state.sessions[&right_key].generation, [3; 16]);
        let queued = right_read.try_recv().expect("L2 delivery queued before the transition");
        assert_eq!(queued.bytes, frame);
        assert!(queued.origin.is_current(&state));
        dispatch_frame(&mut state, AuditMode::Commercial, "fixture", "peer", 2, [2; 16], frame.clone(), revision * 2 + 1, "tls_tcp");
        assert_eq!(right_read.try_recv().expect("L2 delivery after the transition").bytes, frame);
    }
    let mut mixed = document;
    mixed["revision"] = 5.into();
    mixed["max_sessions"] = 6.into();
    assert!(!verify(&mixed, now, &key).is_subject_network_only_successor(&server.policy, now));
}
