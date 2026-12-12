use crate::{ActiveSession, AuditMode, PolicyUpdate, Server, SessionIdentity, dispatch_frame, listeners, unix_now};
use kvp_policy::VerifiedPolicy;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::sync::mpsc;

const SID: &str = "S-1-5-21-1-2-3-1001";
const TAP_SID: &str = "S-1-5-21-1-2-3-1002";
const LOCAL_IP: [u8; 4] = [10,70,0,2];
const REMOTE_IP: [u8; 4] = [10,70,1,2];
const LOCAL_MAC: [u8; 6] = [2,0,0,0,0,1];
const REMOTE_MAC: [u8; 6] = [2,0,0,0,0,2];
const ROUTER_A: [u8; 6] = [2,0,0,0,1,1];
const ROUTER_B: [u8; 6] = [2,0,0,0,1,2];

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
    verify_result(document, now, key).unwrap()
}

fn verify_result(document: &Value, now: u64, key: &Ed25519KeyPair) -> Result<VerifiedPolicy, kvp_policy::Error> {
    let document = serde_json::to_vec(document).unwrap();
    VerifiedPolicy::verify_active_candidate_readonly(&document, key.sign(&document).as_ref(), key.public_key().as_ref(),
        "fixture", now, |_| Ok(()))
}

fn session(sender: mpsc::Sender<crate::QueuedFrame>, generation: [u8; 16], identity: SessionIdentity) -> ActiveSession {
    ActiveSession {
        sender, generation, identity, certificate_sha256: None, admitted: true, admission_expires_at: None,
        closer: None, transport: "tls_tcp", listener_id: "ssl-tls-0".into(),
    }
}

fn password_layer(sid: &str, layer: u8) -> SessionIdentity {
    SessionIdentity::Directory { subject_hash:[9;32], sid:sid.into(), layer,
        required_group_sid:None, session_epoch:None, local_access:None }
}

fn assign_password_tap(document: &mut Value, sid: &str) {
    document["bindings"].as_array_mut().unwrap().remove(0);
    document["subject_bindings"].as_array_mut().unwrap().push(json!({
        "organization_id":"fixture","subject_sid":sid,"hub_id":"peer","port_id":2,"vlan_id":10,
        "source_mac":REMOTE_MAC,"allowed_modes":["l2"]
    }));
}

fn routed_peer_limit(sid: &str) -> Value {
    json!({
        "peer_address": "10.70.1.2", "peer_hub_id": "peer", "peer_port_id": 2, "peer_subject_sid": sid,
        "from_subject_frames_per_second": 2000, "to_subject_frames_per_second": 2000
    })
}

fn ipv4(source: [u8; 4], destination: [u8; 4], mac: [u8; 6], gateway: [u8; 6], payload: &[u8]) -> Vec<u8> {
    let datagram = (8 + payload.len()) as u16;
    let mut frame = vec![0; usize::max(60, 34 + usize::from(datagram))];
    frame[..6].copy_from_slice(&gateway);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&[8,0]);
    frame[14..24].copy_from_slice(&[0x45,0,0,0,0,0,0x40,0,64,17]);
    frame[16..18].copy_from_slice(&(20 + datagram).to_be_bytes());
    frame[26..30].copy_from_slice(&source);
    frame[30..34].copy_from_slice(&destination);
    let sum: u32 = frame[14..34].chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0],pair[1]]))).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    frame[24..26].copy_from_slice(&(!(((sum & 0xffff) + (sum >> 16)) as u16)).to_be_bytes());
    frame[34..38].copy_from_slice(&[0x81,0,0x81,1]);
    frame[38..40].copy_from_slice(&datagram.to_be_bytes());
    frame[42..42 + payload.len()].copy_from_slice(payload);
    frame
}

fn reply_to_arp(request: &[u8], address: [u8; 4], mac: [u8; 6]) -> [u8; 60] {
    assert_eq!(&request[12..14], &[8,6]);
    assert_eq!(&request[38..42], &address);
    let mut frame = [0; 60];
    frame[..6].copy_from_slice(&request[6..12]);
    frame[6..12].copy_from_slice(&mac);
    frame[12..22].copy_from_slice(&[8,6,0,1,8,0,6,4,0,2]);
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&address);
    frame[32..38].copy_from_slice(&request[22..28]);
    frame[38..42].copy_from_slice(&request[28..32]);
    frame
}

#[test]
fn routed_udp_hits_client_then_router_budgets_independently_of_l2_peer_quota() {
    const OFFERED: usize = 1667;
    let now = unix_now().unwrap();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).unwrap();
    for (peer_opt_in, certificate_unicast) in [(false, false), (true, false), (false, true)] {
        let mut document = policy(now);
        document["router"]["subject_networks"] = json!([{
            "hub_id":"client", "port_id":1, "subject_sid":SID,
            "routes":[{"prefix":"10.70.1.2/32","next_hop":"10.70.0.1"}]
        }]);
        document["certificate_mode_grants"] = json!([
            {"hub_id":"peer","certificate_sha256":kvp_policy::fingerprint(&[2]),"allowed_modes":["l2"]},
            {"hub_id":"peer","certificate_sha256":kvp_policy::fingerprint(&[3]),"allowed_modes":["l2"]}
        ]);
        if peer_opt_in {
            document["peer_unicast_quotas"] = json!([{"hub_id":"peer","from_port":2,"to_port":3,
                "max_frames_per_second":2000,"authorization":"rule"}]);
        }
        if certificate_unicast {
            document["bindings"][0]["max_unicast_frames_per_second"] = 2000.into();
        }
        let server = Server::new_commercial(verify(&document, now, &signer)).unwrap();
        let mut state = server.state.lock().unwrap();
        let (wintun, mut wintun_read) = mpsc::channel(6);
        let (tap, mut tap_read) = mpsc::channel(6);
        let (witness, mut witness_read) = mpsc::channel(6);
        let l3 = SessionIdentity::Directory { subject_hash:[9;32], sid:SID.into(), layer:3,
            required_group_sid:None, session_epoch:None, local_access:None };
        let l2 = SessionIdentity::CommercialCertificate { layer:2, local_account_id:None };
        state.sessions.insert(("fixture".into(),"client".into(),1), session(wintun,[1;16],l3));
        state.sessions.insert(("fixture".into(),"peer".into(),2), session(tap,[2;16],l2.clone()));
        state.sessions.insert(("fixture".into(),"peer".into(),3), session(witness,[3;16],l2));
        let forward = ipv4(LOCAL_IP, REMOTE_IP, LOCAL_MAC, ROUTER_A, &[1;1200]);
        let reverse = ipv4(REMOTE_IP, LOCAL_IP, REMOTE_MAC, ROUTER_B, &[2;1200]);
        let send = |state: &mut crate::State, hub, port, frame, time| {
            dispatch_frame(state, AuditMode::Commercial, "fixture", hub, port, [port as u8;16], frame, time, "tls_tcp");
        };
        send(&mut state, "client", 1, forward.clone(), 1);
        let arp = tap_read.try_recv().unwrap();
        send(&mut state, "peer", 2, reply_to_arp(&arp.bytes,REMOTE_IP,REMOTE_MAC).to_vec(), 2);
        assert_eq!(&tap_read.try_recv().unwrap().bytes[42..], &[1;1200]);
        send(&mut state, "peer", 2, reverse.clone(), 3);
        let arp = wintun_read.try_recv().unwrap();
        send(&mut state, "client", 1, reply_to_arp(&arp.bytes,LOCAL_IP,LOCAL_MAC).to_vec(), 4);
        assert_eq!(&wintun_read.try_recv().unwrap().bytes[42..], &[2;1200]);
        let counters = |state: &crate::State| ["client","peer"].map(|hub|
            state.fabric.hub("fixture","fixture",hub).unwrap().stats().rate_limited);
        assert_eq!(counters(&state), [0,0]);
        for (src_hub, src_port, data, receiver, time, dst_mac, marker) in [
            ("client", 1, &forward, &mut tap_read, 1005, REMOTE_MAC, 1),
            ("peer", 2, &reverse, &mut wintun_read, 2010, LOCAL_MAC, 2),
        ] {
            let mut delivered = 0;
            let before = counters(&state);
            for _ in 0..OFFERED {
                send(&mut state, src_hub, src_port, data.clone(), time);
                if let Ok(received) = receiver.try_recv() {
                    delivered += 1;
                    assert_eq!(&received.bytes[..6], &dst_mac);
                    assert_eq!(received.bytes[22], 63);
                    assert_eq!(&received.bytes[42..], &[marker;1200]);
                }
            }
            let after = counters(&state);
            let delta = [after[0] - before[0], after[1] - before[1]];
            assert_eq!(delivered, 1000);
            let dropped = (OFFERED - delivered) as u64;
            let expected = if src_port == 1 || certificate_unicast { [dropped,0] } else { [0,dropped] };
            assert_eq!(delta, expected, "source {src_hub}, peer quota {peer_opt_in}, certificate quota {certificate_unicast}");
        }
        if peer_opt_in {
            let witness_mac = [2,0,0,0,0,3];
            let acknowledgment = ipv4([10,70,1,3], REMOTE_IP, witness_mac, REMOTE_MAC, &[3;1200]);
            send(&mut state, "peer", 3, acknowledgment, 3015);
            assert!(tap_read.try_recv().is_ok());
            let data = ipv4(REMOTE_IP,[10,70,1,3],REMOTE_MAC,witness_mac,&[4;1200]);
            for _ in 0..OFFERED {
                send(&mut state, "peer", 2, data.clone(), 3016);
                assert_eq!(&witness_read.try_recv().unwrap().bytes[42..], &[4;1200]);
            }
        }
    }
}

#[test]
fn signed_routed_budget_delivers_offered_udp_preserving_control_and_l2_on_publication() {
    const OFFERED: usize = 1667;
    let now = unix_now().unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[24; 32]).unwrap();
    let mut document = policy(now);
    assign_password_tap(&mut document, TAP_SID);
    document["router"]["subject_networks"] = json!([{
        "hub_id":"client", "port_id":1, "subject_sid":SID,
        "routes":[{"prefix":"10.70.1.2/32","next_hop":"10.70.0.1"}]
    }]);
    let mut server = Server::new_commercial(verify(&document, now, &key)).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    server.register_commercial_listener(listeners::ListenerConfig::ssl_tls(&[address]), address).unwrap();
    let observed = server.state.lock().unwrap().commercial_listener.clone().unwrap();
    let a_key = ("fixture".into(), "client".into(), 1);
    let b_key = ("fixture".into(), "peer".into(), 2);
    let (b, mut b_read) = mpsc::channel(6);
    let epoch = {
        let mut state = server.state.lock().unwrap();
        state.sessions.insert(b_key.clone(), session(b, [2;16], password_layer(TAP_SID, 2)));
        state.epoch
    };
    let forward = ipv4(LOCAL_IP, REMOTE_IP, LOCAL_MAC, ROUTER_A, &[1;1200]);
    let reverse = ipv4(REMOTE_IP, LOCAL_IP, REMOTE_MAC, ROUTER_B, &[2;1200]);
    let denied = ipv4(LOCAL_IP, [10,70,1,3], LOCAL_MAC, ROUTER_A, &[3;1200]);
    let mut a_read: Option<mpsc::Receiver<crate::QueuedFrame>> = None;
    for (revision, directions, forward_count, reverse_count) in [
        (1, 0, 1000, 1000),
        (2, 1, OFFERED, 1000),
        (3, 2, OFFERED, OFFERED),
        (4, 0, 1000, 1000),
    ] {
        if revision != 1 {
            document["revision"] = revision.into();
            let network = &mut document["router"]["subject_networks"][0];
            if directions == 0 {
                network.as_object_mut().unwrap().remove("routed_peer_limits");
            } else {
                let mut limit = routed_peer_limit(TAP_SID);
                if directions == 1 { limit.as_object_mut().unwrap().remove("to_subject_frames_per_second"); }
                network["routed_peer_limits"] = json!([limit]);
            }
            let next = verify(&document, now, &key);
            assert!(next.is_subject_network_only_successor(&server.policy, now));
            server.install_commercial_policy(PolicyUpdate { verified: next, local_withdrawal: false }, &observed).unwrap();
            assert!(matches!(a_read.take().unwrap().try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));
        }
        let a_gen = [revision as u8;16];
        let (a, mut receiver) = mpsc::channel(6);
        let mut state = server.state.lock().unwrap();
        assert_eq!(state.epoch, epoch);
        assert_eq!(state.sessions[&b_key].generation, [2;16]);
        state.sessions.insert(a_key.clone(), session(a, a_gen, password_layer(SID, 3)));
        let timestamp = revision * 7000;
        let send = |state: &mut crate::State, from_a, frame, time| {
            let (hub, port, generation) = if from_a { ("client", 1, a_gen) } else { ("peer", 2, [2;16]) };
            dispatch_frame(state, AuditMode::Commercial, "fixture", hub, port, generation, frame, time, "tls_tcp");
        };
        send(&mut state, true, forward.clone(), timestamp);
        let arp = b_read.try_recv().unwrap();
        send(&mut state, false, reply_to_arp(&arp.bytes,REMOTE_IP,REMOTE_MAC).to_vec(), timestamp + 1);
        assert_eq!(&b_read.try_recv().unwrap().bytes[42..], &[1;1200]);
        send(&mut state, false, reverse.clone(), timestamp + 2);
        let arp = receiver.try_recv().unwrap();
        send(&mut state, true, reply_to_arp(&arp.bytes,LOCAL_IP,LOCAL_MAC).to_vec(), timestamp + 3);
        assert_eq!(&receiver.try_recv().unwrap().bytes[42..], &[2;1200]);
        send(&mut state, true, denied.clone(), timestamp + 4);
        assert!(b_read.try_recv().is_err());
        for (from_a, data, reader, time, expected, marker) in [
            (true, &forward, &mut b_read, timestamp + 1010, forward_count, 1),
            (false, &reverse, &mut receiver, timestamp + 2020, reverse_count, 2),
        ] {
            let mut delivered = 0;
            for _ in 0..OFFERED {
                send(&mut state, from_a, data.clone(), time);
                if let Ok(received) = reader.try_recv() {
                    delivered += 1;
                    assert_eq!(received.bytes[22], 63);
                    assert_eq!(&received.bytes[42..], &[marker;1200]);
                }
            }
            assert_eq!(delivered, expected, "signed revision {revision}, sent from L3 {from_a}");
        }
        if directions == 2 {
            // In the same window, prove the explicit ceiling and the ordinary
            // control budget remain independent even at the opted endpoint.
            for _ in OFFERED..2000 {
                send(&mut state, false, reverse.clone(), timestamp + 2020);
                assert!(receiver.try_recv().is_ok());
            }
            send(&mut state, false, reverse.clone(), timestamp + 2020);
            assert!(receiver.try_recv().is_err());
            let mut request = reply_to_arp(&arp.bytes,LOCAL_IP,LOCAL_MAC);
            request[21] = 1;
            request[32..38].fill(0);
            for _ in 0..1000 {
                send(&mut state, true, request.to_vec(), timestamp + 3030);
                assert_eq!(&receiver.try_recv().unwrap().bytes[12..14], &[8,6]);
            }
            send(&mut state, true, request.to_vec(), timestamp + 3030);
            assert!(receiver.try_recv().is_err());
            // A learned neighbor cannot replace the peer admission. The
            // ordinary client limit returns as soon as the session is gone.
            let tap = state.sessions.remove(&b_key).unwrap();
            let client_refusals = |state: &crate::State| state.fabric.hub("fixture", "fixture", "client")
                .unwrap().stats().rate_limited;
            let before = client_refusals(&state);
            for _ in 0..OFFERED {
                send(&mut state, true, forward.clone(), timestamp + 4040);
                assert!(b_read.try_recv().is_err());
            }
            assert_eq!(client_refusals(&state) - before, (OFFERED - 1000) as u64);
            state.sessions.insert(b_key.clone(), tap);
        }
        a_read = Some(receiver);
    }

    let grant = &mut document["router"]["subject_networks"][0];
    grant["routed_peer_limits"] = json!([routed_peer_limit(TAP_SID)]);
    for (field, invalid) in [
        ("peer_address", json!("10.70.1.3")),
        ("peer_hub_id", json!("client")),
        ("from_subject_frames_per_second", json!(0)),
        ("to_subject_frames_per_second", json!(65537)),
    ] {
        let mut bad = document.clone();
        bad["router"]["subject_networks"][0]["routed_peer_limits"][0][field] = invalid;
        assert!(matches!(verify_result(&bad, now, &key), Err(kvp_policy::Error::Invalid)), "{field}");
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

#[cfg(windows)]
mod tls {
    use super::*;
    use crate::directory_broker::{Broker, FixtureAccess};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use kvp_policy::production::{self, ApprovedAction, Operation, ProductionPolicyFiles};
    use rcgen::{CertificateParams, KeyPair as CertificateKey, date_time_ymd};
    use ring::{rand::SystemRandom, signature::{self, EcdsaKeyPair, UnparsedPublicKey}};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use std::{sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}}, time::Duration};
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, time::timeout};

    type Client = tokio_rustls::client::TlsStream<TcpStream>;

    fn timestamp(unix: u64) -> String {
        let time = date_time_ymd(1970, 1, 1) + Duration::from_secs(unix);
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            time.year(), time.month() as u8, time.day(), time.hour(), time.minute(), time.second())
    }

    async fn attempt(connector: &tokio_rustls::TlsConnector, address: std::net::SocketAddr, hub: &str,
        layer: u8, nonce: [u8; 16]) -> Client
    {
        let tcp = TcpStream::connect(address).await.unwrap();
        let mut client = connector.connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
        let mut wire = b"KVP4\x00\x04".to_vec();
        wire.extend_from_slice(&[layer, 7, hub.len() as u8, 0, 4, 0, 8]);
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(b"fixture");
        wire.extend_from_slice(hub.as_bytes());
        wire.extend_from_slice(b"userpassword");
        client.write_all(&wire).await.unwrap();
        client
    }

    async fn admission(client: &mut Client, hub: &str, layer: u8, nonce: [u8; 16]) -> [u8; 101] {
        let mut header = [0; 101];
        timeout(Duration::from_secs(3), client.read_exact(&mut header)).await.unwrap().unwrap();
        assert_eq!(&header[..4], b"KVA4");
        assert_eq!(header[6], layer);
        assert_eq!(&header[9..25], &nonce);
        let mut scope = vec![0; header[7] as usize + header[8] as usize];
        timeout(Duration::from_secs(3), client.read_exact(&mut scope)).await.unwrap().unwrap();
        assert_eq!(scope, format!("fixture{hub}").into_bytes());
        header
    }

    async fn read_frame(client: &mut Client) -> Vec<u8> {
        timeout(Duration::from_secs(3), async {
            let size = client.read_u16().await.unwrap() as usize;
            assert!((60..=1514).contains(&size));
            let mut frame = vec![0; size];
            client.read_exact(&mut frame).await.unwrap();
            frame
        }).await.expect("IPv4 or ARP frame missing")
    }

    async fn write_frame(client: &mut Client, frame: &[u8]) {
        client.write_u16(frame.len() as u16).await.unwrap();
        client.write_all(frame).await.unwrap();
        client.flush().await.unwrap();
    }

    async fn read_grant(client: &mut Client) -> Value {
        timeout(Duration::from_secs(3), async {
            let size = client.read_u32().await.unwrap() as usize;
            assert!(size <= 8192);
            let mut content = vec![0; size];
            client.read_exact(&mut content).await.unwrap();
            serde_json::from_slice::<Value>(&content).unwrap()
        }).await.unwrap()
    }

    #[tokio::test]
    async fn signed_kvp4_session_routes_ipv4_in_both_directions_on_tls_loopback() {
        exercise_signed_kvp4(false).await;
    }

    #[tokio::test]
    async fn signed_kvp4_l3_revokes_directory_access_and_preserves_l2_witness() {
        exercise_signed_kvp4(true).await;
    }

    async fn exercise_signed_kvp4(require_directory_check: bool) {
        let now = unix_now().unwrap();
        let mut specification = policy(now);
        assign_password_tap(&mut specification, SID);
        let client_receipt = if require_directory_check { None } else {
            std::env::var_os("KVP_TEST_PASSWORD_V2_RECEIPT")
        };
        if require_directory_check {
            specification["subject_bindings"][0]["require_directory_freshness"] = true.into();
        }
        let dns = if client_receipt.is_some() { json!([]) }
            else { json!([{"suffix":"fixture.example","servers":["10.70.1.2"]}]) };
        specification["router"]["subject_networks"] = json!([{"hub_id":"client","port_id":1,"subject_sid":SID,
            "routes":[{"prefix":"10.70.1.2/32","next_hop":"10.70.0.1"}],
            "dns":dns,
            "routed_peer_limits":[routed_peer_limit(SID)]}]);
        let bytes = serde_json::to_vec(&specification).unwrap();
        let policy_key = Ed25519KeyPair::from_seed_unchecked(&[24; 32]).unwrap();
        let approval = serde_json::to_vec(&json!({
            "version":2,"mode":"PRODUCTION_NEW_INSTALLATION","operation":Operation::Genesis,
            "organization_id":"fixture","authority_id":"fixture-authority","owner":"fixture-owner","custodian":"fixture-custodian",
            "approved_at":now - 2,"expires_at":now + 600,"policy_sha256":kvp_policy::fingerprint(&bytes),
            "profile_sha256":"a".repeat(64),"public_key_sha256":kvp_policy::fingerprint(policy_key.public_key().as_ref()),
            "base_checkpoint":null,"revocation_review_sha256":"b".repeat(64),"excluded_authority_sha256":[],"required_revoked_subjects":[]
        })).unwrap();
        let approved = ApprovedAction::parse(&approval, &kvp_policy::fingerprint(&approval), Operation::Genesis, now).unwrap();
        let genesis = production::issue(&approved, &bytes, &[], None, now, |_, sign| sign(&policy_key)).unwrap();
        let trust = production::genesis_trust(&approved, &genesis, policy_key.public_key().as_ref(), now).unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let root = workspace.path();
        let trust_json = serde_json::to_vec(&trust).unwrap();
        let files = ProductionPolicyFiles {
            history: root.join("history.json"), publication_directory: None, trust_anchor: root.join("trust.json"),
            trust_anchor_sha256: kvp_policy::fingerprint(&trust_json), checkpoint: root.join("checkpoint.json"),
            profile_sha256: "a".repeat(64),
        };
        std::fs::write(&files.checkpoint, serde_json::to_vec(&genesis.checkpoint().unwrap()).unwrap()).unwrap();
        std::fs::write(&files.history, serde_json::to_vec(&[genesis]).unwrap()).unwrap();
        std::fs::write(&files.trust_anchor, trust_json).unwrap();
        let journal = root.join("policy.state");
        std::fs::write(&journal, []).unwrap();
        let (source, verified) = crate::PolicySource::open_production(files, journal, &[7; 32]).unwrap();
        let mut server = Server::new_commercial(verified).unwrap();
        server.set_policy_source(source);
        let state = server.state.clone();

        let tls_key = CertificateKey::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&tls_key).unwrap();
        let tls_private_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_key.serialize_der()));
        let identity = Arc::new(rustls::sign::CertifiedKey::new(vec![certificate.der().clone()],
            rustls::crypto::ring::sign::any_supported_type(&tls_private_der).unwrap()));
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        drop(reservation);
        let endpoint = kvp_transport_quic::directory_tls::Endpoint::bind(address, identity, None).await.unwrap();
        server.register_commercial_tls_listeners(listeners::ListenerConfig::ssl_tls(&[address]), &[address], certificate.der()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let mut client = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        client.alpn_protocols = vec![kvp_transport_quic::directory_tls::ALPN.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));

        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, key.as_ref(), &rng).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let available = Arc::new(AtomicBool::new(false));
        let enabled = available.clone();
        let access = Arc::new(Mutex::new(FixtureAccess {
            scope: ("fixture", "client", 3),
            epoch: "a".repeat(32),
            allowed_checks: 0,
            denied_checks: 0,
            directory_enabled: true,
            directory_unavailable: false,
            expected_group_sid: None,
        }));
        let broker = if require_directory_check {
            Broker::local_fixture("user", b"password", SID, access.clone())
        } else {
            Broker::fixture("user", b"password", SID)
        };
        let signer_calls = Arc::new(AtomicUsize::new(0));
        let calls = signer_calls.clone();
        let broker = broker.with_fixture_grant_signer(Arc::new(move |request| {
            calls.fetch_add(1, Ordering::Relaxed);
            if !enabled.load(Ordering::Acquire) { return Err(()); }
            let mut grant = serde_json::to_value(request).map_err(|_| ())?;
            let expiry = grant.as_object_mut().ok_or(())?.remove("expiresAtUnixSeconds").and_then(|value| value.as_u64()).ok_or(())?;
            grant["schema"] = "kermaria-vpn-network-grant-v2".into();
            grant["notBefore"] = timestamp(now - 2).into();
            grant["expiresAt"] = timestamp(expiry).into();
            let body = serde_json::to_vec(&grant).map_err(|_| ())?;
            let signature = key.sign(&SystemRandom::new(), &body).map_err(|_| ())?;
            serde_json::to_vec(&json!({"payload":STANDARD.encode(body),"signature":STANDARD.encode(signature.as_ref())})).map_err(|_| ())
        }));
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let runtime = tokio::spawn(server.run_commercial(endpoint, broker, vec![], Some("fixture".into()), async { let _ = shutdown.await; }));
        for (layer, nonce) in [(3, [1;16]), (0x83, [2;16])] {
            let mut denied = attempt(&connector, address, "client", layer, nonce).await;
            assert!(timeout(Duration::from_secs(3), denied.read_u8()).await.unwrap().is_err());
        }
        available.store(true, Ordering::Release);
        if require_directory_check {
            access.lock().unwrap().directory_enabled = false;
            let issued = signer_calls.load(Ordering::Relaxed);
            let mut denied = attempt(&connector, address, "client", 0x83, [5;16]).await;
            assert!(timeout(Duration::from_secs(3), denied.read_u8()).await.unwrap().is_err());
            assert_eq!(signer_calls.load(Ordering::Relaxed), issued, "denied AD access reached the grant signer");
            let mut access = access.lock().unwrap();
            assert!(access.denied_checks > 0);
            access.directory_enabled = true;
        }
        let nonce = [3; 16];
        let mut a = attempt(&connector, address, "client", 0x83, nonce).await;
        let a_header = admission(&mut a, "client", 3, nonce).await;
        let envelope = read_grant(&mut a).await;
        let payload = STANDARD.decode(envelope["payload"].as_str().unwrap()).unwrap();
        let signature = STANDARD.decode(envelope["signature"].as_str().unwrap()).unwrap();
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &public).verify(&payload, &signature).unwrap();
        let grant = serde_json::from_slice::<Value>(&payload).unwrap();
        assert_eq!(grant["nonce"], STANDARD.encode(nonce));
        assert_eq!(grant["generation"], STANDARD.encode(&a_header[25..41]));
        assert_eq!(grant["subjectHash"], STANDARD.encode(&a_header[69..101]));
        assert_eq!(grant["revision"], 1);
        assert_eq!(grant["routes"], json!(["10.70.1.2/32"]));
        assert_eq!(grant["dns"], dns);
        assert!(grant.get("routedPeerLimits").is_none());
        let mut b = attempt(&connector, address, "peer", 2, [4;16]).await;
        let b_header = admission(&mut b, "peer", 2, [4;16]).await;
        write_frame(&mut a, &ipv4(LOCAL_IP, REMOTE_IP, LOCAL_MAC, ROUTER_A, b"forward!")).await;
        let arp = read_frame(&mut b).await;
        write_frame(&mut b, &reply_to_arp(&arp, REMOTE_IP, REMOTE_MAC)).await;
        let forwarded = read_frame(&mut b).await;
        assert_eq!(&forwarded[..12], &[REMOTE_MAC, ROUTER_B].concat());
        assert_eq!(forwarded[22], 63);
        assert_eq!(&forwarded[42..50], b"forward!");
        write_frame(&mut b, &ipv4(REMOTE_IP, LOCAL_IP, REMOTE_MAC, ROUTER_B, b"reverse!")).await;
        let arp = read_frame(&mut a).await;
        write_frame(&mut a, &reply_to_arp(&arp, LOCAL_IP, LOCAL_MAC)).await;
        let reversed = read_frame(&mut a).await;
        assert_eq!(&reversed[..12], &[LOCAL_MAC, ROUTER_A].concat());
        assert_eq!(reversed[22], 63);
        assert_eq!(&reversed[42..50], b"reverse!");
        write_frame(&mut a, &ipv4(LOCAL_IP, [10,70,1,3], LOCAL_MAC, ROUTER_A, b"refused!")).await;
        assert!(timeout(Duration::from_millis(150), b.read_u8()).await.is_err());
        if require_directory_check {
            access.lock().unwrap().directory_enabled = false;
            assert!(timeout(Duration::from_secs(4), a.read_u8()).await.unwrap().is_err(),
                "revoked directory access retained the signed L3 session");
            assert!(access.lock().unwrap().denied_checks >= 2);
            {
                let state = state.lock().unwrap();
                let witness = &state.sessions[&("fixture".into(), "peer".into(), 2)];
                assert!(witness.is_admitted_now());
                assert_eq!(witness.generation.as_slice(), &b_header[25..41]);
            }
            access.lock().unwrap().directory_enabled = true;
            let mut recovered = attempt(&connector, address, "client", 0x83, [6;16]).await;
            let recovered_header = admission(&mut recovered, "client", 3, [6;16]).await;
            assert_ne!(&recovered_header[25..41], &a_header[25..41]);
            read_grant(&mut recovered).await;
            write_frame(&mut recovered, &ipv4(LOCAL_IP, REMOTE_IP, LOCAL_MAC, ROUTER_A, b"recovered!")).await;
            let mut delivered = read_frame(&mut b).await;
            if delivered[12..14] == [8,6] {
                write_frame(&mut b, &reply_to_arp(&delivered, REMOTE_IP, REMOTE_MAC)).await;
                delivered = read_frame(&mut b).await;
            }
            assert_eq!(&delivered[42..52], b"recovered!");
        }
        stop.send(()).unwrap();
        timeout(Duration::from_secs(5), runtime).await.unwrap().unwrap();
        if let Some(path) = client_receipt {
            std::fs::write(path, serde_json::to_vec(&json!({
                "envelope": envelope, "publicPointBase64": STANDARD.encode(public),
                "kva4HeaderBase64": STANDARD.encode(a_header), "nonceBase64": STANDARD.encode(nonce),
                "verifiedAtUnixSeconds": now,
            })).unwrap()).unwrap();
        }
    }
}
