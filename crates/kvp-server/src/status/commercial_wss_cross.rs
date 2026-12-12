// Launched only by lab/ssl-tls/wss-interop/run_cross.py. Loopback and an
// ephemeral policy authority, with no operating system adapters or stores.
use crate::{directory_broker::Broker, listeners::ListenerConfig, PolicySource, Server, State};
use kvp_policy::production::{self, ApprovedAction, Operation, ProductionPolicyFiles};
use kvp_transport_quic::{certificate_tls, directory_tls};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Mac = [u8; 6];
type RawPeer = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
const CLIENT: Mac = [2, 0, 0, 0, 0, 2];
const PEER: Mac = [2, 0, 0, 0, 0, 1];
const WITNESS_PARTNER: Mac = [2, 0, 0, 0, 0, 3];
const CLIENT_ROUTER: Mac = [2, 0, 0, 0, 1, 2];
const PEER_ROUTER: Mac = [2, 0, 0, 0, 1, 1];
const CLIENT_IP: [u8; 4] = [10, 77, 1, 2];
const PEER_IP: [u8; 4] = [10, 77, 2, 2];
const SUBJECT: &str = "local:0123456789abcdef0123456789abcdef";

#[tokio::test]
#[ignore = "requires the Python process supervisor and its ephemeral PKI"]
async fn commercial_wss_cross() {
    tokio::time::timeout(Duration::from_secs(22), exercise())
        .await
        .unwrap();
}

fn take() -> Vec<u8> {
    let mut pipe = std::io::stdin().lock();
    let mut length = [0; 4];
    pipe.read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    assert!((1..=64 * 1024).contains(&length));
    let mut value = vec![0; length];
    pipe.read_exact(&mut value).unwrap();
    value
}

fn receipt(stage: &str, data: Value) {
    println!("KVP_CROSS_{stage} {data}");
    std::io::stdout().flush().unwrap();
}

async fn exercise() {
    let scenario = String::from_utf8(take()).unwrap();
    let readmission = scenario == "commercial-password-l2-readmission";
    let certificate = scenario.contains("-certificate-");
    let legacy_l3 = scenario == "commercial-password-l3-unapproved";
    let refusal =
        scenario.ends_with("-wrong-pin") || scenario.ends_with("-wrong-password") || legacy_l3;
    let routed = scenario.ends_with("-l3") || legacy_l3;
    let layer = if routed { 3u8 } else { 2u8 };
    let hub = if routed { "client" } else { "shared" };
    let peer_hub = if routed { "peer" } else { hub };
    let root = CertificateDer::from(take());
    let server_cert = CertificateDer::from(take());
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(take()));
    let crl = CertificateRevocationListDer::from(take());
    let client_cert = CertificateDer::from(take());
    let peer_cert = CertificateDer::from(take());
    let peer_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(take()));
    let witness_partner = readmission.then(|| {
        (
            CertificateDer::from(take()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(take())),
        )
    });
    let identity =
        kvp_transport_quic::server_identity::from_pkcs8(vec![server_cert.clone()], server_key)
            .unwrap();

    let now = crate::unix_now().unwrap();
    let binding = |hub, port, mac: Mac, cert: &CertificateDer<'_>| {
        json!({
            "certificate_der":cert.as_ref(), "organization_id":"org-cross",
            "hub_id":hub, "port_id":port, "vlan_id":10, "source_mac":mac,
        })
    };
    let grant = |hub, cert: &CertificateDer<'_>, mode| {
        json!({
            "hub_id":hub, "certificate_sha256":kvp_policy::fingerprint(cert.as_ref()), "allowed_modes":[mode],
        })
    };
    let mode = if routed { "l3" } else { "l2" };
    let mut policy = json!({
        "version":2, "lab_only":false, "organization_id":"org-cross", "revision":1,
        "issued_at":now-1, "expires_at":now+120, "max_sessions":4, "queue_capacity":8,
        "bindings":[binding(peer_hub, 1, PEER, &peer_cert)],
        "certificate_mode_grants":[grant(peer_hub, &peer_cert, "l2")],
        "subject_bindings":[], "revoked_subjects":[], "rules":[],
    });
    if certificate {
        policy["bindings"]
            .as_array_mut()
            .unwrap()
            .push(binding(hub, 2, CLIENT, &client_cert));
        policy["certificate_mode_grants"]
            .as_array_mut()
            .unwrap()
            .push(grant(hub, &client_cert, mode));
    } else {
        policy["subject_bindings"] = json!([{
            "organization_id":"org-cross", "hub_id":hub, "subject_sid":SUBJECT,
            "port_id":2, "vlan_id":10, "source_mac":CLIENT, "allowed_modes":[mode],
        }]);
    }
    let rule = |hub, from, to| {
        json!({
            "organization_id":"org-cross", "hub_id":hub, "from_port":from, "to_port":to,
        })
    };
    if routed {
        policy["rules"] = json!([
            rule(hub, 2, 100),
            rule(hub, 100, 2),
            rule(peer_hub, 1, 200),
            rule(peer_hub, 200, 1)
        ]);
        policy["router"] = json!({
            "interfaces":[
                {"id":"client","hub_id":hub,"port_id":100,"vlan_id":10,"address":"10.77.1.1",
                    "network":"10.77.1.0","prefix":24,"mac":CLIENT_ROUTER,"mtu":1500,
                    "neighbors":[{"address":"10.77.1.2","mac":CLIENT}]},
                {"id":"peer","hub_id":peer_hub,"port_id":200,"vlan_id":10,"address":"10.77.2.1",
                    "network":"10.77.2.0","prefix":24,"mac":PEER_ROUTER,"mtu":1500,
                    "neighbors":[{"address":"10.77.2.2","mac":PEER}]}
            ],
            "permits":[{"from":"client","to":"peer"},{"from":"peer","to":"client"}],
        });
        if !certificate {
            policy["router"]["interfaces"][0]["prefix"] = json!(30);
            policy["router"]["subject_networks"] = json!([{
                "hub_id":hub,"port_id":2,"subject_sid":SUBJECT,
                "routes":[{"prefix":"10.77.2.2/32","next_hop":"10.77.1.1"}],
                "dns":[{"suffix":"fixture.example","servers":["10.77.2.2"]}]
            }]);
        }
    } else {
        policy["rules"] = json!([rule(hub, 2, 1), rule(hub, 1, 2)]);
    }
    if let Some((cert, _)) = &witness_partner {
        policy["bindings"]
            .as_array_mut()
            .unwrap()
            .push(binding(hub, 3, WITNESS_PARTNER, cert));
        policy["certificate_mode_grants"]
            .as_array_mut()
            .unwrap()
            .push(grant(hub, cert, "l2"));
        policy["rules"]
            .as_array_mut()
            .unwrap()
            .extend([rule(hub, 1, 3), rule(hub, 3, 1)]);
    }

    let fixture = tempfile::tempdir().unwrap();
    let mut server = signed_server(&fixture, &policy, now);
    let reserved: Vec<_> = (0..if certificate { 2 } else { 3 })
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<_> = reserved
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let wss = *addresses.last().unwrap();
    let mut listeners = ListenerConfig::ssl_tls(&addresses);
    listeners.listeners.last_mut().unwrap().transport = "wss_data".into();
    server
        .register_commercial_tls_listeners(listeners, &addresses, &server_cert)
        .unwrap();
    let state = server.state.clone();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    drop(reserved);
    let (engine, raw) = if certificate {
        let endpoint = certificate_tls::Endpoint::bind_data_listeners(
            &addresses,
            &[wss],
            identity,
            root.clone(),
            crl,
        )
        .await
        .unwrap();
        (
            tokio::spawn(server.run_commercial_certificate(endpoint, vec![], async {
                let _ = shutdown.await;
            })),
            addresses[0],
        )
    } else {
        let directory_addresses = [addresses[0], wss];
        let directory = directory_tls::Endpoint::bind_data_listeners(
            &directory_addresses,
            &[wss],
            identity.clone(),
            None,
            false,
        )
        .await
        .unwrap();
        let endpoint = certificate_tls::Endpoint::bind(addresses[1], identity, root.clone(), crl)
            .await
            .unwrap();
        let mut broker = Broker::fixture("local\\cross", b"fixture-password", SUBJECT);
        if routed && !legacy_l3 {
            // Only the test supervisor connects this one-shot issuer. Pass the
            // live, reserved KVP4 coordinates without an operational pipe token.
            broker.fixture_grant = Some(|request| {
                receipt("GRANT", serde_json::to_value(request).map_err(|_| ())?);
                let envelope = take();
                if envelope.len() > directory_tls::MAX_NETWORK_GRANT_ENVELOPE {
                    return Err(());
                }
                Ok(envelope)
            });
        }
        (
            tokio::spawn(server.run_commercial_mixed(
                directory,
                endpoint,
                broker,
                vec![],
                Some("org-cross".into()),
                async {
                    let _ = shutdown.await;
                },
            )),
            addresses[1],
        )
    };

    let peer_pin = kvp_policy::fingerprint(peer_cert.as_ref());
    let mut peer = open_peer(raw, root.clone(), peer_cert, peer_key, peer_hub, 1).await;
    let mut partner = if let Some((cert, key)) = witness_partner {
        let partner = open_peer(raw, root, cert, key, peer_hub, 3).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let ready = {
                    let state = state.lock().unwrap();
                    [1, 3].into_iter().all(|port| {
                        state
                            .sessions
                            .get(&("org-cross".into(), peer_hub.into(), port))
                            .is_some_and(|session| session.is_admitted_now())
                    })
                };
                if ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("witness pair was not admitted");
        Some(partner)
    } else {
        None
    };
    let (outbound, at_peer, reverse, inbound) = if routed {
        (
            packet(CLIENT, CLIENT_ROUTER, CLIENT_IP, PEER_IP, 64, false),
            packet(PEER_ROUTER, PEER, CLIENT_IP, PEER_IP, 63, false),
            packet(PEER, PEER_ROUTER, PEER_IP, CLIENT_IP, 64, true),
            packet(CLIENT_ROUTER, CLIENT, PEER_IP, CLIENT_IP, 63, true),
        )
    } else {
        let outbound = ethernet(CLIENT, PEER);
        let inbound = ethernet(PEER, CLIENT);
        (outbound.clone(), outbound, inbound.clone(), inbound)
    };
    let mut ready = json!({
        "port":wss.port(), "layer":layer, "hub":hub,
        "serverSha256":kvp_policy::fingerprint(server_cert.as_ref()),
        "outbound":hex(&outbound), "inbound":hex(&inbound),
    });
    let mut outbound_after = outbound.clone();
    let mut inbound_after = inbound.clone();
    if readmission {
        outbound_after[59] = 0xa1;
        inbound_after[59] = 0xa2;
        ready["outboundAfter"] = json!(hex(&outbound_after));
        ready["inboundAfter"] = json!(hex(&inbound_after));
    }
    receipt("READY", ready);

    let active = || {
        let state = state.lock().unwrap();
        state
            .sessions
            .get(&("org-cross".into(), hub.into(), 2))
            .is_some_and(|session| {
                session.admitted
                    && session.transport == "wss_data"
                    && session.listener_id
                        == if certificate {
                            "ssl-tls-1"
                        } else {
                            "ssl-tls-2"
                        }
            })
    };
    if let Some(partner) = partner.as_mut() {
        let client_key = ("org-cross".into(), hub.into(), 2);
        let witness_key = ("org-cross".into(), hub.into(), 1);
        let witness_before = witness_snapshot(&state, &witness_key, &peer, &peer_pin);
        witness_round_trip(&mut peer, partner, 0x11).await;
        let before = wss_round_trip(&state, &client_key, &mut peer, &outbound, &inbound).await;
        receipt(
            "BEFORE_CUT",
            json!({
                "pid":std::process::id(), "generation":hex(&before), "witness":witness_before,
                "clientBytesEachDirection":60, "witnessBytesEachDirection":60,
            }),
        );

        tokio::time::timeout(Duration::from_secs(5), async {
            while state.lock().unwrap().sessions.contains_key(&client_key) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("proxy cut did not remove the first WSS session");
        witness_round_trip(&mut peer, partner, 0x21).await;
        let witness_during = witness_snapshot(&state, &witness_key, &peer, &peer_pin);
        assert_eq!(witness_before, witness_during);
        assert!(!state.lock().unwrap().sessions.contains_key(&client_key));
        receipt(
            "OUTAGE",
            json!({
                "pid":std::process::id(), "removedGeneration":hex(&before),
                "witness":witness_during, "witnessBytesEachDirection":60,
            }),
        );

        let after = wss_round_trip(
            &state,
            &client_key,
            &mut peer,
            &outbound_after,
            &inbound_after,
        )
        .await;
        assert_ne!(before, after);
        witness_round_trip(&mut peer, partner, 0x31).await;
        let witness_after = witness_snapshot(&state, &witness_key, &peer, &peer_pin);
        assert_eq!(witness_before, witness_after);
        receipt(
            "READMITTED",
            json!({
                "pid":std::process::id(), "generation":hex(&after), "witness":witness_after,
                "clientBytesEachDirection":60, "witnessBytesEachDirection":60,
            }),
        );
    } else if !refusal {
        let mut frame = read_frame(&mut peer).await;
        if routed && frame[12..14] == [8, 6] {
            let router_ip = [10, 77, 2, 1];
            assert_eq!(frame[6..14], [2, 0, 0, 0, 1, 1, 8, 6]);
            assert_eq!(frame[20..22], [0, 1]);
            assert_eq!(frame[28..32], router_ip);
            assert_eq!(frame[38..42], PEER_IP);
            frame[..6].copy_from_slice(&PEER_ROUTER);
            frame[6..12].copy_from_slice(&PEER);
            frame[21] = 2;
            frame[22..28].copy_from_slice(&PEER);
            frame[28..32].copy_from_slice(&PEER_IP);
            frame[32..38].copy_from_slice(&PEER_ROUTER);
            frame[38..42].copy_from_slice(&router_ip);
            send_frame(&mut peer, &frame).await;
            frame = read_frame(&mut peer).await;
        }
        assert_eq!(frame, at_peer);
        assert!(
            active(),
            "data arrived without observed commercial WSS admission"
        );
        send_frame(&mut peer, &reverse).await;
    }
    // The supervisor releases the fixture only once the client has checked the
    // reverse payload or the expected failure and disposed its transport.
    assert_eq!(
        tokio::task::spawn_blocking(take).await.unwrap(),
        b"complete"
    );
    if refusal {
        let sessions = &state.lock().unwrap().sessions;
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key(&("org-cross".into(), peer_hub.into(), 1)));
    }
    stop.send(()).unwrap();
    engine.await.unwrap();
    receipt(
        "RESULT",
        json!({
            "admitted":!refusal, "observedWss":!refusal, "peerPayloadBytes":if refusal {0} else {at_peer.len()},
            "routed":routed, "tls13Required":true, "signedPolicyRevision":1,
        }),
    );
}

async fn wss_round_trip(
    state: &Mutex<State>,
    key: &crate::Key,
    peer: &mut RawPeer,
    outbound: &[u8],
    inbound: &[u8],
) -> [u8; 16] {
    assert_eq!(read_frame(peer).await, outbound);
    let generation = {
        let state = state.lock().unwrap();
        let session = state.sessions.get(key).expect("missing WSS session");
        assert!(session.is_admitted_now());
        assert_eq!(session.transport, "wss_data");
        assert_eq!(session.listener_id, "ssl-tls-2");
        session.generation
    };
    send_frame(peer, inbound).await;
    generation
}

fn witness_snapshot(
    state: &Mutex<State>,
    key: &crate::Key,
    peer: &RawPeer,
    expected_pin: &str,
) -> Value {
    let state = state.lock().unwrap();
    let session = state.sessions.get(key).expect("missing witness session");
    assert!(session.is_admitted_now());
    assert_eq!(session.transport, "tls_tcp");
    assert_eq!(session.listener_id, "ssl-tls-1");
    let pin = hex(&session
        .certificate_sha256
        .expect("witness without certificate identity"));
    assert_eq!(pin, expected_pin);
    let socket = peer.get_ref().0;
    json!({
        "port":key.2, "certificateSha256":pin, "generation":hex(&session.generation),
        "localSocket":socket.local_addr().unwrap().to_string(),
        "remoteSocket":socket.peer_addr().unwrap().to_string(),
    })
}

async fn witness_round_trip(witness: &mut RawPeer, partner: &mut RawPeer, marker: u8) {
    let mut outbound = ethernet(PEER, WITNESS_PARTNER);
    outbound[59] = marker;
    send_frame(witness, &outbound).await;
    assert_eq!(read_frame(partner).await, outbound);
    let mut inbound = ethernet(WITNESS_PARTNER, PEER);
    inbound[59] = marker + 1;
    send_frame(partner, &inbound).await;
    assert_eq!(read_frame(witness).await, inbound);
}

fn signed_server(fixture: &tempfile::TempDir, value: &Value, now: u64) -> Server {
    let doc = serde_json::to_vec(value).unwrap();
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let signer = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
    let approval = serde_json::to_vec(&json!({
        "version":2,"mode":"PRODUCTION_NEW_INSTALLATION","operation":Operation::Genesis,
        "authority_id":"cross-authority","organization_id":"org-cross",
        "owner":"fixture-owner","custodian":"fixture-custodian",
        "approved_at":value["issued_at"],"expires_at":value["expires_at"],
        "policy_sha256":kvp_policy::fingerprint(&doc),"profile_sha256":"a".repeat(64),
        "public_key_sha256":kvp_policy::fingerprint(signer.public_key().as_ref()),
        "base_checkpoint":null,"revocation_review_sha256":"b".repeat(64),
        "excluded_authority_sha256":[],"required_revoked_subjects":[],
    }))
    .unwrap();
    let approved = ApprovedAction::parse(
        &approval,
        &kvp_policy::fingerprint(&approval),
        Operation::Genesis,
        now,
    )
    .unwrap();
    let publication =
        production::issue(&approved, &doc, &[], None, now, |_, sign| sign(&signer)).unwrap();
    let checkpoint = publication.checkpoint().unwrap();
    let trust =
        production::genesis_trust(&approved, &publication, signer.public_key().as_ref(), now)
            .unwrap();
    let trust_bytes = serde_json::to_vec(&trust).unwrap();
    let files = ProductionPolicyFiles {
        history: fixture.path().join("history.json"),
        publication_directory: None,
        trust_anchor: fixture.path().join("trust.json"),
        trust_anchor_sha256: kvp_policy::fingerprint(&trust_bytes),
        checkpoint: fixture.path().join("checkpoint.json"),
        profile_sha256: "a".repeat(64),
    };
    std::fs::write(&files.trust_anchor, trust_bytes).unwrap();
    std::fs::write(&files.checkpoint, serde_json::to_vec(&checkpoint).unwrap()).unwrap();
    std::fs::write(&files.history, serde_json::to_vec(&[publication]).unwrap()).unwrap();
    let revision_path = fixture.path().join("policy.state");
    std::fs::write(&revision_path, []).unwrap();
    let (source, verified) = PolicySource::open_production(files, revision_path, &[7; 32]).unwrap();
    let mut server = Server::new_commercial(verified).unwrap();
    server.set_policy_source(source);
    server
}

async fn open_peer(
    raw: SocketAddr,
    root: CertificateDer<'static>,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    hub: &str,
    expected_port: u32,
) -> RawPeer {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let mut config =
        rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key)
            .unwrap();
    config.alpn_protocols = vec![b"kermaria/5".to_vec()];
    let mut peer = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            tokio::net::TcpStream::connect(raw).await.unwrap(),
        )
        .await
        .unwrap();
    let mut request = b"KVP5\0\x05\x02\x09".to_vec();
    request.push(hub.len() as u8);
    // Both certificate peers share the same engine replay window.
    request.extend_from_slice(&[40 + expected_port as u8; 16]);
    request.extend_from_slice(b"org-cross");
    request.extend_from_slice(hub.as_bytes());
    peer.write_all(&request).await.unwrap();
    let mut response = vec![0; 101 + 9 + hub.len()];
    peer.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[..4], b"KVA5");
    assert_eq!(&response[57..61], &expected_port.to_be_bytes());
    peer
}

async fn read_frame(peer: &mut RawPeer) -> Vec<u8> {
    let length = peer.read_u16().await.unwrap() as usize;
    assert!((60..=1514).contains(&length));
    let mut frame = vec![0; length];
    peer.read_exact(&mut frame).await.unwrap();
    frame
}

async fn send_frame(peer: &mut RawPeer, bytes: &[u8]) {
    peer.write_u16(bytes.len().try_into().unwrap())
        .await
        .unwrap();
    peer.write_all(bytes).await.unwrap();
}

fn ethernet(source: Mac, target: Mac) -> Vec<u8> {
    let mut frame = vec![0x5a; 60];
    frame[..6].copy_from_slice(&target);
    frame[6..12].copy_from_slice(&source);
    frame[12..14].copy_from_slice(&[0x88, 0xb5]);
    frame
}

fn packet(source: Mac, target: Mac, from: [u8; 4], to: [u8; 4], ttl: u8, reply: bool) -> Vec<u8> {
    let mut frame = ethernet(source, target);
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14..34].copy_from_slice(&[
        0x45, 0, 0, 46, 0, 0, 0, 0, ttl, 1, 0, 0, from[0], from[1], from[2], from[3], to[0], to[1],
        to[2], to[3],
    ]);
    frame[34..42].copy_from_slice(&[if reply { 0 } else { 8 }, 0, 0, 0, 0x12, 0x34, 0, 1]);
    let ip_checksum = checksum(&frame[14..34]).to_be_bytes();
    let icmp_checksum = checksum(&frame[34..]).to_be_bytes();
    frame[24..26].copy_from_slice(&ip_checksum);
    frame[36..38].copy_from_slice(&icmp_checksum);
    frame
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = bytes
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn hex(frame: &[u8]) -> String {
    frame.iter().map(|byte| format!("{byte:02x}")).collect()
}
