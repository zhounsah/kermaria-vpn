#![cfg(any(windows, unix))]
//! LAB fixture only: parses script source and uses a fake local AF_UNIX VICI
//! peer. No script is executed and no credential is read or sent.
use kvp_ipsec::strongswan::{prepare_windows_site, StrongSwan};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    thread,
};

const DRAFT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../lab/ipsec-s2s/Create-IpsecCustomPortDraft.ps1"
));
const PEER: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../lab/ipsec-s2s/Prepare-IpsecLinuxResponder.ps1"
));

fn one<'a>(s: &'a str, begin: &str, end: &str) -> &'a str {
    assert_eq!(s.matches(begin).count(), 1, "missing or ambiguous {begin}");
    s.split_once(begin)
        .unwrap()
        .1
        .split_once(end)
        .expect("missing delimiter")
        .0
}
fn draft_value<'a>(config: &'a str, key: &str) -> &'a str {
    one(config, &format!("{key}='"), "'")
}
fn draft_array<'a>(config: &'a str, key: &str) -> &'a str {
    one(config, &format!("{key}=@('"), "')")
}
fn draft_number(config: &str, key: &str) -> u64 {
    one(config, &format!("{key}="), ";").parse().unwrap()
}
fn peer_value<'a>(section: &'a str, key: &str) -> &'a str {
    let rows: Vec<_> = section
        .lines()
        .filter_map(|line| {
            let (name, value) = line.trim().split_once('=')?;
            (name.trim() == key).then(|| value.trim())
        })
        .collect();
    assert_eq!(rows.len(), 1, "missing or ambiguous peer field {key}");
    rows[0]
}
fn peer_section<'a>(config: &'a str, name: &str) -> &'a str {
    one(config, &format!("    {name} {{"), "    }")
}

#[derive(Default, Debug)]
struct Node {
    values: BTreeMap<String, String>,
    lists: BTreeMap<String, Vec<String>>,
    sections: BTreeMap<String, Node>,
}
fn take<'a>(input: &mut &'a [u8], n: usize) -> &'a [u8] {
    assert!(input.len() >= n, "truncated fake VICI message");
    let (a, b) = input.split_at(n);
    *input = b;
    a
}
fn name(input: &mut &[u8]) -> String {
    let n = take(input, 1)[0] as usize;
    String::from_utf8(take(input, n).to_vec()).unwrap()
}
fn value(input: &mut &[u8]) -> String {
    let n = take(input, 2);
    let len = u16::from_be_bytes([n[0], n[1]]) as usize;
    String::from_utf8(take(input, len).to_vec()).unwrap()
}
fn node(input: &mut &[u8], nested: bool) -> Node {
    let mut result = Node::default();
    while !input.is_empty() {
        match take(input, 1)[0] {
            1 => {
                let key = name(input);
                let child = node(input, true);
                assert!(result.sections.insert(key, child).is_none());
            }
            2 if nested => return result,
            3 => {
                let key = name(input);
                let data = value(input);
                assert!(result.values.insert(key, data).is_none());
            }
            4 => {
                let key = name(input);
                let mut values = Vec::new();
                loop {
                    match take(input, 1)[0] {
                        5 => values.push(value(input)),
                        6 => break,
                        x => panic!("invalid list token {x}"),
                    }
                }
                assert!(result.lists.insert(key, values).is_none());
            }
            x => panic!("invalid VICI token {x}"),
        }
    }
    assert!(!nested, "truncated section");
    result
}
fn recv(stream: &mut impl Read) -> Vec<u8> {
    let mut n = [0; 4];
    stream.read_exact(&mut n).unwrap();
    let mut b = vec![0; u32::from_be_bytes(n) as usize];
    stream.read_exact(&mut b).unwrap();
    b
}
fn send(stream: &mut impl Write, data: &[u8]) {
    stream
        .write_all(&(data.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(data).unwrap();
}
fn conns(names: &[&str]) -> Vec<u8> {
    let mut b = b"\x01\x04\x05conns".to_vec();
    for name in names {
        b.push(5);
        b.extend_from_slice(&(name.len() as u16).to_be_bytes());
        b.extend_from_slice(name.as_bytes());
    }
    b.push(6);
    b
}
fn captured_profile(document: &[u8], nat: bool) -> Node {
    let path = std::env::temp_dir().join(format!(
        "kvp-lab-contract-{}-{}-{}.sock",
        std::process::id(),
        nat,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    #[cfg(windows)]
    let listener = {
        use socket2::{Domain, SockAddr, Socket, Type};
        let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        s.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        s.listen(4).unwrap();
        s
    };
    let worker = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        assert_eq!(recv(&mut s), b"\0\x09get-conns");
        send(&mut s, &conns(&["fixture-foreign"]));
        drop(s);
        let (mut s, _) = listener.accept().unwrap();
        assert_eq!(recv(&mut s), b"\x03\x07list-sa");
        send(&mut s, &[5]);
        let request = recv(&mut s);
        assert!(request.starts_with(b"\0\x08list-sas"));
        send(&mut s, &[1]);
        drop(s);
        let (mut s, _) = listener.accept().unwrap();
        let request = recv(&mut s);
        assert!(request.starts_with(b"\0\x09load-conn"));
        let mut bytes = &request[11..];
        let parsed = node(&mut bytes, false);
        assert!(bytes.is_empty());
        send(&mut s, b"\x01\x03\x07success\0\x03yes");
        drop(s);
        let (mut s, _) = listener.accept().unwrap();
        assert_eq!(recv(&mut s), b"\0\x09get-conns");
        send(
            &mut s,
            &conns(&["fixture-foreign", "kvp-ipsec-lab-port-tunnel"]),
        );
        parsed
    });
    let site = prepare_windows_site(document, nat).unwrap();
    let backend = StrongSwan {
        swanctl: PathBuf::new(),
        uri: format!("unix://{}", path.to_string_lossy().replace('\\', "/")),
    };
    backend.stage_windows_site_connection(&site).unwrap();
    let result = worker.join().unwrap();
    std::fs::remove_file(path).unwrap();
    result
}

#[test]
fn lab_draft_and_responder_match_site_contract_without_psk() {
    let draft_source = DRAFT.replace("\r\n", "\n");
    let peer_source = PEER.replace("\r\n", "\n");
    let config = one(&draft_source, "$config=@{tunnel_id=", "\n        $secret=");
    assert!(config.starts_with("'ipsec-lab-port-tunnel';"));
    assert!(config.contains("ike_version='ikev1'"));
    assert!(config.contains("wan_interface=$iface.Name"));
    assert!(
        !config.contains("local_identity=") && !config.contains("remote_identity="),
        "explicit identities require contract review"
    );
    assert!(config.contains("mtu=$null;mss=$null"));
    assert!(config.contains("authentication=@{type='pre_shared_key';"));
    assert!(config.contains("network=@{mode='policy_based'}"));
    assert!(config.contains("profile=@{mode='auto'}"));
    let local = draft_value(config, "local_address");
    let remote = draft_value(config, "remote_endpoint");
    let local_ts = draft_array(config, "local_subnets");
    let remote_ts = draft_array(config, "remote_subnets");
    let ike_port = draft_number(config, "local_ike_port");
    let natt_port = draft_number(config, "local_natt_port");
    let reqid = draft_number(config, "request_id_base");
    let peer = one(&peer_source, "$config=@\"\n", "\nsecrets {");
    assert_eq!(peer_value(peer, "version"), "1");
    assert_eq!(peer_value(peer, "local_addrs"), remote);
    assert_eq!(peer_value(peer, "remote_addrs"), local);
    assert_eq!(peer_value(peer_section(peer, "local"), "id"), remote);
    assert_eq!(peer_value(peer_section(peer, "remote"), "id"), local);
    assert_eq!(peer_value(peer_section(peer, "local"), "auth"), "psk");
    assert_eq!(peer_value(peer_section(peer, "remote"), "auth"), "psk");
    // Only the literal identity selectors are inspected; the interpolated
    // credential value is neither evaluated nor extracted.
    let credential_selectors = one(&peer_source, "\nsecrets {", "\n\"@");
    assert_eq!(peer_value(credential_selectors, "id-1"), remote);
    assert_eq!(peer_value(credential_selectors, "id-2"), local);
    assert_eq!(peer_value(peer, "local_ts"), remote_ts);
    assert_eq!(peer_value(peer, "remote_ts"), local_ts);
    assert_eq!(peer_value(peer, "mode"), "tunnel");
    assert!(
        !peer.lines().any(|line| matches!(
            line.trim().split_once('=').map(|p| p.0.trim()),
            Some("local_port" | "remote_port")
        )),
        "peer explicit port requires review"
    );
    let document=serde_json::to_vec(&serde_json::json!({"tunnel_id":"ipsec-lab-port-tunnel","local_address":local,"wan_interface":"lab0","remote_endpoint":remote,"local_ike_port":ike_port,"local_natt_port":natt_port,"request_id_base":reqid,"ike_version":"ikev1","authentication":{"type":"pre_shared_key","credential":"fixture-reference-only"},"network":{"mode":"policy_based"},"local_subnets":[local_ts],"remote_subnets":[remote_ts],"profile":{"mode":"auto"},"mtu":null,"mss":null})).unwrap();
    let profile = prepare_windows_site(&document, false).unwrap();
    assert_eq!(
        profile.local_identity(),
        peer_value(peer_section(peer, "remote"), "id")
    );
    assert_eq!(
        profile.remote_identity(),
        peer_value(peer_section(peer, "local"), "id")
    );
    for nat in [false, true] {
        let loaded = captured_profile(&document, nat);
        let connection = &loaded.sections["kvp-ipsec-lab-port-tunnel"];
        assert_eq!(connection.values["version"], "1");
        assert_eq!(connection.lists["local_addrs"], [local]);
        assert_eq!(connection.lists["remote_addrs"], [remote]);
        assert_eq!(
            connection.lists["proposals"],
            [peer_value(peer, "proposals")]
        );
        assert_eq!(connection.sections["local"].values["id"], local);
        assert_eq!(connection.sections["remote"].values["id"], remote);
        let child = &connection.sections["children"].sections["kvp-ipsec-lab-port-tunnel-net-1"];
        assert_eq!(child.values["mode"], peer_value(peer, "mode"));
        assert_eq!(child.values["reqid"], reqid.to_string());
        assert_eq!(child.lists["local_ts"], [peer_value(peer, "remote_ts")]);
        assert_eq!(child.lists["remote_ts"], [peer_value(peer, "local_ts")]);
        assert_eq!(
            child.lists["esp_proposals"],
            [peer_value(peer, "esp_proposals")]
        );
        assert_eq!(
            connection.values["local_port"],
            (if nat { natt_port } else { ike_port }).to_string()
        );
        if nat {
            assert_eq!(connection.values["remote_port"], "4500");
            assert_eq!(connection.values["encap"], "yes");
        } else {
            assert!(!connection.values.contains_key("remote_port"));
        }
    }
    assert_eq!((ike_port, natt_port), (55424, 55425));
}
