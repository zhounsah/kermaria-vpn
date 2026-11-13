use kvp_openvpn::{run, Event};
use std::io::{BufReader, Cursor};

fn simulate(input: &str) -> (String, Vec<Event>, std::io::ErrorKind) {
    let mut out = Vec::new();
    let mut audit = Vec::new();
    let result = run(BufReader::new(Cursor::new(input)), &mut out, |e| {
        audit.push(e)
    });
    (
        String::from_utf8(out).unwrap(),
        audit,
        result.unwrap_err().kind(),
    )
}

#[test]
fn deny_connect_and_kill_reauth_without_leaking_environment() {
    let (commands, events, error) = simulate(concat!(
        ">CLIENT:CONNECT,12,3\n>CLIENT:ENV,password=secret\n>CLIENT:ENV,END\n",
        ">CLIENT:REAUTH,12,4\n>CLIENT:ENV,END\n",
        ">CLIENT:ESTABLISHED,12\n>CLIENT:ENV,END\n",
        ">CLIENT:DISCONNECT,12\n>CLIENT:ENV,END\n"
    ));
    assert_eq!(commands, "client-deny 12 3 \"policy unavailable\"\nclient-deny 12 4 \"policy unavailable\"\nclient-kill 12\nclient-kill 12\n");
    assert_eq!(events.len(), 4);
    assert_eq!(
        events[0],
        Event::AdmissionDenied {
            client_id: 12,
            key_id: 3
        }
    );
    assert_eq!(error, std::io::ErrorKind::UnexpectedEof);
    assert!(!format!("{events:?}{commands}").contains("secret"));
}

#[test]
fn malformed_ids_truncation_and_injection_fail_closed() {
    for input in [
        ">CLIENT:CONNECT,1,2;client-auth\n",
        ">CLIENT:CONNECT,1,2\n>CLIENT:ENV,x=y\n",
        ">CLIENT:CONNECT,4294967296,2\n",
        ">CLIENT:CONNECT,1,2\n>CLIENT:CONNECT,2,3\n",
    ] {
        let (commands, events, _) = simulate(input);
        assert!(commands.is_empty());
        assert!(events.is_empty());
    }
}

#[test]
fn bounds_and_backend_errors_abort() {
    for input in [
        format!(">CLIENT:ENV,{}\n", "x".repeat(4096)),
        format!(">CLIENT:CONNECT,1,2\n{}", ">CLIENT:ENV,x=y\n".repeat(129)),
        "ERROR: denied\n".into(),
    ] {
        let (commands, _, error) = simulate(&input);
        assert!(commands.is_empty());
        assert_ne!(error, std::io::ErrorKind::UnexpectedEof);
    }
}

#[test]
fn certificate_fingerprint_alone_never_authorizes() {
    let digest = std::iter::repeat_n("ab", 32).collect::<Vec<_>>().join(":");
    let input =
        format!(">CLIENT:CONNECT,7,8\n>CLIENT:ENV,tls_digest_sha256_0={digest}\n>CLIENT:ENV,END\n");
    let (commands, events, _) = simulate(&input);
    assert_eq!(commands, "client-deny 7 8 \"policy unavailable\"\n");
    assert_eq!(
        events,
        vec![Event::AdmissionDenied {
            client_id: 7,
            key_id: 8
        }]
    );
}

#[test]
fn reports_hold_and_fails_closed_on_password_request() {
    let (commands, events, error) =
        simulate(">HOLD:Waiting for hold release:0\n>PASSWORD:Need 'Auth' username/password\n");
    assert!(commands.is_empty());
    assert_eq!(events, vec![Event::ManagementHoldObserved]);
    assert_eq!(error, std::io::ErrorKind::Other);
    for bad in [">HOLD:other\n", ">HOLD:Waiting for hold release:1x\n"] {
        let (commands, events, error) = simulate(bad);
        assert!(commands.is_empty());
        assert!(events.is_empty());
        assert_eq!(error, std::io::ErrorKind::InvalidData);
    }
}
