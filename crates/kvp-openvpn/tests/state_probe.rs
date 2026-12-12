use kvp_openvpn::state_probe::{query, BackendState};
use std::io::{BufRead, BufReader, Cursor};

#[test]
fn state_is_only_a_sanitized_backend_observation() {
    let mut input = BufReader::new(Cursor::new(
        b"1700000000,CONNECTED,SUCCESS,10.0.0.2,198.18.0.1,1194,198.18.0.2,40000,\r\nEND\r\n",
    ));
    let mut output = Vec::new();
    let result = query(&mut input, &mut output).unwrap();
    assert_eq!(result.state, BackendState::Connected);
    assert_eq!(result.timestamp_unix_seconds, 1700000000);
    assert_eq!(output, b"state\n");
    assert!(!format!("{result:?}").contains("10.0.0.2"));
}

#[test]
fn state_rejects_ambiguity_notifications_and_bad_input() {
    let too_long = format!("1,WAIT,{}\nEND\n", "x".repeat(2050));
    for input in [
        "END\n",
        "1,WAIT,\n",
        "1,WAIT,\n2,AUTH,\nEND\n",
        "1,WAIT,\n>CLIENT:CONNECT,1,2\nEND\n",
        ">STATE:1,CONNECTED,\nEND\n",
        ">PASSWORD:Need credentials\nEND\n",
        "1,CONNECTED,ERROR\nEND\n",
        "1,CONNECTED,ROUTE_ERROR\nEND\n",
        "1,CONNECTED,\nEND\n",
        "1,FUTURE,\nEND\n",
        "0,WAIT,\nEND\n",
        "18446744073709551616,WAIT,\nEND\n",
        "1,WAIT,\0\nEND\n",
        "1,WAIT,a,b,c,d,e,f,g,h\nEND\n",
        too_long.as_str(),
    ] {
        let mut reader = BufReader::new(Cursor::new(input.as_bytes()));
        assert!(query(&mut reader, &mut Vec::new()).is_err());
    }
}

#[test]
fn state_preserves_buffered_notifications_after_end() {
    let mut input = BufReader::new(Cursor::new(b"1,WAIT,\nEND\n>CLIENT:CONNECT,1,2\n"));
    assert_eq!(
        query(&mut input, &mut Vec::new()).unwrap().state,
        BackendState::Wait
    );
    let mut next = String::new();
    input.read_line(&mut next).unwrap();
    assert_eq!(next, ">CLIENT:CONNECT,1,2\n");
}
