use kvp_openvpn::version_probe::query;
use std::io::{BufReader, Cursor};

fn fake(
    input: &str,
) -> (
    std::io::Result<kvp_openvpn::version_probe::VersionObservation>,
    String,
) {
    let mut output = Vec::new();
    let result = query(&mut BufReader::new(Cursor::new(input)), &mut output);
    (result, String::from_utf8(output).unwrap())
}

#[test]
fn reads_bounded_version_without_accepting_a_session() {
    let (result, sent) = fake(">INFO:management\r\n>HOLD:waiting\r\nOpenVPN Version: OpenVPN 2.7.8 test\r\nManagement Version: 5\r\nEND\r\n");
    let result = result.unwrap();
    assert_eq!(result.description, "OpenVPN 2.7.8 test");
    assert_eq!(result.management_version, 5);
    assert_eq!(sent, "version\n");
}

#[test]
fn rejects_ambiguous_incomplete_or_interleaved_responses() {
    for input in [
        "OpenVPN Version: OpenVPN 2.7.8\nManagement Version: 5\n",
        "OpenVPN Version: OpenVPN 2.7.8\nOpenVPN Version: OpenVPN 2.7.9\nManagement Version: 5\nEND\n",
        "OpenVPN Version: OpenVPN 2.7.8\nManagement Version: 5\nManagement Version: 6\nEND\n",
        "OpenVPN Version: OpenVPN 2.7.8\nManagement Version: 0\nEND\n",
        "OpenVPN Version: OpenVPN 2.7.8\n>CLIENT:CONNECT,1,2\n",
        "OpenVPN Version: OpenVPN 2.7.8\nERROR: failed\n",
        "OpenVPN Version: OpenVPN 2.7.8\0\nManagement Version: 5\nEND\n",
        "OpenVPN Version: Other\nManagement Version: 5\nEND\n",
    ] { let (result, sent) = fake(input); assert!(result.is_err()); assert_eq!(sent, "version\n"); }
}

#[test]
fn rejects_oversized_or_unending_inputs() {
    for input in [
        format!("OpenVPN Version: {}\n", "x".repeat(1024)),
        ">INFO:x\n".repeat(17),
    ] {
        assert!(fake(&input).0.is_err());
    }
}

#[test]
fn buffered_client_notification_survives_version_query() {
    let source = Cursor::new(b"OpenVPN Version: OpenVPN 2.7.8\nManagement Version: 5\nEND\n>CLIENT:CONNECT,1,2\n>CLIENT:ENV,END\n".as_slice());
    let mut reader = BufReader::new(source);
    let mut sent = Vec::new();
    query(&mut reader, &mut sent).unwrap();
    let mut events = Vec::new();
    let err = kvp_openvpn::run(&mut reader, &mut sent, |e| events.push(e)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(sent, b"version\nclient-deny 1 2 \"policy unavailable\"\n");
    assert_eq!(
        events,
        vec![kvp_openvpn::Event::AdmissionDenied {
            client_id: 1,
            key_id: 2
        }]
    );
}
