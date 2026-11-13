use kvp_openvpn::{
    client_auth::{Authority, AuthorityVerdict, UntrustedEvidence},
    run_with_authority, Event,
};
use std::io::{BufReader, Cursor};

#[derive(Default)]
struct RecordingAuthority {
    calls: Vec<(String, u32, u32, bool, [u8; 32])>,
    verdict: Option<AuthorityVerdict>,
}
impl Authority for RecordingAuthority {
    fn assess(&mut self, input: &UntrustedEvidence<'_>) -> AuthorityVerdict {
        self.calls.push((
            input.organization.into(),
            input.client_id,
            input.key_id,
            input.reauthentication,
            *input.certificate_sha256,
        ));
        self.verdict.unwrap_or(AuthorityVerdict::Unavailable)
    }
}
fn digest() -> String {
    ["aB"; 32].join(":")
}
fn execute(
    input: &str,
    org: Option<&str>,
    authority: &mut RecordingAuthority,
) -> (String, Vec<Event>, std::io::ErrorKind) {
    let mut output = Vec::new();
    let mut events = Vec::new();
    let error = run_with_authority(
        BufReader::new(Cursor::new(input)),
        &mut output,
        org,
        authority,
        |event| events.push(event),
    )
    .unwrap_err();
    (String::from_utf8(output).unwrap(), events, error.kind())
}

#[test]
fn only_atomic_digest_reaches_authority_and_every_verdict_denies() {
    for verdict in [
        AuthorityVerdict::Unavailable,
        AuthorityVerdict::Denied,
        AuthorityVerdict::Revoked,
    ] {
        let mut authority = RecordingAuthority {
            verdict: Some(verdict),
            ..Default::default()
        };
        let input = format!(">CLIENT:CONNECT,12,3\n>CLIENT:ENV,common_name=untrusted\n>CLIENT:ENV,password=secret\n>CLIENT:ENV,tls_digest_sha256_0={}\n>CLIENT:ENV,END\n", digest());
        let (output, events, _) = execute(&input, Some("org-lab"), &mut authority);
        assert_eq!(output, "client-deny 12 3 \"policy unavailable\"\n");
        assert_eq!(
            authority.calls,
            vec![("org-lab".into(), 12, 3, false, [0xab; 32])]
        );
        assert_eq!(
            events,
            vec![Event::AdmissionDenied {
                client_id: 12,
                key_id: 3
            }]
        );
        assert!(!format!("{output}{events:?}").contains("secret"));
        assert!(!output.contains("client-auth"));
    }
}

#[test]
fn missing_fingerprint_or_organization_never_reaches_authority() {
    for (input, org) in [
        (
            ">CLIENT:CONNECT,1,2\n>CLIENT:ENV,common_name=administrator\n>CLIENT:ENV,END\n"
                .to_owned(),
            Some("org"),
        ),
        (
            format!(
                ">CLIENT:CONNECT,1,2\n>CLIENT:ENV,tls_digest_sha256_0={}\n>CLIENT:ENV,END\n",
                digest()
            ),
            None,
        ),
        (
            format!(
                ">CLIENT:CONNECT,1,2\n>CLIENT:ENV,tls_digest_sha256_0={}\n>CLIENT:ENV,END\n",
                digest()
            ),
            Some("bad org"),
        ),
    ] {
        let mut authority = RecordingAuthority::default();
        let (output, _, _) = execute(&input, org, &mut authority);
        assert_eq!(output, "client-deny 1 2 \"policy unavailable\"\n");
        assert!(authority.calls.is_empty());
    }
}

#[test]
fn reauthentication_denies_and_requests_kill_even_if_revoked() {
    let mut authority = RecordingAuthority {
        verdict: Some(AuthorityVerdict::Revoked),
        ..Default::default()
    };
    let input = format!(
        ">CLIENT:REAUTH,8,9\n>CLIENT:ENV,tls_digest_sha256_0={}\n>CLIENT:ENV,END\n",
        digest()
    );
    let (output, events, _) = execute(&input, Some("org"), &mut authority);
    assert_eq!(
        output,
        "client-deny 8 9 \"policy unavailable\"\nclient-kill 8\n"
    );
    assert!(authority.calls[0].3);
    assert_eq!(
        events,
        vec![Event::ReauthenticationDeniedAndKillRequested {
            client_id: 8,
            key_id: 9
        }]
    );
}

#[test]
fn malformed_duplicate_or_incomplete_blocks_fail_closed() {
    let good = digest();
    for body in [format!(">CLIENT:ENV,tls_digest_sha256_0={good}\n>CLIENT:ENV,tls_digest_sha256_0={good}\n>CLIENT:ENV,END\n"), ">CLIENT:ENV,a=1\n>CLIENT:ENV,a=2\n>CLIENT:ENV,END\n".into(), ">CLIENT:ENV,tls_digest_sha256_0=bad\n>CLIENT:ENV,END\n".into(), format!(">CLIENT:ENV,tls_digest_sha256_0={good}\n"), ">CLIENT:ENV,x\n>CLIENT:ENV,END\n".into(), ">CLIENT:CONNECT,2,2\n>CLIENT:ENV,END\n".into(), ">CLIENT:ENV,x=abc\rdef\n>CLIENT:ENV,END\n".into(), format!("{}>CLIENT:ENV,END\n", (0..129).map(|i| format!(">CLIENT:ENV,k{i}=v\n")).collect::<String>())] {
        let mut authority=RecordingAuthority::default();
        let (output,events,_) = execute(&format!(">CLIENT:CONNECT,1,2\n{body}"),Some("org"),&mut authority);
        assert!(output.is_empty()); assert!(events.is_empty()); assert!(authority.calls.is_empty());
    }
    let mut authority = RecordingAuthority::default();
    let (output, _, _) = execute(
        &format!(">CLIENT:ENV,tls_digest_sha256_0={good}\n"),
        Some("org"),
        &mut authority,
    );
    assert!(output.is_empty());
    assert!(authority.calls.is_empty());
}

#[test]
fn repeated_pair_stops_before_second_decision() {
    let mut authority = RecordingAuthority::default();
    let block = format!(
        ">CLIENT:CONNECT,1,2\n>CLIENT:ENV,tls_digest_sha256_0={}\n>CLIENT:ENV,END\n",
        digest()
    );
    let (output, events, error) = execute(&(block.clone() + &block), Some("org"), &mut authority);
    assert_eq!(error, std::io::ErrorKind::InvalidData);
    assert_eq!(output, "client-deny 1 2 \"policy unavailable\"\n");
    assert_eq!(authority.calls.len(), 1);
    assert_eq!(events.len(), 1);
}
