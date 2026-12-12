//! Opt-in local exchange with real Community processes in anonymous namespaces.
#![cfg(target_os = "linux")]
use kvp_openvpn::{
    client_auth::{PendingPeer, StageCredentialField},
    single_peer_admission::{EstablishedPeer, SinglePeerAdmission},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::fd::FromRawFd,
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

const ENABLED: &str = "KVP_OPENVPN_NATIVE_PEER";

#[test]
#[ignore = "requires an approved Community image and privileged isolated namespaces"]
fn real_peer_certificate_and_same_ca_wrong_peer() {
    assert_eq!(std::env::var(ENABLED).as_deref(), Ok("LAB_ONLY"));
    let output = Command::new("/usr/bin/timeout")
        .args(["--kill-after=5s", "75s", "/usr/bin/python3", "-B"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/native_peer_certificate.py"))
        .arg(std::env::current_exe().unwrap())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for label in [
        "peer_certificate_admitted=true",
        "same_ca_wrong_peer_refused=true",
        "wrong_stage_refused=true",
        "live_stage_denied=true",
        "revoked_peer_refused_before_stage=true",
        "pin_does_not_bypass_ca=true",
        "authorized_traffic_each_way=true",
        "bound_mtls_confirmation=true",
        "wrong_confirmation_peer_refused=true",
        "isolated_baselines_restored=true",
    ] {
        assert!(stdout.contains(label), "{label}: {stdout}");
    }
    print!("{stdout}");
}

#[test]
#[ignore = "invoked by the local fixture with a dedicated inherited management socket"]
fn inspect_owned_community_fixture_socket() {
    assert_eq!(std::env::var(ENABLED).as_deref(), Ok("LAB_ONLY"));
    let fd = std::env::var("KVP_PEER_FIXTURE_FD")
        .unwrap()
        .parse::<i32>()
        .unwrap();
    assert!(fd > 2);
    // SAFETY: the fixture passes a dedicated inherited Unix stream fd.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let pid = std::env::var("KVP_PEER_FIXTURE_PID")
        .unwrap()
        .parse::<u32>()
        .unwrap();
    let mut credentials = [0u32; 3];
    let mut size = std::mem::size_of_val(&credentials) as u32;
    extern "C" {
        fn getsockopt(fd: i32, level: i32, name: i32, value: *mut u32, length: *mut u32) -> i32;
    }
    // SOL_SOCKET, SO_PEERCRED on Linux. Ensure the expected process still owns the peer.
    assert_eq!(
        unsafe { getsockopt(fd, 1, 17, credentials.as_mut_ptr(), &mut size) },
        0
    );
    assert_eq!(size, 12);
    assert_eq!(credentials[0], pid);
    let expected = std::env::var("KVP_PEER_FIXTURE_CERT_SHA256").unwrap();
    assert_eq!(expected.len(), 64);
    let certificate: [u8; 32] =
        std::array::from_fn(|i| u8::from_str_radix(&expected[i * 2..i * 2 + 2], 16).unwrap());
    let stage =
        std::fs::read_to_string(std::env::var_os("KVP_PEER_FIXTURE_STAGE_FILE").unwrap()).unwrap();
    let mut credentials = stage.lines();
    let expected_login = credentials.next().unwrap();
    let expected_secret = credentials.next().unwrap();
    assert!(credentials.next().is_none());
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let deadline = Instant::now() + Duration::from_secs(12);
    writer
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    writeln!(writer, "hold release").unwrap();
    for _ in 0..96 {
        let delay = deadline.saturating_duration_since(Instant::now());
        assert!(!delay.is_zero(), "management fixture deadline");
        reader.get_ref().set_read_timeout(Some(delay)).unwrap();
        let mut line = Vec::new();
        let n = Read::take(&mut reader, 4097)
            .read_until(b'\n', &mut line)
            .unwrap();
        assert!((1..=4096).contains(&n) && line.last() == Some(&b'\n'));
        let line = std::str::from_utf8(&line[..n - 1])
            .unwrap()
            .trim_end_matches('\r');
        if line.starts_with(">CLIENT:CONNECT,") {
            let request = PendingPeer::read(line, &mut reader, |field, observed| match field {
                StageCredentialField::LeaseName => observed == expected_login,
                StageCredentialField::StageSecret => observed == expected_secret,
            })
            .unwrap();
            let cert_matches = request.peer_certificate_sha256() == &certificate;
            let issued =
                SinglePeerAdmission::new(certificate, "10.253.0.17".parse().unwrap(), 24, deadline)
                    .unwrap()
                    .respond(request, &mut writer, |pending, assigned| {
                        assert_eq!(pending.peer_certificate_sha256(), &certificate);
                        assert_eq!(assigned.to_string(), "10.253.0.17");
                        if std::env::var("KVP_PEER_FIXTURE_DENY_STAGE").as_deref() == Ok("1") {
                            return Err(std::io::ErrorKind::PermissionDenied.into());
                        }
                        Ok(())
                    })
                    .unwrap();
            assert!(
                issued
                    == (cert_matches
                        && request.stage_credentials_match()
                        && std::env::var("KVP_PEER_FIXTURE_DENY_STAGE").as_deref() != Ok("1"))
            );
            if issued {
                let observed =
                    EstablishedPeer::observe(&mut reader, request, "10.253.0.17".parse().unwrap())
                        .expect("Community did not confirm the same peer and address");
                assert_eq!(observed.peer_certificate_sha256(), &certificate);
                assert_eq!(observed.assigned_ip().to_string(), "10.253.0.17");
                #[cfg(feature = "community-runtime")]
                {
                    let live = kvp_openvpn::single_peer_admission::read_live_peer(
                        &mut reader,
                        &mut writer,
                        &observed,
                    )
                    .expect("Community status did not confirm the same peer and address");
                    assert_eq!(live.client_id, u64::from(observed.client_id()));
                }
            }
            println!(
                "leaf_matches_expected={cert_matches} stage_credentials_match={}",
                request.stage_credentials_match()
            );
            return;
        }
    }
    panic!("expected managed peer did not request authorization");
}
