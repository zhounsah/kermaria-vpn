use kvp_openvpn::provenance::{correlate, Assessment, Reason, TcpRow};
use std::net::{Ipv4Addr, SocketAddrV4};

fn addr(ip: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(ip, port)
}

#[test]
fn tuple_correlation_requires_one_established_row_for_child() {
    let server = addr(Ipv4Addr::LOCALHOST, 40000);
    let peer = addr(Ipv4Addr::LOCALHOST, 40001);
    let row = TcpRow {
        local: peer,
        remote: server,
        owner_pid: 42,
        established: true,
    };
    assert_eq!(
        correlate(server, peer, 42, 10, 11, 10, &[row]),
        Assessment::Candidate
    );
    assert_eq!(
        correlate(server, peer, 43, 10, 11, 10, &[row]),
        Assessment::Denied(Reason::WrongOwner)
    );
    assert_eq!(
        correlate(server, peer, 42, 10, 11, 10, &[row, row]),
        Assessment::Denied(Reason::Ambiguous)
    );
    assert_eq!(
        correlate(
            server,
            peer,
            42,
            10,
            11,
            10,
            &[TcpRow {
                local: server,
                remote: peer,
                ..row
            }]
        ),
        Assessment::Denied(Reason::Missing)
    );
    assert_eq!(
        correlate(
            server,
            peer,
            42,
            10,
            11,
            10,
            &[TcpRow {
                established: false,
                ..row
            }]
        ),
        Assessment::Denied(Reason::Missing)
    );
}

#[test]
fn scope_freshness_and_capacity_are_checked() {
    let server = addr(Ipv4Addr::LOCALHOST, 40000);
    let peer = addr(Ipv4Addr::LOCALHOST, 40001);
    let row = TcpRow {
        local: peer,
        remote: server,
        owner_pid: 42,
        established: true,
    };
    for (s, p, pid) in [
        (addr(Ipv4Addr::UNSPECIFIED, 40000), peer, 42),
        (server, addr(Ipv4Addr::new(10, 0, 0, 1), 40001), 42),
        (server, peer, 0),
        (server, server, 42),
        (server, addr(Ipv4Addr::LOCALHOST, 0), 42),
    ] {
        assert_eq!(
            correlate(s, p, pid, 10, 10, 10, &[row]),
            Assessment::Denied(Reason::InvalidScope)
        );
    }
    for (then, now, age) in [(11, 10, 10), (0, 12, 10), (10, 10, 0), (10, 10, 1001)] {
        assert_eq!(
            correlate(server, peer, 42, then, now, age, &[row]),
            Assessment::Denied(Reason::Stale)
        );
    }
    assert_eq!(
        correlate(server, peer, 42, 10, 10, 10, &vec![row; 65_537]),
        Assessment::Denied(Reason::TooManyRows)
    );
}
