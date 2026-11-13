#![cfg(all(windows, feature = "test-backend"))]
use kvp_openvpn::windows_tcp_observation::observe;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct TestChild(Child);
impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn spawn(port: u16) -> TestChild {
    TestChild(
        Command::new(env!("CARGO_BIN_EXE_kvp-openvpn-fake-backend"))
            .arg("--lab-tcp")
            .arg(port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}
fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "fake backend did not connect");
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

#[test]
fn native_os_table_matches_only_real_live_child() {
    // Seule une écoute loopback éphémère locale est créée pour le faux backend.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut first = spawn(port);
    let first_stream = accept(&listener);
    let mut second = spawn(port);
    let second_stream = accept(&listener);
    let observed = observe(&first_stream, &mut first.0).unwrap();
    assert_eq!(observed.child_pid(), first.0.id());
    assert_eq!(
        observe(&first_stream, &mut second.0).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        observe(&second_stream, &mut second.0).unwrap().child_pid(),
        second.0.id()
    );
    first.0.kill().unwrap();
    first.0.wait().unwrap();
    assert_eq!(
        observe(&first_stream, &mut first.0).unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
}
