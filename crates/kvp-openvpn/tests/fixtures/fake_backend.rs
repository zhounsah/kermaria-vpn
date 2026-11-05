//! Faux backend strictement réservé aux tests locaux.
#[cfg(target_os = "linux")]
fn main() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 9);
    assert_eq!(args[1], "--config");
    assert_eq!(args[3], "--management");
    assert_eq!(
        &args[5..],
        [
            "unix",
            "--management-client",
            "--management-client-auth",
            "--management-hold"
        ]
    );
    let mode = std::fs::read_to_string(&args[2]).unwrap();
    if mode == "delay" {
        std::thread::sleep(Duration::from_secs(5));
        return;
    }
    let mut socket = UnixStream::connect(&args[4]).unwrap();
    if mode == "idle" {
        std::thread::sleep(Duration::from_secs(5));
        return;
    }
    socket
        .write_all(b">CLIENT:CONNECT,7,8\n>CLIENT:ENV,END\n")
        .unwrap();
    let mut reply = String::new();
    BufReader::new(socket.try_clone().unwrap())
        .read_line(&mut reply)
        .unwrap();
    assert_eq!(reply, "client-deny 7 8 \"policy unavailable\"\n");
}

#[cfg(not(target_os = "linux"))]
fn main() {}
