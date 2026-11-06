//! Faux backend strictement réservé aux tests locaux.
#[cfg(target_os = "linux")]
fn main() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 10);
    assert_eq!(args[1], "--config");
    assert_eq!(args[3], "--management");
    assert_eq!(
        &args[5..],
        [
            "unix",
            "--management-client",
            "--management-client-auth",
            "--management-hold",
            "--management-query-passwords"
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

#[cfg(windows)]
fn main() {
    use std::time::Duration;
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 2 && args[1] == "--lab-idle" {
        std::thread::sleep(Duration::from_secs(10));
        return;
    }
    if args.len() == 3 && args[1] == "--lab-tcp" {
        use std::io::Read;
        let port: u16 = args[2].to_str().unwrap().parse().unwrap();
        let mut stream =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let _ = stream.read(&mut [0u8; 1]);
        return;
    }
    assert_eq!(args.len(), 2);
    assert_eq!(args[1], "--version");
    let exe = std::env::current_exe().unwrap();
    match exe.file_stem().unwrap().to_str().unwrap() {
        "idle" => std::thread::sleep(Duration::from_secs(5)),
        "error" => std::process::exit(7),
        "ok" => (),
        _ => std::process::exit(9),
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn main() {}
