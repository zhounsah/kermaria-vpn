//! Faux backend strictement réservé aux tests locaux.
#[cfg(windows)]
#[path = "../../src/windows_atomic_lab.rs"]
mod windows_atomic_lab;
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
    if mode == "image-change" {
        use std::os::unix::process::CommandExt;
        let go = std::path::Path::new(&args[4])
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("swap");
        socket
            .write_all(b">HOLD:Waiting for hold release:0\n")
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !go.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = std::process::Command::new("/usr/bin/sleep").arg("5").exec();
        return;
    }
    if mode == "trickle" {
        for byte in b">INFO:slowly sending without newline" {
            if socket.write_all(&[*byte]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        return;
    }
    if mode == "flood" {
        for _ in 0..1000000 {
            if socket.write_all(b">INFO:keepalive\n").is_err() {
                return;
            }
        }
        return;
    }
    if mode == "bad-hold" {
        socket
            .write_all(b">HOLD:Waiting for hold release:4294967296\n")
            .unwrap();
        std::thread::sleep(Duration::from_secs(5));
        return;
    }
    if [
        "held",
        "bad-state",
        "duplicate-state",
        "state-trickle",
        "sealed",
    ]
    .contains(&mode.as_str())
    {
        if mode == "sealed" {
            // Vérifie réellement les seals du memfd hérité, pas un booléen.
            use std::fs::OpenOptions;
            let mut file = OpenOptions::new().write(true).open(&args[2]).unwrap();
            assert_eq!(
                file.write_all(b"altered").unwrap_err().raw_os_error(),
                Some(1)
            );
            assert_eq!(file.set_len(0).unwrap_err().raw_os_error(), Some(1));
        }
        socket
            .write_all(b">INFO:Management Interface\n>HOLD:Waiting for hold release:0\n")
            .unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        for _ in 0..4 {
            let mut command = String::new();
            if reader.read_line(&mut command).unwrap_or(0) == 0 {
                return;
            }
            assert_eq!(command, "version\n");
            socket
                .write_all(b"OpenVPN Version: OpenVPN 2.7.8 fixture\nManagement Version: 5\nEND\n")
                .unwrap();
            command.clear();
            if reader.read_line(&mut command).unwrap_or(0) == 0 {
                return;
            }
            assert_eq!(command, "state\n");
            let response: &[u8] = match mode.as_str() {
                "bad-state" => b"1,CONNECTED,SUCCESS\nEND\n",
                "duplicate-state" => b"1,INITIAL,\n1,INITIAL,\nEND\n",
                _ => b"1,INITIAL,\nEND\n",
            };
            for byte in response {
                if socket.write_all(&[*byte]).is_err() {
                    return;
                }
                if mode == "state-trickle" {
                    std::thread::sleep(Duration::from_millis(40));
                }
            }
        }
        return;
    }
    if mode == "idle" {
        std::thread::sleep(Duration::from_secs(5));
        return;
    }
    if mode == "digest-reauth" {
        let digest = ["ab"; 32].join(":");
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        write!(
            socket,
            ">CLIENT:CONNECT,7,8\n>CLIENT:ENV,tls_digest_sha256_0={digest}\n>CLIENT:ENV,END\n"
        )
        .unwrap();
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        assert_eq!(reply, "client-deny 7 8 \"policy unavailable\"\n");
        write!(
            socket,
            ">CLIENT:REAUTH,7,9\n>CLIENT:ENV,tls_digest_sha256_0={digest}\n>CLIENT:ENV,END\n"
        )
        .unwrap();
        reply.clear();
        reader.read_line(&mut reply).unwrap();
        assert_eq!(reply, "client-deny 7 9 \"policy unavailable\"\n");
        reply.clear();
        reader.read_line(&mut reply).unwrap();
        assert_eq!(reply, "client-kill 7\n");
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
    if args.get(1).is_some_and(|arg| arg == "--lab-atomic") {
        assert_eq!(args.len(), 5);
        windows_atomic_lab::run(
            args[2].to_str().unwrap(),
            args[3].to_str().unwrap().parse().unwrap(),
            args[4].to_str().unwrap(),
        )
        .unwrap();
        return;
    }
    if args.len() == 3 && args[1] == "--lab-job-tree" {
        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--lab-job-descendant")
            .arg(&args[2])
            .creation_flags(0x0800_0000)
            .spawn()
            .unwrap();
        let _ = child.wait();
        return;
    }
    if args.len() == 3 && args[1] == "--lab-job-descendant" {
        use std::io::{Read, Write};
        let port: u16 = args[2].to_str().unwrap().parse().unwrap();
        let mut stream =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        stream.write_all(&std::process::id().to_le_bytes()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = stream.read(&mut [0; 1]);
        return;
    }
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
    if args.len() == 3
        && [
            "--lab-hold",
            "--lab-delayed-hold",
            "--lab-client",
            "--lab-bad-hold",
            "--lab-trickle",
            "--lab-big",
        ]
        .iter()
        .any(|mode| args[1] == *mode)
    {
        use std::io::{Read, Write};
        let port: u16 = args[2].to_str().unwrap().parse().unwrap();
        let mut stream =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        match args[1].to_str().unwrap() {
            "--lab-delayed-hold" => {
                std::thread::sleep(Duration::from_millis(120));
                stream
                    .write_all(b">HOLD:Waiting for hold release:0\r\n")
                    .unwrap();
            }
            "--lab-hold" => stream
                .write_all(b">INFO:Management Interface\r\n>HOLD:Waiting for hold release:0\r\n")
                .unwrap(),
            "--lab-client" => stream.write_all(b">CLIENT:CONNECT,1,2\n").unwrap(),
            "--lab-bad-hold" => stream
                .write_all(b">HOLD:Waiting for hold release:4294967296\n")
                .unwrap(),
            "--lab-big" => {
                let _ = stream.write_all(&vec![b'x'; 1026]);
            }
            "--lab-trickle" => {
                for byte in b">INFO:slow drip" {
                    if stream.write_all(&[*byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(70));
                }
            }
            _ => unreachable!(),
        }
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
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
