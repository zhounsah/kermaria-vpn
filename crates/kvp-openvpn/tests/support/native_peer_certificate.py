"""Community peer-certificate exercise. All addresses and PKI stay in this fixture."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

import native_tun_lab as lab


def pki(root):
    def openssl(*args):
        return lab.bounded(["/usr/bin/openssl", *args])

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
            "-subj", "/CN=Community fixture CA", "-keyout", str(root / "ca.key"),
            "-out", str(root / "ca.pem"), "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for subject, eku in (("server", "serverAuth"), ("enrolled", "clientAuth"), ("other", "clientAuth")):
        ext = root / (subject + ".ext")
        ext.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage={eku}\n")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-sha256", "-subj", f"/CN={subject}",
                "-keyout", str(root / (subject + ".key")), "-out", str(root / (subject + ".csr")))
        openssl("x509", "-req", "-days", "1", "-sha256", "-CA", str(root / "ca.pem"),
                "-CAkey", str(root / "ca.key"), "-CAcreateserial", "-in", str(root / (subject + ".csr")),
                "-out", str(root / (subject + ".pem")), "-extfile", str(ext))
    (root / "index").touch()
    (root / "ca.conf").write_text(f"[ca]\ndefault_ca=fixture\n[fixture]\n"
                                f"database={root}/index\ncertificate={root}/ca.pem\n"
                                f"private_key={root}/ca.key\ndefault_md=sha256\ndefault_crl_days=1\n")
    openssl("ca", "-batch", "-gencrl", "-config", str(root / "ca.conf"), "-out", str(root / "crl.pem"))
    return hashlib.sha256(openssl("x509", "-in", str(root / "enrolled.pem"), "-outform", "DER")).hexdigest()


def launch(ns, image, config, arguments):
    return subprocess.Popen(ns.prefix() + [str(image), "--config", str(config), *arguments],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            pass_fds=(ns.fd,), env=os.environ.copy(),
                            preexec_fn=lambda parent=os.getpid(): lab.backend_parent_death(parent))


def close(child):
    if child is None:
        return
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(3)


def tls_context(root, subject, server):
    role = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    context = ssl.SSLContext(role)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    context.load_verify_locations(cafile=str(root / "ca-and-crl.pem"))
    context.load_cert_chain(str(root / (subject + ".pem")), str(root / (subject + ".key")))
    return context


def tunnel_confirmation_server(root, expected):
    context = tls_context(root, "server", True)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"kvpsrv\0")
        listener.bind(("10.253.0.1", 0))
        listener.listen(1)
        listener.settimeout(4)
        print(listener.getsockname()[1], flush=True)
        for should_match in (False, True):
            raw, address = listener.accept()
            with raw:
                raw.settimeout(4)
                lab.require(address[0] == "10.253.0.17", "confirmation-wrong-source")
                with context.wrap_socket(raw, server_side=True) as secured:
                    lab.require(secured.version() == "TLSv1.3", "confirmation-wrong-tls-version")
                    actual = hashlib.sha256(secured.getpeercert(binary_form=True)).hexdigest()
                    lab.require((actual == expected) == should_match, "confirmation-wrong-client-verdict")
                    if should_match:
                        payload = secured.recv(128)
                        lab.require(payload == b"managed-native-confirmation", "confirmation-request-missing")
                        secured.sendall(b"managed-native-confirmation-ack")


def tunnel_confirmation_client(root, subject, port):
    context = tls_context(root, subject, False)
    with socket.socket() as raw:
        raw.settimeout(4)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"kvpcli\0")
        raw.bind(("10.253.0.17", 0))
        raw.connect(("10.253.0.1", port))
        with context.wrap_socket(raw, server_hostname="server") as secured:
            if subject == "enrolled":
                secured.sendall(b"managed-native-confirmation")
                lab.require(secured.recv(128) == b"managed-native-confirmation-ack", "confirmation-reply-missing")
            else:
                lab.require(not secured.recv(128), "wrong-confirmation-peer-admitted")


def confirmation(root, ns_a, ns_b, expected):
    script = str(Path(__file__).resolve())
    with (root / "ca-and-crl.pem").open("wb") as bundle:
        bundle.write((root / "ca.pem").read_bytes() + (root / "crl.pem").read_bytes())
    worker = subprocess.Popen(ns_a.prefix() + ["/usr/bin/python3", "-B", script, "--confirm-server", str(root), expected],
                              pass_fds=(ns_a.fd,), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              preexec_fn=lambda parent=os.getpid(): lab.backend_parent_death(parent))
    try:
        import select
        lab.require(select.select([worker.stdout], [], [], 4)[0], "confirmation-service-unavailable")
        port = worker.stdout.readline(8).strip().decode("ascii")
        lab.require(port.isdigit() and 0 < int(port) <= 65535, "confirmation-bind-refused")
        for subject in ("other", "enrolled"):
            ns_b.run("/usr/bin/python3", "-B", script, "--confirm-client", str(root), subject, port)
        lab.require(worker.wait(4) == 0, "confirmation-peer-refused")
        print("bound_mtls_confirmation=true wrong_confirmation_peer_refused=true")
    finally:
        close(worker)
        worker.stdout.close()


def exchange(root, ns_a, ns_b, image, verifier, expected, role):
    server = client = None
    private_socket = root / (role + ".sock")
    client_log = root / (role + ".log")
    stage_file = root / (role + ".stage")
    stage_file.write_text(secrets.token_hex(16) + "\n" + secrets.token_urlsafe(32) + "\n")
    credential_file = stage_file
    subject = "enrolled" if role in ("stale", "blocked") else role
    if role == "stale":
        credential_file = root / "wrong.stage"
        credential_file.write_text(stage_file.read_text().splitlines()[0] + "\n" + secrets.token_urlsafe(32) + "\n")

    shared = (f"ca {root}/ca.pem\ncrl-verify {root}/crl.pem\ntls-version-min 1.3\ntls-version-max 1.3\n"
              f"proto udp4\nallow-compression no\ndata-ciphers AES-256-GCM\ndisable-dco\nverb 3\n"
              f"hand-window 6\n")
    server_config = root / "server.conf"
    server_config.write_text(shared + f"cert {root}/server.pem\nkey {root}/server.key\n"
                             "dev kvpsrv\ndev-type tun\ntopology subnet\n"
                             "local 192.0.2.1\nport 21194\nserver 10.253.0.0 255.255.255.0 nopool\n"
                             "remote-cert-tls client\nverify-client-cert require\ndh none\nmax-clients 1\n")
    client_config = root / "client.conf"
    client_config.write_text(shared + f"cert {root}/{subject}.pem\nkey {root}/{subject}.key\nlog {client_log}\nauth-user-pass {credential_file}\nauth-nocache\n"
                             "client\ndev kvpcli\ndev-type tun\ntopology subnet\nnobind\n"
                             "remote 192.0.2.1 21194\nremote-cert-tls server\nauth-retry none\n")
    try:
        with socket.socket(socket.AF_UNIX) as listen:
            listen.bind(str(private_socket))
            listen.listen(1)
            listen.settimeout(8)
            server = launch(ns_a, image, server_config, ["--management", str(private_socket), "unix",
                            "--management-client", "--management-client-auth", "--management-hold"])
            stream, _ = listen.accept()
            with stream:
                lab.peer_credentials(stream, server.pid)
                client = launch(ns_b, image, client_config, [])
                observed = subprocess.run([verifier, "--ignored", "--exact",
                                           "inspect_owned_community_fixture_socket", "--nocapture"],
                                          capture_output=True, timeout=16, pass_fds=(stream.fileno(),),
                                          env={**os.environ, "KVP_PEER_FIXTURE_FD": str(stream.fileno()),
                                               "KVP_PEER_FIXTURE_PID": str(server.pid),
                                               "KVP_PEER_FIXTURE_CERT_SHA256": expected, "KVP_PEER_FIXTURE_STAGE_FILE": str(stage_file),
                                               "KVP_PEER_FIXTURE_DENY_STAGE": "1" if role == "blocked" else "0"})
                accepted = role == "enrolled"
                marker = (b"leaf_matches_expected=" + (b"false" if role == "other" else b"true") +
                          b" stage_credentials_match=" + (b"false" if role == "stale" else b"true"))
                lab.require(observed.returncode == 0 and marker in observed.stdout, "peer-verifier-refused")
                end = time.monotonic() + 8
                result = ""
                until = "Initialization Sequence Completed" if accepted else "AUTH_FAILED"
                while time.monotonic() < end:
                    if client_log.exists():
                        lab.require(client_log.stat().st_size <= 65536, "fixture-log-bound")
                        result = client_log.read_text(errors="replace")
                        if until in result:
                            break
                    time.sleep(.025)
                lab.require(until in result, "expected-community-state-missing")
                if accepted:
                    for side, source, dest in ((ns_a, "10.253.0.1", "10.253.0.17"),
                                                (ns_b, "10.253.0.17", "10.253.0.1")):
                        ping = side.run("/usr/bin/ping", "-n", "-c", "2", "-W", "2", "-I", source, dest, timeout=6)
                        lab.require(b"2 packets transmitted, 2 received" in ping, "traffic-not-observed")
                    confirmation(root, ns_a, ns_b, expected)
                    print("peer_certificate_admitted=true authorized_traffic_each_way=true")
                else:
                    lab.require("Initialization Sequence Completed" not in result, "foreign-peer-admitted")
                    print({"other": "same_ca_wrong_peer_refused=true", "stale": "wrong_stage_refused=true",
                           "blocked": "live_stage_denied=true"}[role])
    finally:
        close(client)
        close(server)


def main():
    lab.require(os.environ.get("KVP_OPENVPN_NATIVE_PEER") == "LAB_ONLY" and os.geteuid() == 0,
                "isolated-lab-required")
    image = Path(os.environ["KVP_OPENVPN_BINARY"])
    lab.require(image.is_absolute() and image.is_file() and not image.is_symlink() and
                stat.S_ISCHR(os.stat("/dev/net/tun").st_mode), "community-or-tun-unavailable")
    lab.require(lab.bounded(["/usr/bin/stat", "-f", "-c", "%T", "/dev/shm"]).strip() == b"tmpfs",
                "private-tmpfs-required")
    with image.open("rb") as binary:
        expected_binary = lab.EXTERNAL_LAB_VERSION_BY_SHA256.get(hashlib.file_digest(binary, "sha256").hexdigest())
    lab.require(expected_binary and subprocess.check_output([str(image), "--version"], stderr=subprocess.DEVNULL, timeout=5).startswith(expected_binary),
                "community-image-refused")
    os.umask(0o077)
    baseline = lab.snapshot()
    namespaces = []
    try:
        with tempfile.TemporaryDirectory(prefix="kvp-ovpn-peer-", dir="/dev/shm") as directory:
            root = Path(directory)
            for _ in range(3):
                namespaces.append(lab.Namespace())
            first, second, stage = namespaces
            lab.require(len({ns.inode for ns in namespaces}) == 3, "namespace-shared")
            stage.run(lab.IP, "link", "add", "first", "type", "veth", "peer", "name", "second")
            for number, name, ns in ((1, "first", first), (2, "second", second)):
                stage.run(lab.IP, "link", "set", name, "netns", str(ns.child.pid))
                ns.run(lab.IP, "link", "set", name, "addrgenmode", "none")
                ns.run(lab.IP, "link", "set", "lo", "up")
                ns.run(lab.IP, "address", "add", f"192.0.2.{number}/30", "dev", name)
                ns.run(lab.IP, "link", "set", name, "up")
                lab.require(not json.loads(ns.run(lab.IP, "-j", "route", "show", "default")),
                            "default-route-forbidden")
            snapshots = [lab.snapshot(ns) for ns in (first, second)]
            expected = pki(root)
            for role in ("other", "stale", "blocked", "enrolled"):
                exchange(root, first, second, image, sys.argv[1], expected, role)
                lab.require([lab.snapshot(ns) for ns in (first, second)] == snapshots,
                            "transport-baselines-not-restored")
    finally:
        for ns in reversed(namespaces):
            ns.close()
    lab.require(lab.snapshot() == baseline, "parent-network-changed")
    print("isolated_baselines_restored=true")


if __name__ == "__main__":
    try:
        if len(sys.argv) == 4 and sys.argv[1] == "--confirm-server":
            tunnel_confirmation_server(Path(sys.argv[2]), sys.argv[3])
        elif len(sys.argv) == 5 and sys.argv[1] == "--confirm-client":
            tunnel_confirmation_client(Path(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
        else:
            main()
    except Exception as error:
        print("local_fixture_refused=" + (str(error) if isinstance(error, lab.Refused) else type(error).__name__),
              file=sys.stderr)
        sys.exit(1)
