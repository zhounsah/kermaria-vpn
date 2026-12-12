"""Banc externe LAB_ONLY : aucune admission Kermaria. Python stdlib uniquement."""
import ctypes
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

QUALIFIED_SHA256 = "41f20c1c6703a5bc6dae8074f5cd680ce8218b22f9121cadf9f5127cae18b90b"
EXTERNAL_LAB_VERSION_BY_SHA256 = {
    QUALIFIED_SHA256: b"OpenVPN 2.7.8 ",
    # Ubuntu 26.04 amd64, openvpn_2.7.0-1ubuntu1.4 from the APT archive.
    "06d101129eec1816fe2f79910c292a33da2779e06e073dbc4de295ad6dc93ff6": b"OpenVPN 2.7.0 ",
}
IP = "/usr/sbin/ip"
NSENTER = "/usr/bin/nsenter"


class Refused(Exception):
    """Motif constant : ne jamais inclure stdout/stderr/configuration."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def bounded(argv, *, fds=(), timeout=8):
    try:
        result = subprocess.run(argv, pass_fds=fds, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=timeout, check=False, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        raise Refused("command-unavailable-or-timeout") from None
    require(result.returncode == 0, "command-failed")
    require(len(result.stdout) <= 262144, "command-output-too-large")
    return result.stdout


def snapshot(ns=None):
    def ip(*args):
        return json.loads(ns.run(IP, "-j", *args) if ns else bounded([IP, "-j", *args]))
    # Counters, cache ages and lifetimes are deliberately excluded.
    links = sorted((x["ifindex"], x["ifname"], x.get("address"), x.get("link_index"),
                    tuple(sorted(x.get("flags", [])))) for x in ip("link", "show"))
    addresses = sorted((x["ifname"], a["family"], a["local"], a["prefixlen"], a.get("address"))
                       for x in ip("address", "show") for a in x.get("addr_info", []))
    routes = []
    for family in ("-4", "-6"):
        for r in ip(family, "route", "show", "table", "all"):
            routes.append((family, tuple(sorted((k, str(v)) for k, v in r.items()
                                                if k not in ("expires", "cache", "pref")))))
    return links, addresses, sorted(routes)


def keeper():
    # No shell; exit on parent death or closed control pipe.
    parent = os.getppid()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(81)
    if libc.unshare(0x40000000) != 0:  # CLONE_NEWNET, only this child
        os._exit(82)
    os.write(1, b"READY\n")
    os.read(0, 1)


def backend_parent_death(expected_parent):
    # Invoked between fork and exec in this single-threaded harness.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != expected_parent:
        os._exit(83)


class Namespace:
    def __init__(self):
        self.fd = None
        self.child = subprocess.Popen([sys.executable, __file__, "--keeper"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL,
                                      preexec_fn=lambda parent=os.getpid(): backend_parent_death(parent))
        try:
            require(select.select([self.child.stdout], [], [], 5)[0], "namespace-timeout")
            require(self.child.stdout.readline() == b"READY\n", "namespace-unavailable")
            self.fd = os.open(f"/proc/{self.child.pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            self.inode = os.fstat(self.fd).st_ino
            require(self.inode != os.stat("/proc/self/ns/net").st_ino, "namespace-not-isolated")
            require([x["ifname"] for x in json.loads(self.run(IP, "-j", "link", "show"))] == ["lo"],
                    "namespace-not-empty")
            self.baseline = snapshot(self)
        except BaseException:
            self.close()
            raise

    def prefix(self):
        require(self.child.poll() is None and os.fstat(self.fd).st_ino == self.inode,
                "namespace-ownership-lost")
        return [NSENTER, f"--net=/proc/self/fd/{self.fd}", "--"]

    def run(self, *args, timeout=8):
        return bounded(self.prefix() + list(args), fds=(self.fd,), timeout=timeout)

    def close(self):
        if self.child.poll() is None:
            self.child.stdin.close()
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=3)
        self.child.stdout.close()
        self.child.stdin.close()
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def peer_credentials(stream, pid):
    credentials = stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    actual_pid, uid, _gid = struct.unpack("3i", credentials)
    require(actual_pid == pid and uid == os.geteuid(), "management-peer-mismatch")


class Backend:
    def __init__(self, ns, binary_fd, config, directory, tag):
        self.ns = ns
        self.child = None
        self.stream = None
        self.reader = None
        self.diagnostics = set()
        self.path = directory / (tag + ".sock")
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(self.path))
        listener.listen(1)
        listener.settimeout(5)
        try:
            self.child = subprocess.Popen(ns.prefix() + [f"/proc/self/fd/{binary_fd}",
                "--config", str(config), "--management", str(self.path), "unix",
                "--management-client", "--management-hold"], pass_fds=(ns.fd, binary_fd),
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                preexec_fn=lambda parent=os.getpid(): backend_parent_death(parent),
                env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
            self.stream, _ = listener.accept()
            peer_credentials(self.stream, self.child.pid)
            require(os.stat(f"/proc/{self.child.pid}/ns/net").st_ino == ns.inode,
                    "backend-namespace-mismatch")
            require(os.stat(f"/proc/{self.child.pid}/exe").st_ino == os.fstat(binary_fd).st_ino,
                    "backend-image-mismatch")
            self.stream.settimeout(2)
            self.reader = self.stream.makefile("rb")
            self.until(lambda line: line.startswith(b">HOLD:"), 5)
            self.command(b"hold release\n")
            self.until(lambda line: line.startswith(b"SUCCESS:"), 3)
        except BaseException:
            self.close()
            raise
        finally:
            listener.close()

    def line(self):
        line = self.reader.readline(4097)
        require(0 < len(line) <= 4096 and line.endswith(b"\n"), "management-invalid-line")
        return line.rstrip(b"\r\n")

    def until(self, predicate, seconds):
        deadline = time.monotonic() + seconds
        for _ in range(128):
            require(time.monotonic() < deadline, "management-deadline")
            line = self.line()
            require(not line.startswith((b"ERROR:", b">PASSWORD:", b">FATAL:")), "management-refused")
            if predicate(line):
                return line
        raise Refused("management-too-many-lines")

    def command(self, value):
        require(self.child.poll() is None, "backend-exited")
        self.stream.sendall(value)

    def connected(self):
        self.command(b"state\n")
        state = None
        for _ in range(32):
            line = self.line()
            if line == b"END":
                return state == [b"CONNECTED", b"SUCCESS"]
            require(not line.startswith((b"ERROR:", b">FATAL:")), "management-state-refused")
            if not line.startswith(b">"):
                fields = line.split(b",")
                require(len(fields) >= 3 and fields[0].isdigit() and state is None,
                        "management-state-ambiguous")
                state = fields[1:3]
        raise Refused("management-state-too-long")

    def tls13(self):
        self.command(b"log 100\n")
        found = False
        for _ in range(128):
            line = self.line()
            if line == b"END":
                return found
            # Only a boolean escapes the private management channel.
            if b"Control Channel: TLSv1.3" in line:
                found = True
            for marker, label in ((b"VERIFY ERROR", "certificate-verification-error"),
                                  (b"certificate hash verification failed.", "peer-pin-rejected"),
                                  (b"TLS Error", "tls-error"),
                                  (b"VERIFY KU ERROR", "certificate-key-usage-error"),
                                  (b"Network is unreachable", "network-unreachable"),
                                  (b"Peer Connection Initiated", "peer-initiated"),
                                  (b"VERIFY OK", "certificate-verified")):
                if marker in line and label not in self.diagnostics:
                    self.diagnostics.add(label)
                    print("LAB_ONLY backend_event=" + label, flush=True)
        raise Refused("management-log-too-long")

    def owns_tun(self):
        require(self.child.poll() is None, "backend-exited")
        for info in Path(f"/proc/{self.child.pid}/fdinfo").iterdir():
            try:
                if "iff:\tkvptun" in info.read_text():
                    return True
            except FileNotFoundError:
                continue
        return False

    def owns_private_udp(self, own):
        require(self.child.poll() is None, "backend-exited")
        root = Path(f"/proc/{self.child.pid}")
        sockets = set()
        for fd in (root / "fd").iterdir():
            try:
                target = os.readlink(fd)
                if target.startswith("socket:["):
                    sockets.add(target[8:-1])
            except FileNotFoundError:
                continue
        rows = [line.split() for line in (root / "net/udp").read_text().splitlines()[1:]]
        expected = socket.inet_aton(f"192.0.2.{own}")[::-1].hex().upper() + ":52CA"
        return len(rows) == 1 and rows[0][1] == expected and rows[0][9] in sockets

    def close(self):
        if self.child is not None:
            if self.child.poll() is None:
                # Popen retains the unreaped direct child: no PID reuse.
                self.child.terminate()
                try:
                    self.child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait(timeout=3)
            require(self.child.poll() is not None, "backend-not-reaped")
        if self.reader is not None:
            self.reader.close()
        if self.stream is not None:
            self.stream.close()
        self.path.unlink(missing_ok=True)


def routes_exact(rows, own):
    if own not in (1, 2) or not isinstance(rows, list):
        return False
    expected = {("192.0.2.0/30", "wire"), (f"10.253.0.{3-own}/32", "kvptun"),
                (f"10.254.0.{3-own}/32", "kvptun")}
    try:
        actual = {(str(ipaddress.ip_network(r.get("dst", "0.0.0.0/0"))), r.get("dev")) for r in rows}
    except (ValueError, TypeError, AttributeError):
        return False
    return (actual == expected and len(rows) == 3 and
            all(not any(k in r for k in ("gateway", "multipath", "nhid")) for r in rows) and
            all(r.get("type", "unicast") == "unicast" for r in rows))


def tun_counters(ns):
    row = json.loads(ns.run(IP, "-s", "-j", "link", "show", "kvptun"))[0]
    counters = row["stats64"]
    return counters["rx"]["packets"], counters["tx"]["packets"]


def configuration(directory, side, fingerprints):
    own, other = ((1, 2) if side == "server" else (2, 1))
    role = "tls-server\ndh none" if side == "server" else "tls-client"
    return (f"dev kvptun\ndev-type tun\ntopology p2p\nproto udp4\n"
            f"local 192.0.2.{own}\nlport 21194\nremote 192.0.2.{other} 21194\n"
            f"{role}\nifconfig 10.253.0.{own} 10.253.0.{other}\n"
            f"route 10.254.0.{other} 255.255.255.255\nroute-noexec\n"
            f"cert {directory}/{side}.crt\nkey {directory}/{side}.key\n"
            f"peer-fingerprint {fingerprints[other - 1]}\nremote-cert-tls {'client' if own == 1 else 'server'}\n"
            "tls-version-min 1.3\ntls-version-max 1.3\nverify-client-cert require\n"
            "data-ciphers AES-256-GCM\nallow-compression no\nscript-security 1\n"
            "reneg-sec 0\nverb 3\nmute 0\nmanagement-log-cache 100\n")


def create_material(ns, directory):
    fingerprints = []
    for side, eku in (("server", "serverAuth"), ("client", "clientAuth")):
        # Independent, one-day, self-signed leaf fixtures. No CA, enrollment or VM procedure.
        ns.run("/usr/bin/openssl", "req", "-new", "-x509", "-newkey", "ec",
               "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
               "-subj", f"/CN=LAB_ONLY-{side}", "-addext", "basicConstraints=critical,CA:FALSE",
               "-addext", "keyUsage=critical,digitalSignature", "-addext", f"extendedKeyUsage={eku}",
               "-keyout", str(directory / (side + ".key")), "-out", str(directory / (side + ".crt")))
        digest = ns.run("/usr/bin/openssl", "x509", "-in", str(directory / (side + ".crt")),
                        "-noout", "-fingerprint", "-sha256").strip().split(b"=")[-1]
        require(len(digest) == 95 and all(c in b"0123456789ABCDEF:" for c in digest),
                "fingerprint-invalid")
        fingerprints.append(digest.decode("ascii"))
    return fingerprints


def run_lab(fault):
    require(os.environ.get("KVP_OPENVPN_NATIVE_TUN") == "LAB_ONLY", "opt-in-required")
    require(os.geteuid() == 0, "root-required")
    require(stat.S_ISCHR(os.stat("/dev/net/tun").st_mode), "tun-unavailable")
    require(bounded(["/usr/bin/stat", "-f", "-c", "%T", "/dev/shm"]).strip() == b"tmpfs",
            "private-tmpfs-required")
    binary = Path(os.environ.get("KVP_OPENVPN_BINARY", ""))
    require(binary.is_absolute(), "absolute-binary-required")
    binary_fd = os.open(binary, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    namespaces, backends, wire_indices = [], [], {}
    directory = None
    host_baseline = snapshot()
    restored = False
    stage = "preflight"
    try:
        with os.fdopen(os.dup(binary_fd), "rb") as file:
            expected_version = EXTERNAL_LAB_VERSION_BY_SHA256.get(hashlib.file_digest(file, "sha256").hexdigest())
        require(expected_version is not None, "binary-hash-mismatch")
        version = bounded([f"/proc/self/fd/{binary_fd}", "--version"], fds=(binary_fd,))
        require(version.startswith(expected_version), "binary-version-mismatch")
        os.umask(0o077)
        directory = Path(tempfile.mkdtemp(prefix="kvp-ovpn-tun-", dir="/dev/shm"))
        for _ in range(3):
            namespaces.append(Namespace())
        server, client, staging = namespaces
        require(len({ns.inode for ns in namespaces}) == 3, "duplicate-namespace")
        stage = "material"
        fingerprints = create_material(staging, directory)
        if fault == "after-material":
            raise Refused("injected-after-material")
        stage = "transport"
        staging.run(IP, "link", "add", "ovs", "type", "veth", "peer", "name", "ovc")
        staging.run(IP, "link", "set", "ovs", "netns", str(server.child.pid))
        staging.run(IP, "link", "set", "ovc", "netns", str(client.child.pid))
        for own, ns, name in ((1, server, "ovs"), (2, client, "ovc")):
            ns.run(IP, "link", "set", name, "name", "wire")
            ns.run(IP, "link", "set", "wire", "addrgenmode", "none")
            ns.run(IP, "address", "add", f"192.0.2.{own}/30", "dev", "wire")
            ns.run(IP, "link", "set", "wire", "up")
            ns.run(IP, "link", "set", "lo", "up")
            ns.run(IP, "address", "add", f"10.254.0.{own}/32", "dev", "lo")
            wire_indices[ns.inode] = json.loads(ns.run(IP, "-j", "link", "show", "wire"))[0]["ifindex"]
        transport_baselines = [snapshot(ns) for ns in (server, client)]
        stage = "backend"
        for ns, side in ((server, "server"), (client, "client")):
            if fault == "no-client" and side == "client":
                break
            config = directory / (side + ".conf")
            pins = fingerprints if fault != "wrong-peer" or side != "client" else [fingerprints[1]] * 2
            config.write_text(configuration(directory, side, pins))
            backends.append(Backend(ns, binary_fd, config, directory, side))
            if fault == "after-server" and side == "server":
                raise Refused("injected-after-server")
        if fault == "backend-exit":
            backends[0].child.kill()
            backends[0].child.wait(timeout=3)
        if fault == "management-loss":
            backends[0].stream.shutdown(socket.SHUT_RDWR)
            backends[0].child.wait(timeout=5)
            raise Refused("injected-management-loss")
        stage = "handshake"
        deadline = time.monotonic() + 20
        while True:
            states = [b.connected() for b in backends]
            tls = [b.tls13() for b in backends]
            if fault == "wrong-peer" and any("peer-pin-rejected" in b.diagnostics for b in backends):
                raise Refused("wrong-peer-rejected")
            require(not any("tls-error" in b.diagnostics for b in backends), "tls-error")
            if len(backends) == 2 and all(states) and all(tls):
                break
            require(time.monotonic() < deadline, "handshake-deadline")
            time.sleep(0.1)
        for backend in backends:
            require(backend.owns_tun(), "tun-ownership-unproven")
        stage = "routes"
        tun_indices = []
        for own, ns in ((1, server), (2, client)):
            links = json.loads(ns.run(IP, "-d", "-j", "link", "show", "kvptun"))
            require(len(links) == 1 and links[0]["linkinfo"]["info_kind"] == "tun", "tun-kind-mismatch")
            tun_indices.append(links[0]["ifindex"])
            ns.run(IP, "route", "add", f"10.254.0.{3-own}/32", "dev", "kvptun")
            require(backends[own-1].owns_private_udp(own), "udp-ownership-or-bind-mismatch")
            addresses = json.loads(ns.run(IP, "-j", "address", "show", "kvptun"))[0]["addr_info"]
            require(all(a["family"] == "inet" or ipaddress.ip_address(a["local"]).is_link_local
                        for a in addresses), "tun-unexpected-ipv6")
            addresses = [a for a in addresses if a["family"] == "inet"]
            require(len(addresses) == 1 and addresses[0]["local"] == f"10.253.0.{own}"
                    and str(ipaddress.ip_interface(addresses[0].get("address", "0.0.0.0"))).split("/")[0]
                    == f"10.253.0.{3-own}", "tun-address-mismatch")
            rows = json.loads(ns.run(IP, "-j", "-4", "route", "show", "table", "main"))
            require(routes_exact(rows, own), "route-set-mismatch")
            for family in ("-4", "-6"):
                require(not json.loads(ns.run(IP, "-j", family, "route", "show", "table", "all", "default")),
                        "default-route-forbidden")
        if fault == "after-routes":
            raise Refused("injected-after-routes")
        stage = "traffic"
        counters_before = [tun_counters(ns) for ns in (server, client)]
        for own, ns in ((1, server), (2, client)):
            output = ns.run("/usr/bin/ping", "-n", "-I", f"10.254.0.{own}", "-c", "2", "-W", "2",
                            f"10.254.0.{3-own}", timeout=7)
            require(re.search(rb"2 packets transmitted, 2 received, 0% packet loss", output), "icmp-incomplete")
        for index, ns in enumerate((server, client)):
            require(json.loads(ns.run(IP, "-j", "link", "show", "kvptun"))[0]["ifindex"] == tun_indices[index],
                    "tun-ownership-changed")
            require(backends[index].owns_tun(), "tun-handle-lost")
            after = tun_counters(ns)
            require(all(after[i] >= counters_before[index][i] + 4 for i in (0, 1)), "tun-traffic-incomplete")
        # Teardown is part of success, never inferred from management acknowledgments.
        for backend in reversed(backends):
            backend.close()
        for ns, expected in zip((server, client), transport_baselines):
            require(snapshot(ns) == expected, "openvpn-baseline-not-restored")
        stage = "complete"
    finally:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            for backend in reversed(backends):
                backend.close()
            for ns in namespaces:
                if ns.inode in wire_indices:
                    rows = json.loads(ns.run(IP, "-j", "link", "show", "wire"))
                    require(rows[0]["ifindex"] == wire_indices[ns.inode], "wire-ownership-lost")
            # Deleting either end removes the peer; never target an unowned interface.
            if wire_indices:
                namespaces[0].run(IP, "link", "delete", "wire")
            for ns in namespaces[:2]:
                ns.run(IP, "address", "flush", "dev", "lo")
                ns.run(IP, "link", "set", "lo", "down")
            require(all(snapshot(ns) == ns.baseline for ns in namespaces), "namespace-baseline-not-restored")
            require(snapshot() == host_baseline, "host-baseline-changed")
            restored = True
        finally:
            cleanup_failed = False
            for ns in reversed(namespaces):
                try:
                    ns.close()
                except (OSError, subprocess.TimeoutExpired):
                    cleanup_failed = True
            if directory is not None:
                shutil.rmtree(directory)
                require(not directory.exists(), "material-not-removed")
            os.close(binary_fd)
            require(not cleanup_failed, "namespace-close-incomplete")
        print(f"LAB_ONLY stage={stage} rollback_verified={str(restored).lower()} material_removed=true", flush=True)
    print("LAB_ONLY tls=1.3 handshakes=2 tun_owned=2 icmp_each_direction=2/2 product_admission=false", flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--keeper"]:
        keeper()
    else:
        try:
            def interrupted(_signal, _frame):
                raise Refused("interrupted")
            signal.signal(signal.SIGTERM, interrupted)
            signal.signal(signal.SIGINT, interrupted)
            require(len(sys.argv) <= 2, "invalid-arguments")
            fault = sys.argv[1] if len(sys.argv) == 2 else "none"
            require(fault in ("none", "after-material", "after-server", "after-routes",
                              "wrong-peer", "backend-exit", "management-loss", "no-client"), "invalid-fault")
            run_lab(fault)
        except BaseException as error:
            # Exception details and command output may contain private paths or certificate metadata.
            print("LAB_ONLY refused=" + (str(error) if isinstance(error, Refused) else type(error).__name__),
                  file=sys.stderr)
            sys.exit(1)
