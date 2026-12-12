#!/usr/bin/env python3
"""LAB_ONLY ephemeral WireGuard check; never print key material."""
import hashlib
import os
import pathlib
import resource
import re
import signal
import subprocess
import sys
import tempfile
import time

WG_HASH = "8f29ae52cfbd6b394de57a867286cbf19fa4fdae1dbccbf683420511a95efcd4"
WG_GO_HASH = "75e16ace6374e3d1275d286efe6755a26183ecd4730151d415dd4a2d3ae3e979"
IP = "/usr/sbin/ip"
SS = "/usr/bin/ss"
NSENTER = "/usr/bin/nsenter"
TIMEOUT = 8
stage = "preflight"


def call(args, *, fds=(), stdin=None, input_data=None, stdout=subprocess.PIPE):
    p = subprocess.run(args, stdin=stdin, input=input_data, stdout=stdout, stderr=subprocess.DEVNULL,
                       pass_fds=tuple(fds), timeout=TIMEOUT, check=False)
    if p.returncode != 0:
        raise RuntimeError("command failed")
    return p.stdout if stdout == subprocess.PIPE else b""


def ns(fd, *args, fds=(), input_data=None):
    return call([NSENTER, "--net=/proc/self/fd/" + str(fd), "--", *args],
                fds=set(fds) | {fd}, input_data=input_data)


def routes(fd=None):
    if fd is None:
        return tuple(call([IP, "-j", fam, "route", "show", "table", "all"]) for fam in ("-4", "-6"))
    return tuple(ns(fd, IP, "-j", fam, "route", "show", "table", "all") for fam in ("-4", "-6"))


def sockets(fd=None):
    return call([SS, "-H", "-l", "-u", "-n"]) if fd is None else ns(fd, SS, "-H", "-l", "-u", "-n")


def proc_refs(targets):
    # Only compare symlink targets in memory; do not print process paths.
    refs = set()
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        root = "/proc/" + pid
        try:
            link = os.readlink(root + "/ns/net")
            if link in targets:
                refs.add(link)
            for descriptor in os.listdir(root + "/fd"):
                try:
                    link = os.readlink(root + "/fd/" + descriptor)
                    if link in targets:
                        refs.add(link)
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            pass
    return refs


def mk_namespace(host_ns):
    child = subprocess.Popen(["/usr/bin/unshare", "--net", "--", "/usr/bin/sleep", "90"],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    try:
        end=time.monotonic()+3
        while time.monotonic() < end:
            if child.poll() is not None:
                raise RuntimeError("namespace process failed")
            link=os.readlink("/proc/" + str(child.pid) + "/ns/net")
            if link != host_ns:
                fd=os.open("/proc/" + str(child.pid) + "/ns/net",os.O_RDONLY)
                if os.readlink("/proc/self/fd/" + str(fd)) != link:
                    os.close(fd)
                    raise RuntimeError("namespace identity changed")
                return child,fd,link
            time.sleep(0.02)
        raise RuntimeError("namespace unavailable")
    except BaseException:
        child.terminate()
        child.wait(timeout=TIMEOUT)
        raise


def keypair(wg, directory, name):
    private=directory / (name + ".private")
    public=directory / (name + ".public")
    with open(private,"xb",opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
        call([wg, "genkey"],stdout=out)
    with open(private,"rb") as source, open(public,"xb",opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
        call([wg,"pubkey"],stdin=source,stdout=out)
    value=public.read_bytes().strip()
    if len(value)!=44:
        raise RuntimeError("invalid public key")
    return private, value.decode("ascii")


def last_handshake(fd,wg,interface,expected_peer):
    lines=ns(fd,wg,"show",interface,"latest-handshakes").splitlines()
    if len(lines)!=1:
        raise RuntimeError("handshake count")
    key,stamp=lines[0].split(b"\t")
    if key != expected_peer.encode("ascii") or not stamp.isdigit() or int(stamp)==0:
        raise RuntimeError("handshake mismatch")
    transfer=ns(fd,wg,"show",interface,"transfer").splitlines()
    if len(transfer)!=1:
        raise RuntimeError("transfer count")
    key,rx,tx=transfer[0].split(b"\t")
    if key != expected_peer.encode("ascii") or int(rx)==0 or int(tx)==0:
        raise RuntimeError("transfer mismatch")


def verified_binary(binary, expected_sha256, max_bytes=2_000_000):
    path = pathlib.Path(binary)
    if not path.is_absolute() or path.resolve() != path or not path.is_file():
        raise RuntimeError("binary unavailable")
    for ancestor in (path, *path.parents):
        info = ancestor.lstat()
        if ancestor.is_symlink() or info.st_uid != 0:
            raise RuntimeError("untrusted binary path")
        if info.st_mode & 0o022 and not (ancestor.is_dir() and info.st_mode & 0o1000):
            raise RuntimeError("writable binary path")
    if path.stat().st_size > max_bytes:
        raise RuntimeError("binary too large")
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected_sha256:
        raise RuntimeError("binary mismatch")
    return str(path)


def userspace_run_dir():
    # wireguard-go and wg both use /var/run/wireguard. Keep its UAPI outside
    # every pre-existing system/software directory and make it unreachable.
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise RuntimeError("private mount namespace required")
    if pathlib.Path("/var/run").resolve() != pathlib.Path("/run"):
        raise RuntimeError("unexpected runtime path")
    if call(["/usr/bin/stat", "-f", "-c", "%T", "/run"]).strip() != b"tmpfs":
        raise RuntimeError("private tmpfs required")
    if not pathlib.Path("/run").is_mount() or any(pathlib.Path("/run").iterdir()):
        raise RuntimeError("private empty runtime path required")


def start_userspace(fd, binary, interface, processes):
    daemon = subprocess.Popen(
        [NSENTER, "--net=/proc/self/fd/" + str(fd), "--", binary, "-f", interface],
        pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
    )
    processes.append(daemon)
    socket_path = pathlib.Path("/run/wireguard") / (interface + ".sock")
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if daemon.poll() is not None:
            break
        if socket_path.is_socket():
            if os.readlink(f"/proc/{daemon.pid}/ns/net") != os.readlink(f"/proc/self/fd/{fd}"):
                raise RuntimeError("userspace namespace mismatch")
            ns(fd, IP, "link", "show", "dev", interface)
            return
        time.sleep(0.02)
    raise RuntimeError("userspace interface not ready")


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=TIMEOUT)


def ping_tunnel(fd, destination, expect_reply=True):
    count = 2 if expect_reply else 1
    result = subprocess.run(
        [NSENTER, f"--net=/proc/self/fd/{fd}", "--", "/usr/bin/ping",
         "-q", "-n", "-c", str(count), "-W", "2", destination],
        pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}, timeout=TIMEOUT, check=False,
    )
    summary = re.search(rb"(\d+) packets transmitted, (\d+) received", result.stdout)
    expected = (count, count if expect_reply else 0)
    if (result.returncode != (0 if expect_reply else 1) or not summary or
            tuple(map(int, summary.groups())) != expected):
        raise RuntimeError("unexpected ICMP result")


def setup_interfaces(wg, userspace, endpoints, daemons):
    for fd, dev, private, port, peer, allowed, endpoint, tunnel in endpoints:
        if userspace is not None:
            start_userspace(fd, userspace, dev, daemons)
        else:
            ns(fd, IP, "link", "add", dev, "type", "wireguard")
        ns(fd, wg, "set", dev, "private-key", str(private), "listen-port", port,
           "peer", peer, "allowed-ips", allowed, "endpoint", endpoint)
        ns(fd, IP, "address", "add", tunnel, "dev", dev)
        ns(fd, IP, "link", "set", dev, "up")
        ns(fd, IP, "route", "add", allowed, "dev", dev)
        if any(ns(fd, IP, family, "route", "show", "default") for family in ("-4", "-6")):
            raise RuntimeError("default route")


def close_interfaces(userspace, endpoints, daemons):
    if userspace is not None:
        for daemon in reversed(daemons):
            stop_process(daemon)
        if any(pathlib.Path("/run/wireguard").glob("*.sock")):
            raise RuntimeError("userspace socket remains")
        daemons.clear()
    else:
        for fd, dev, *_ in endpoints:
            ns(fd, IP, "link", "delete", dev)


def main():
    global stage
    children=[]; daemons=[]; fds=[]; labels=[]; host_before=None; host_sockets=None; keydir=None; success=False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.umask(0o077)
        if os.environ.get("KVP_WG_NATIVE_LAB_ONLY") != "LAB_ONLY" or os.geteuid()!=0:
            raise RuntimeError("lab opt-in required")
        if "microsoft" not in pathlib.Path("/proc/sys/kernel/osrelease").read_text().lower():
            raise RuntimeError("WSL required")
        if call(["/usr/bin/stat","-f","-c","%T","/tmp"]).strip()!=b"tmpfs":
            raise RuntimeError("tmpfs required")
        wg = verified_binary(os.environ.get("KVP_WG_LAB_BINARY", ""), WG_HASH)
        userspace = os.environ.get("KVP_WG_GO_LAB_BINARY")
        if userspace is not None:
            userspace_run_dir()
            userspace = verified_binary(userspace, WG_GO_HASH, 16_000_000)
        elif not pathlib.Path("/sys/module/wireguard").is_dir():
            raise RuntimeError("module not loaded")
        host_ns=os.readlink("/proc/self/ns/net")
        if host_ns != os.readlink("/proc/1/ns/net"):
            raise RuntimeError("unexpected initial namespace")
        host_before=routes(); host_sockets=sockets()
        proc_refs(set())
        stage="create_namespaces"
        for _ in range(3):
            child,fd,label=mk_namespace(host_ns)
            children.append(child); fds.append(fd); labels.append(label)
        if len(set(labels+[host_ns]))!=4:
            raise RuntimeError("namespace collision")
        for child in children:
            child.terminate(); child.wait(timeout=TIMEOUT)
        a,b,underlay=fds
        if any(routes(fd)!=(b"[]\n",b"[]\n") for fd in fds):
            raise RuntimeError("initial routes not empty")
        if any(len(ns(fd,IP,"-o","link","show").splitlines())!=1 for fd in fds):
            raise RuntimeError("initial interface not isolated")
        stage="loopback_baseline"
        for fd in fds:
            ns(fd,IP,"link","set","lo","up")
        baseline=[(routes(fd),sockets(fd)) for fd in fds]
        keydir=tempfile.TemporaryDirectory(prefix="kvp-wg-native-keys-",dir="/tmp")
        directory=pathlib.Path(keydir.name)
        stage="generate_keys"
        a_priv,a_pub=keypair(wg,directory,"a")
        b_priv,b_pub=keypair(wg,directory,"b")
        stage="isolated_underlay"
        ns(underlay,IP,"link","add","kvpva","type","veth","peer","name","kvpvb")
        ns(underlay,IP,"link","set","kvpva","netns","/proc/self/fd/"+str(a),fds=[a])
        ns(underlay,IP,"link","set","kvpvb","netns","/proc/self/fd/"+str(b),fds=[b])
        for fd,dev,addr in [(a,"kvpva","198.18.20.1/30"),(b,"kvpvb","198.18.20.2/30")]:
            ns(fd,IP,"address","add",addr,"dev",dev)
            ns(fd,IP,"link","set",dev,"up")
        endpoints = [
            (a, "kvpwa", a_priv, "51821", b_pub, "10.254.68.2/32", "198.18.20.2:51822", "10.254.68.1/32"),
            (b, "kvpwb", b_priv, "51822", a_pub, "10.254.68.1/32", "198.18.20.1:51821", "10.254.68.2/32"),
        ]
        stage = "wireguard_setup"
        setup_interfaces(wg, userspace, endpoints, daemons)
        stage="handshake_and_icmp"
        ping_tunnel(a, "10.254.68.2")
        ping_tunnel(b, "10.254.68.1")
        last_handshake(a,wg,"kvpwa",b_pub)
        last_handshake(b,wg,"kvpwb",a_pub)
        print("proof ns_a="+labels[0]+" iface=kvpwa ns_b="+labels[1]+" iface=kvpwb handshakes=2 transfer_bidirectional=pass icmp_bidirectional=pass",flush=True)
        probe=os.environ.get("KVP_WG_OBSERVER_PROBE")
        if probe:
            stage="observer_present"
            expected=os.environ.get("KVP_WG_OBSERVER_SHA256", "")
            probe_path=pathlib.Path(probe)
            if not probe_path.is_absolute() or probe_path.resolve()!=probe_path or not probe_path.is_file():
                raise RuntimeError("probe path")
            for ancestor in (probe_path, *probe_path.parents):
                info=ancestor.lstat()
                if ancestor.is_symlink() or info.st_uid != 0 or (info.st_mode & 0o022 and not (ancestor.is_dir() and info.st_mode & 0o1000)):
                    raise RuntimeError("probe path untrusted")
            if len(expected)!=64 or probe_path.stat().st_size > 32_000_000 or hashlib.sha256(probe_path.read_bytes()).hexdigest()!=expected:
                raise RuntimeError("probe digest")
            if ns(a,probe,input_data=b_pub.encode("ascii")+b"\n") != b"observer=present\n":
                raise RuntimeError("observer mismatch")
            print("observer ns="+labels[0]+" iface=kvpwa present=observed ownership=lab_double",flush=True)
        stage = "peer_removal"
        ns(a, wg, "set", "kvpwa", "peer", b_pub, "remove")
        if ns(a, wg, "show", "kvpwa", "peers"):
            raise RuntimeError("removed peer still configured")
        for fd, destination in ((a, "10.254.68.2"), (b, "10.254.68.1")):
            ping_tunnel(fd, destination, expect_reply=False)
        # A separate underlay probe demonstrates the peers still have transport.
        ns(a, "/usr/bin/ping", "-q", "-c", "1", "-W", "1", "198.18.20.2")
        stage = "peer_reconnect_teardown"
        close_interfaces(userspace, endpoints, daemons)
        stage = "peer_reconnect_setup"
        setup_interfaces(wg, userspace, endpoints, daemons)
        stage = "peer_reconnect_traffic"
        ping_tunnel(a, "10.254.68.2")
        ping_tunnel(b, "10.254.68.1")
        last_handshake(a, wg, "kvpwa", b_pub)
        last_handshake(b, wg, "kvpwb", a_pub)
        print("peer_removal=observed traffic_both_directions=blocked underlay=up fresh_tunnel=pass icmp_each_direction_per_cycle=2/2", flush=True)
        stage = "teardown_interfaces"
        close_interfaces(userspace, endpoints, daemons)
        ns(a,IP,"link","delete","kvpva")
        stage="teardown_baseline"
        for i,fd in enumerate(fds):
            if routes(fd)!=baseline[i][0] or sockets(fd)!=baseline[i][1]:
                raise RuntimeError("baseline mismatch")
            if len(ns(fd,IP,"-o","link","show").splitlines())!=1:
                raise RuntimeError("interface remains")
            if ns(fd,wg,"show","interfaces"):
                raise RuntimeError("wireguard remains")
        print("teardown interfaces=loopback_only routes=loopback_baseline sockets=baseline namespaces="+",".join(labels),flush=True)
        success=True
    except BaseException:
        print("FAIL stage="+stage,flush=True)
    finally:
        for child in reversed(children + daemons):
            stop_process(child)
        for fd in fds:
            os.close(fd)
        if keydir is not None:
            path=keydir.name
            keydir.cleanup()
            if os.path.exists(path): success=False
        try:
            if proc_refs(set(labels)):
                success=False
            if host_before is None or routes()!=host_before or sockets()!=host_sockets:
                success=False
        except BaseException:
            success=False
    if success:
        print("backend=" + ("wireguard-go" if userspace is not None else "kernel"), flush=True)
        print("cleanup namespace_processes=stopped namespace_references=0 keys=removed host_routes=unchanged host_udp_listeners=unchanged",flush=True)
        return 0
    print("cleanup verification=failed_or_incomplete",flush=True)
    return 1

if __name__ == "__main__":
    def interrupted(_signum, _frame):
        raise RuntimeError("interrupted")
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    sys.exit(main())
