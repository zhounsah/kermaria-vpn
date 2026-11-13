"""Infrastructure isolée seulement ; le management/lifecycle est entièrement Rust."""
import hashlib
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

from native_tun_lab import (Namespace, Refused, bounded, configuration,
                            create_material, require, snapshot, QUALIFIED_SHA256)


def run(probe, mode):
    require(os.environ.get("KVP_OPENVPN_RUST_HELD") == "LAB_ONLY", "opt-in-required")
    require(mode in ("observe", "deadline", "backend-exit"), "invalid-mode")
    require(os.geteuid() == 0, "root-required")
    require(bounded(["/usr/bin/stat", "-f", "-c", "%T", "/dev/shm"]).strip() == b"tmpfs", "tmpfs-required")
    binary = Path(os.environ.get("KVP_OPENVPN_BINARY", ""))
    require(binary.is_absolute() and Path(probe).is_absolute(), "absolute-binary-required")
    with binary.open("rb") as file:
        require(stat.S_ISREG(os.fstat(file.fileno()).st_mode) and
                hashlib.file_digest(file, "sha256").hexdigest() == QUALIFIED_SHA256, "binary-hash-mismatch")
    baseline = snapshot()
    namespaces = []
    directory = None
    try:
        os.umask(0o077)
        directory = Path(tempfile.mkdtemp(prefix="kvp-ovpn-rust-", dir="/dev/shm"))
        # Trois namespaces neufs distincts ; aucune veth, route, socket UDP ou
        # liaison hôte. Le TUN configuré ne doit jamais être créé avant HOLD.
        for _ in range(3):
            namespaces.append(Namespace())
        require(len({ns.inode for ns in namespaces}) == 3, "namespace-alias")
        pins = create_material(namespaces[2], directory)
        for index, side in enumerate(("server", "client")):
            config = directory / (side + ".conf")
            config.write_text(configuration(directory, side, pins))
            result = subprocess.run(namespaces[index].prefix() + ["/usr/bin/env", "KVP_OPENVPN_RUST_HELD=LAB_ONLY",
                                    probe, str(binary), str(config), str(directory), mode],
                                    pass_fds=(namespaces[index].fd,), stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
                                    env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
            if result.returncode != 0:
                # Seuls les marqueurs constants du helper Rust peuvent sortir.
                for stage in (b"launch", b"observe"):
                    for kind in (b"InvalidData", b"PermissionDenied", b"BrokenPipe", b"TimedOut", b"WouldBlock", b"UnexpectedEof"):
                        if b"rust_stage=" + stage + b" error=" + kind + b"\n" in result.stderr:
                            raise Refused("rust-" + stage.decode() + "-" + kind.decode())
                raise Refused("rust-helper-failed")
            output = result.stdout
            require(output == b"LAB_ONLY rust_supervisor=true held=true peer_image_netns_verified=true reaped=true hold_released=false\n",
                    "rust-proof-missing")
            require(not list(directory.glob("kvp-openvpn-*")), "socket-residue")
            require(snapshot(namespaces[index]) == namespaces[index].baseline, "backend-baseline-changed")
        require(all(snapshot(ns) == ns.baseline for ns in namespaces), "namespace-baseline-changed")
        require(snapshot() == baseline, "host-baseline-changed")
    finally:
        for ns in reversed(namespaces):
            ns.close()
        if directory is not None:
            shutil.rmtree(directory)
            require(not directory.exists(), "material-residue")
    print("LAB_ONLY rust_supervisor=true backends=2 held=true rollback_verified=true material_removed=true hold_released=false", flush=True)


if __name__ == "__main__":
    try:
        def interrupted(_signal, _frame):
            raise Refused("interrupted")
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGINT, interrupted)
        require(len(sys.argv) == 3, "arguments-required")
        run(sys.argv[1], sys.argv[2])
    except BaseException as error:
        print("LAB_ONLY rust_lab_refused=" + (str(error) if isinstance(error, Refused) else type(error).__name__), file=sys.stderr)
        sys.exit(1)
