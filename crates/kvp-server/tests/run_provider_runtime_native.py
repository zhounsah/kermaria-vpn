"""LAB_ONLY : recette native HOLD isolée, aucune mutation du réseau parent."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile


def run(args, timeout=15, env=None):
    return subprocess.run(args, check=True, capture_output=True, timeout=timeout, env=env)


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def baseline():
    result = {}
    for name, args in {
        "links": ["-j", "-d", "link", "show"],
        "addresses": ["-j", "address", "show"],
        "routes4": ["-j", "-4", "route", "show", "table", "all"],
        "routes6": ["-j", "-6", "route", "show", "table", "all"],
        "rules4": ["-j", "-4", "rule", "show"],
        "rules6": ["-j", "-6", "rule", "show"],
    }.items():
        result[name] = json.loads(run(["/usr/sbin/ip", *args]).stdout)
    resolver = Path("/etc/resolv.conf").resolve(strict=True)
    meta = resolver.stat()
    result["resolver"] = {"device": meta.st_dev, "inode": meta.st_ino, "sha256": digest(resolver)}
    for name in ["net", "mnt"]:
        meta = Path("/proc/self/ns/" + name).stat()
        result[name] = [meta.st_dev, meta.st_ino]
    return result


def child(args):
    if os.geteuid() != 0:
        raise RuntimeError("root required in private namespace")
    # Rust tempfile respects this mask for the policy/material parent; the
    # adapter requires a root-owned 0700 directory before creating any backend.
    os.umask(0o077)
    run(["/usr/bin/mount", "-t", "tmpfs", "-o", "size=32m,nosuid,nodev,mode=1777", "kvp-runtime-lab", "/tmp"])
    run(["/usr/sbin/ip", "link", "set", "dev", "lo", "up"])
    before = baseline()
    with tempfile.TemporaryDirectory(prefix="kvp-runtime-") as root:
        image = Path(root) / "openvpn"
        # The reconstructed image may be on DrvFS (0777). Only the verified
        # private tmpfs copy is executable by the native adapter.
        source = os.open(args.image, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(source, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= 64 * 1024 * 1024:
                raise RuntimeError("image metadata refused")
            with image.open("xb") as target:
                shutil.copyfileobj(stream, target)
        if digest(image) != args.sha256:
            raise RuntimeError("image digest refused")
        image.chmod(0o500)
        environment = dict(os.environ, KVPN_SERVER_NATIVE_HOLD="LAB_ONLY", KVPN_NATIVE_OPENVPN_IMAGE=str(image), KVPN_NATIVE_OPENVPN_SHA256=args.sha256, TMPDIR="/tmp")
        result = subprocess.run([args.test_binary, "--ignored", "--exact", "native_openvpn_held_mtls_revocation_and_teardown", "--nocapture", "--test-threads=1"], capture_output=True, timeout=30, env=environment)
        after = baseline()
        # Only fixed summaries escape the namespace. Private fixtures and raw
        # diagnostics remain in anonymous process pipes, never in the evidence.
        executed = b"1 passed" in result.stdout and b"0 failed" in result.stdout
        summary = {"nativeTestPassed": result.returncode == 0 and executed, "mode": "LAB_ONLY", "scope": "native_openvpn_held_lifecycle", "testExitCode": result.returncode,
                   "childBaselineUnchanged": before == after, "openvpnSha256": args.sha256,
                   "testBinarySha256": digest(args.test_binary), "tunnel": "not_exercised", "traffic": "not_exercised", "activation": "unavailable"}
        # Safe stage names help diagnose failed assertions without secrets.
        errors = result.stderr.decode("utf-8", "replace")
        summary["runtimePhases"] = [json.loads(line)["phase"] for line in errors.splitlines() if line.startswith('{"') and '"event":"provider_runtime"' in line]
        summary["nativeDiagnostics"] = [json.loads(line) for line in errors.splitlines() if line.startswith('{"') and '"event":"native_held_refused"' in line]
        print(json.dumps(summary, sort_keys=True))
        return 0 if result.returncode == 0 and executed and before == after else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--test-binary", required=True)
    parser.add_argument("--child", action="store_true")
    args = parser.parse_args()
    if not all(Path(p).is_absolute() for p in [args.image, args.test_binary]) or len(args.sha256) != 64 or any(c not in "0123456789abcdef" for c in args.sha256):
        raise RuntimeError("explicit absolute inputs and digest required")
    if args.child:
        return child(args)
    before = baseline()
    result = subprocess.run(["/usr/bin/unshare", "--net", "--mount", "--propagation", "private", "--", sys.executable, str(Path(__file__).resolve()), "--child", "--image", args.image, "--sha256", args.sha256, "--test-binary", args.test_binary], capture_output=True, timeout=40)
    after = baseline()
    try:
        summary = json.loads(result.stdout)
    except (ValueError, UnicodeError):
        summary = {"mode":"LAB_ONLY", "scope":"native_openvpn_held_lifecycle", "childResult":"unavailable", "activation":"unavailable"}
    summary.update(parentBaselineUnchanged=before == after, namespaceExitCode=result.returncode)
    print(json.dumps(summary, sort_keys=True))
    return 0 if result.returncode == 0 and before == after else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        # Never print command output, file contents or exception paths.
        print(json.dumps({"mode":"LAB_ONLY", "result":"refused", "errorType":type(error).__name__, "activation":"unavailable"}))
        sys.exit(1)
