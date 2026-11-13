"""LAB_ONLY : nouveau critère de dérive/arrêt ; un namespace neuf par scénario.

Le parent compare son inventaire réel sans le publier et ne supprime aucun lien.
Le résolveur de chaque enfant est un bind privé avant toute injection de défaut.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile

from run_provider_runtime_native import baseline, digest, run


SCENARIOS = ("lifecycle", "engine_drift", "route", "rule", "address", "resolver", "stop_only", "namespace")


def isolated_run(argv):
    # Ce groupe n'appartient qu'au scénario ; un timeout récolte aussi le test.
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        stdout, stderr = process.communicate(timeout=50)
        return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate(timeout=5)
        return subprocess.CompletedProcess(argv, 124, stdout, stderr)


def expected_drift(before, after):
    # Seul le défaut précis du banc doit rester dans ce namespace jetable.
    routes = after["routes4"]
    foreign = [r for r in routes if r.get("type") == "blackhole"
               and r.get("dst") in ("198.18.0.77", "198.18.0.77/32")
               and str(r.get("table")) == "4242"]
    restored = dict(after, routes4=[r for r in routes if r not in foreign])
    return len(foreign) == 1 and restored == before


def child(args):
    if os.geteuid() != 0:
        raise RuntimeError("private root required")
    # Refuser avant mount si le runner n'a pas obtenu ses deux namespaces.
    for name in ("net", "mnt"):
        own, host = os.stat("/proc/self/ns/" + name), os.stat("/proc/1/ns/" + name)
        if (own.st_dev, own.st_ino) == (host.st_dev, host.st_ino):
            raise RuntimeError("private namespace missing")
    os.umask(0o077)
    run(["/usr/bin/mount", "-t", "tmpfs", "-o", "size=32m,nosuid,nodev,mode=1777",
         "kvp-baseline-lab", "/tmp"])
    run(["/usr/sbin/ip", "link", "set", "dev", "lo", "up"])
    with tempfile.TemporaryDirectory(prefix="kvp-baseline-") as root:
        root = Path(root)
        resolver = root / "resolv.conf"
        resolver.write_bytes(b"# LAB_ONLY private resolver baseline\n")
        run(["/usr/bin/mount", "--bind", str(resolver), str(Path("/etc/resolv.conf").resolve(strict=True))])
        image = root / "openvpn"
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
        before = baseline()
        test = {
            "lifecycle": "native_openvpn_held_mtls_revocation_and_teardown",
            "engine_drift": "native_openvpn_network_drift_quarantines_engine",
        }.get(args.scenario, "native_baseline_drift_preserved_and_cleanup_failure_sticky")
        binary = args.lifecycle_binary if args.scenario in ("lifecycle", "engine_drift") else args.baseline_binary
        environment = dict(os.environ, KVPN_SERVER_NATIVE_HOLD="LAB_ONLY",
                           KVPN_NATIVE_OPENVPN_IMAGE=str(image), KVPN_NATIVE_OPENVPN_SHA256=args.sha256,
                           KVPN_NATIVE_DRIFT_KIND=args.scenario, KVPN_PRIVATE_RESOLVER_LAB="LAB_ONLY", TMPDIR="/tmp")
        result = subprocess.run([binary, "--ignored", "--exact", test, "--nocapture", "--test-threads=1"],
                                capture_output=True, timeout=40, env=environment)
        after = baseline()
        passed = result.returncode == 0 and b"test result: ok. 1 passed; 0 failed;" in result.stdout
        expected = expected_drift(before, after) if args.scenario == "engine_drift" else before == after
        phases = []
        for line in result.stderr.decode("utf-8", "replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and event.get("event") == "provider_runtime":
                phases.append({"phase": event["phase"], "reason": event["reason"]})
        print(json.dumps({"mode": "LAB_ONLY", "scenario": args.scenario,
                          "nativeTestPassed": passed, "testExitCode": result.returncode,
                          "childBaselineUnchanged": before == after, "childBaselineExpected": expected,
                          "foreignRouteRetained": expected_drift(before, after) if args.scenario == "engine_drift" else None,
                          "runtimePhases": phases, "testBinarySha256": digest(binary),
                          "openvpnSha256": args.sha256, "activation": "unavailable",
                          "tunnel": "not_exercised", "traffic": "not_exercised"}, sort_keys=True))
        return 0 if passed and expected else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--lifecycle-binary", required=True)
    parser.add_argument("--baseline-binary", required=True)
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--output")
    args = parser.parse_args()
    if (not all(Path(p).is_absolute() for p in (args.image, args.lifecycle_binary, args.baseline_binary))
            or len(args.sha256) != 64 or any(c not in "0123456789abcdef" for c in args.sha256)
            or os.environ.get("KVPN_SERVER_NATIVE_HOLD") != "LAB_ONLY"):
        raise RuntimeError("explicit inputs and opt-in required")
    if args.child:
        if args.scenario is None:
            raise RuntimeError("scenario required")
        return child(args)
    before = baseline()
    results = []
    for scenario in ([args.scenario] if args.scenario else SCENARIOS):
        result = isolated_run(["/usr/bin/unshare", "--net", "--mount", "--propagation", "private", "--",
                                 sys.executable, str(Path(__file__).resolve()), "--child", "--scenario", scenario,
                                 "--image", args.image, "--sha256", args.sha256,
                                 "--lifecycle-binary", args.lifecycle_binary, "--baseline-binary", args.baseline_binary])
        try:
            summary = json.loads(result.stdout)
        except (ValueError, UnicodeError):
            summary = {"scenario": scenario, "childResult": "unavailable"}
        # Une erreur partielle ne doit pas empêcher le contrôle du parent.
        summary["namespaceExitCode"] = result.returncode
        summary["parentBaselineUnchanged"] = before == baseline()
        results.append(summary)
        if result.returncode != 0 or not summary["parentBaselineUnchanged"]:
            break
    report = {"mode": "LAB_ONLY", "criterion": "private_baseline_drift_and_sticky_cleanup",
              "parentBaselineUnchanged": before == baseline(), "scenarios": results,
              "activation": "unavailable", "tunnel": "not_exercised", "traffic": "not_exercised"}
    passed = report["parentBaselineUnchanged"] and all(
        r["namespaceExitCode"] == 0 and r["parentBaselineUnchanged"]
        and r.get("nativeTestPassed") and r.get("childBaselineExpected") for r in results)
    report["passed"] = passed
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(json.dumps({"mode": "LAB_ONLY", "result": "refused", "errorType": type(error).__name__,
                          "activation": "unavailable"}))
        sys.exit(1)
