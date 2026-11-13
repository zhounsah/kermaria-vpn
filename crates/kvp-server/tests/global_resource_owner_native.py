"""LAB_ONLY : nouveaux critères d'exclusion globale, TUN/route et crash.

Aucun OpenVPN, PKI, trafic ou Connected. Aucun retrait de dummy0 : chaque
scénario dispose de namespaces anonymes neufs, sans lien vers le parent.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys

from run_provider_runtime_native import baseline, run, digest

SCENARIOS = ("global_conflicts", "crash_tombstone", "drift_quarantine", "failed_tun", "eof_quarantine")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def differences(before, after, path=""):
    """Conserver les champs divergents et leurs digests, sans inventaire hôte."""
    if type(before) is type(after) and isinstance(before, dict):
        return [item for key in sorted(before.keys() | after.keys())
                for item in differences(before.get(key), after.get(key), path + "/" + key)]
    if type(before) is type(after) and isinstance(before, list) and len(before) == len(after):
        return [item for index, (a, b) in enumerate(zip(before, after))
                for item in differences(a, b, path + "/" + str(index))]
    return [] if before == after else [{"path": path, "beforeSha256": fingerprint(before), "afterSha256": fingerprint(after)}]


class Owner:
    def __init__(self, binary, prefix=()):
        self.process = subprocess.Popen([*prefix, binary], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.opened = self.read()

    def read(self):
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            if not selector.select(timeout=15):
                raise RuntimeError("owner_response_timeout")
        line = self.process.stdout.readline(8193)
        if len(line) > 8192 or not line.endswith(b"\n"):
            raise RuntimeError("owner_response_unavailable")
        return json.loads(line)

    def command(self, text, result="ok"):
        self.process.stdin.write((text + "\n").encode())
        self.process.stdin.flush()
        response = self.read()
        assert response["result"] == result, response
        assert response["activation"] == "unavailable"
        return response

    def close(self, abrupt=False):
        if self.process.poll() is None:
            if abrupt:
                self.process.kill()
            else:
                self.process.stdin.close()
        self.process.wait(timeout=5)
        self.process.stdout.close()


def reservation(org="LAB_ONLY_A", provider="openvpn", generation="11", interface="kvpt1", routes="10.254.232.1/32"):
    return f"reserve {org} {provider} {generation * 16} {interface} {routes}"


def stripped(snapshot, names, foreign=False):
    result = dict(snapshot)
    for field, key in (("links", "ifname"), ("addresses", "ifname"), ("routes4", "dev"), ("routes6", "dev")):
        result[field] = [v for v in result[field] if v.get(key) not in names]
    if foreign:
        result["routes4"] = [v for v in result["routes4"] if not (
            v.get("type") == "blackhole" and v.get("dst") in ("198.18.0.77", "198.18.0.77/32")
            and str(v.get("table")) == "4242")]
    return result


def child(args):
    assert os.geteuid() == 0
    for name in ("net", "mnt"):
        assert os.stat("/proc/self/ns/" + name).st_ino != os.stat("/proc/1/ns/" + name).st_ino
    before = baseline()
    assert len(before["links"]) == 1 and before["links"][0]["ifname"] == "lo"
    owners = []
    checks = []
    marker_retained = False
    foreign_retained = False
    try:
        owner = Owner(args.binary)
        owners.append(owner)
        assert owner.opened["event"] == "owner_open", owner.opened
        # Même nom abstrait : un autre namespace de montage ne contourne pas
        # l'exclusion du namespace réseau. Pas de chemin de stockage à changer.
        competitor = Owner(args.binary, ("/usr/bin/unshare", "--mount", "--propagation", "private", "--"))
        owners.append(competitor)
        assert competitor.opened["reason"] == "global_owner_busy", competitor.opened
        competitor.close()
        checks.append("cross_mount_process_exclusion")
        if args.scenario == "failed_tun":
            # Montage local au scénario, aucune modification de /dev parent.
            run(["/usr/bin/mount", "-t", "tmpfs", "-o", "size=1m,nosuid,nodev", "kvp-missing-tun", "/dev/net"])
            owner.command(reservation(), "refused")
            owner.command("verify", "refused")
            owner.command("finish", "refused")
            checks.append("partial_effect_failure_sticky")
        else:
            owner.command(reservation())
            active = baseline()
            tun = [v for v in active["links"] if v["ifname"] == "kvpt1"]
            assert len(tun) == 1 and tun[0]["linkinfo"]["info_kind"] == "tun"
            assert len([v for v in active["routes4"] if v.get("dev") == "kvpt1"]) == 1
            assert stripped(active, {"kvpt1", "kvpguard0"}) == before
            checks.append("native_tun_and_reserved_route")
            if args.scenario == "global_conflicts":
                owner.command(reservation("LAB_ONLY_B", "wireguard", "22", "kvpt2", "10.254.232.0/24"), "refused")
                assert baseline() == active
                # Un tuple contenant une route disjointe et un chevauchement
                # doit être refusé en entier avant création du second TUN.
                owner.command(reservation("LAB_ONLY_B", "wireguard", "22", "kvpt2", "10.254.233.1/32,10.254.232.1/32"), "refused")
                assert baseline() == active
                owner.command(reservation("LAB_ONLY_B", "wireguard", "22", "kvpt2", "10.254.233.1/32"))
                owner.command("finish", "refused")
                owner.command("release kvpt1")
                remaining = baseline()
                assert all(v["ifname"] != "kvpt1" for v in remaining["links"])
                assert any(v["ifname"] == "kvpt2" for v in remaining["links"])
                owner.command(reservation(), "refused")
                owner.command("release kvpt2")
                owner.command("verify")
                owner.command("finish")
                owner.close()
                assert baseline() == before
                reopened = Owner(args.binary)
                owners.append(reopened)
                assert reopened.opened["event"] == "owner_open"
                reopened.command("finish")
                reopened.close()
                checks += ["cross_org_provider_overlap_refused", "atomic_tuple_no_partial_effect",
                           "disjoint_concurrent_tuples", "targeted_fd_cleanup", "generation_replay_refused",
                           "complete_baseline_restored", "clean_domain_reopened"]
            elif args.scenario == "drift_quarantine":
                run(["/usr/sbin/ip", "route", "add", "blackhole", "198.18.0.77/32", "table", "4242"])
                owner.command("verify", "refused")
                owner.command("release kvpt1", "refused")
                owner.command("finish", "refused")
                foreign_retained = True
                checks.append("foreign_route_retained_sticky_quarantine")
            elif args.scenario == "eof_quarantine":
                owner.command("release kvpt1")
                checks.append("eof_without_finish_retains_marker")
        if args.scenario != "global_conflicts":
            owner.close(abrupt=args.scenario in ("crash_tombstone", "drift_quarantine"))
            after = baseline()
            marker_retained = any(v["ifname"] == "kvpguard0" for v in after["links"])
            assert marker_retained
            assert not any(v["ifname"].startswith("kvpt") for v in after["links"])
            assert stripped(after, {"kvpguard0"}, foreign=foreign_retained) == before
            if foreign_retained:
                assert len(after["routes4"]) == len(before["routes4"]) + 1
            reopened = Owner(args.binary, ("/usr/bin/unshare", "--mount", "--propagation", "private", "--"))
            owners.append(reopened)
            assert reopened.opened["reason"] == "fresh_namespace_required_or_quarantine", reopened.opened
            reopened.close()
            assert baseline() == after
            checks += ["kernel_fd_cleanup_on_exit", "cross_mount_restart_quarantined", "no_implicit_marker_cleanup"]
        print(json.dumps({"scenario": args.scenario, "passed": True, "checks": checks,
                          "markerRetained": marker_retained, "foreignRouteRetained": foreign_retained,
                          "baselineRestored": baseline() == before, "activation": "unavailable"}))
        return 0
    finally:
        for owner in owners:
            owner.close(abrupt=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--output")
    parser.add_argument("--source-head")
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--scenario", choices=SCENARIOS)
    args = parser.parse_args()
    assert os.environ.get("KVPN_GLOBAL_OWNER_LAB") == "LAB_ONLY"
    assert Path(args.binary).is_absolute()
    if args.child:
        return child(args)
    assert args.source_head and len(args.source_head) == 40 and all(c in "0123456789abcdef" for c in args.source_head)
    before = baseline()
    report = {"mode": "LAB_ONLY", "criterion": "namespace_global_exclusion_tun_routes_crash_tombstone",
              "sourceHead": args.source_head,
              "sourceHashes": {str(p): digest(p) for p in (
                  Path("crates/kvp-server/src/global_resource_owner_lab.rs"),
                  Path("crates/kvp-server/src/bin/kvp-global-owner-lab.rs"),
                  Path("crates/kvp-server/tests/global_resource_owner_native.py"))},
              "binarySha256": digest(args.binary), "parentBaselineBeforeSha256": fingerprint(before),
              "activation": "unavailable", "openvpn": "not_exercised", "traffic": "not_exercised", "scenarios": []}
    for scenario in SCENARIOS:
        process = subprocess.Popen(["/usr/bin/unshare", "--net", "--mount", "--propagation", "private", "--",
            sys.executable, str(Path(__file__).resolve()), "--child", "--binary", args.binary,
            "--scenario", scenario], stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate(timeout=5)
        try:
            result = json.loads(stdout)
        except ValueError:
            # Tests sans secrets : conserver le diagnostic utile de cette passe.
            result = {"scenario": scenario, "passed": False, "stderr": stderr.decode("utf-8", "replace")[-4000:]}
        result["exitCode"] = process.returncode
        observed = baseline()
        result["parentBaselineUnchanged"] = observed == before
        result["parentDifferences"] = differences(before, observed)
        report["scenarios"].append(result)
        if not result.get("passed") or not result["parentBaselineUnchanged"]:
            break
    after = baseline()
    report["parentBaselineAfterSha256"] = fingerprint(after)
    report["parentBaselineUnchanged"] = before == after
    report["parentDifferences"] = differences(before, after)
    report["passed"] = (before == after and len(report["scenarios"]) == len(SCENARIOS)
                        and all(v.get("passed") and v["exitCode"] == 0 for v in report["scenarios"]))
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
