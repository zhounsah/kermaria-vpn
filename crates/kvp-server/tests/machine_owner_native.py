#!/usr/bin/env python3
"""LAB_ONLY : vrais namespaces, iproute2 et résolveur privé. Aucun VPN.

Chaque cas vit dans ses propres namespaces réseau/montage anonymes ; le parent
compare également son inventaire natif et son résolveur avant/après la suite.
Les clés restent dans les répertoires tmpfs root 0700, jamais dans le résultat.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import uuid

IP = "/usr/sbin/ip"
ENV = dict(os.environ, KVPN_MACHINE_OWNER_LAB="LAB_ONLY")
NONCE = "11" * 16
CASES = ["cycle_replay", "crash_active", "route_drift", "dns_drift",
         "interface_replacement", "journal_corrupt", "baseline_conflict",
         "journal_replaced", "wrong_key", "wrong_namespace", "missing_dns_bind",
         "crash_intent", "crash_interface", "crash_route", "non_tmpfs"]


def run(args, **kwargs):
    return subprocess.run(args, check=True, capture_output=True, timeout=20,
                          env=ENV, **kwargs)


def inventory():
    return {"links": json.loads(run([IP, "-j", "-details", "link", "show"]).stdout),
            "v4": json.loads(run([IP, "-j", "-4", "route", "show", "table", "all"]).stdout),
            "v6": json.loads(run([IP, "-j", "-6", "route", "show", "table", "all"]).stdout),
            "rules4": json.loads(run([IP, "-j", "-4", "rule", "show"]).stdout),
            "rules6": json.loads(run([IP, "-j", "-6", "rule", "show"]).stdout),
            "dns": Path("/etc/resolv.conf").read_text()}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class Owner:
    def __init__(self, binary, root, crash_at=None):
        env = dict(ENV)
        env.pop("KVPN_MACHINE_OWNER_LAB_CRASH_AT", None)
        if crash_at:
            env["KVPN_MACHINE_OWNER_LAB_CRASH_AT"] = crash_at
        self.process = subprocess.Popen([binary, "serve", str(root)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        env=env, text=True)
        self.open = self.read()

    def read(self):
        ready, _, _ = select.select([self.process.stdout], [], [], 20)
        assert ready, "owner output timeout"
        line = self.process.stdout.readline()
        assert line, self.process.stderr.read()
        return json.loads(line)

    def command(self, command, result="ok"):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        value = self.read()
        assert value["result"] == result, value
        assert value["activation"] == "unavailable", value
        return value

    def stop(self, crash=False):
        if self.process.poll() is not None:
            return
        if crash:
            self.process.send_signal(signal.SIGKILL)
        else:
            self.process.stdin.write("quit\n")
            self.process.stdin.flush()
        self.process.wait(timeout=20)
        if not crash:
            assert self.process.returncode == 0, self.process.stderr.read()


def refused(binary, root, reason, prefix=()):
    result = subprocess.run([*prefix, binary, "serve", str(root)], input="", text=True,
                            env=ENV, capture_output=True, timeout=20)
    assert result.returncode == 1, (result.stdout, result.stderr)
    event = json.loads(result.stderr)
    assert reason in event["reason"], event
    return event["reason"]


def inside(binary, case):
    # This mount exists only in the new private mount namespace. Journals and
    # keys survive owner crashes there, then disappear with the scenario.
    run(["/usr/bin/mount", "-t", "tmpfs", "-o", "mode=1777,size=4m", "kvp-owner-lab", "/tmp"])
    if case == "non_tmpfs":
        target = Path(binary).parent / ("must-not-create-" + uuid.uuid4().hex)
        result = subprocess.run([binary, "provision", str(target)], capture_output=True,
                                env=ENV, timeout=20, text=True)
        assert result.returncode == 1
        assert json.loads(result.stderr)["reason"] == "lab_tmpfs_required"
        assert not target.exists()
        return {"case": case, "result": "pass", "materialCreated": False}
    root = Path("/tmp") / ("kvp-machine-owner-" + uuid.uuid4().hex)
    run([binary, "provision", str(root)])
    initial = inventory()
    assert len(initial["links"]) == 1 and initial["links"][0]["ifname"] == "lo"
    assert initial["v4"] == [] and initial["v6"] == []
    host_dns_hash = hashlib.sha256(Path("/etc/resolv.conf").read_bytes()).hexdigest()
    if case == "missing_dns_bind":
        refused(binary, root, "private_dns_bind_required")
        return {"case": case, "result": "pass", "journalRecords": 0}
    run(["/usr/bin/mount", "--bind", str(root / "resolv.conf"), "/etc/resolv.conf"])
    baseline = inventory()
    if case == "baseline_conflict":
        run([IP, "link", "add", "foreign0", "type", "dummy"])
    crash_at = {"crash_intent": "intent_durable", "crash_interface": "interface_created",
                "crash_route": "route_created"}.get(case)
    owner = Owner(binary, root, crash_at)
    assert owner.open["machineOwnership"] == "unavailable"
    assert owner.open["scope"] == "private_linux_namespaces"
    if case == "baseline_conflict":
        assert owner.command(f"reserve 1 {NONCE}", "refused")["reason"] == "fresh_namespace_required"
        assert (root / "journal").stat().st_size == 0
        owner.stop()
    else:
        # A second real process cannot collect/modify under this live lock.
        refused(binary, root, "reservation_busy")
        if crash_at:
            owner.process.stdin.write(f"reserve 1 {NONCE}\n")
            owner.process.stdin.flush()
            owner.process.wait(timeout=20)
            assert owner.process.returncode == 86
            partial = inventory()
            refused(binary, root, "recovery_quarantine_no_cleanup")
            assert inventory() == partial
            assert (root / "journal").read_text().count('"phase":"quarantine"') == 1
            assert (partial == baseline) == (case == "crash_intent")
            # Continue through the common audit/mount teardown only.
            return finish_case(binary, root, case, baseline, host_dns_hash)
        owner.command(f"reserve 1 {NONCE}")
        active = inventory()
        (root / "observed-active.json").write_text(json.dumps(active))
        assert any(link["ifname"] == "kvpown0" for link in active["links"])
        assert active["v4"][0]["dst"] == "10.254.231.1"
        assert "search owner.lab.invalid" in active["dns"]
        owner.command("verify")
        if case == "cycle_replay":
            owner.command("release")
            assert inventory() == baseline
            old_journal = (root / "journal").read_bytes()
            owner.command(f"reserve 1 {'22' * 16}", "refused")
            owner.command(f"reserve 2 {NONCE}", "refused")
            assert (root / "journal").read_bytes() == old_journal
            assert inventory() == baseline
            owner.stop()
            owner = Owner(binary, root)
            owner.command(f"reserve 2 {'22' * 16}")
            owner.command("release")
            assert inventory() == baseline
            owner.stop()
        elif case in ("crash_active", "journal_corrupt", "wrong_key", "wrong_namespace"):
            owner.stop(crash=True)
            if case == "crash_active":
                refused(binary, root, "recovery_quarantine_no_cleanup")
                refused(binary, root, "recovery_quarantine_no_cleanup")
            elif case == "journal_corrupt":
                with (root / "journal").open("ab") as file:
                    file.write(b'{"incomplete":')
                    file.flush()
                    os.fsync(file.fileno())
                refused(binary, root, "journal_incomplete")
            elif case == "wrong_key":
                (root / "key").write_bytes(os.urandom(32))
                refused(binary, root, "identity_authentication_failed")
            else:
                refused(binary, root, "journal_scope_changed",
                        prefix=("/usr/bin/unshare", "--net"))
            assert inventory() == active, "recovery must never delete uncertain objects"
        else:
            if case == "route_drift":
                run([IP, "-4", "route", "replace", "10.254.231.1/32", "dev", "kvpown0",
                     "proto", "242", "metric", "17"])
            elif case == "dns_drift":
                (root / "resolv.conf").write_text("# foreign DNS\nsearch foreign.lab.invalid\n")
            elif case == "interface_replacement":
                run([IP, "link", "del", "kvpown0"])
                run([IP, "link", "add", "kvpown0", "type", "dummy"])
            elif case == "journal_replaced":
                (root / "journal").rename(root / "journal-original")
                (root / "journal").write_text("")
                (root / "journal").chmod(0o600)
                # Directory lock is independent of the replaced journal inode.
                refused(binary, root, "reservation_busy")
            changed = inventory()
            value = owner.command("release", "refused")
            assert "quarantine" in value["reason"], value
            assert inventory() == changed, "quarantine must not clean foreign resources"
            owner.command(f"reserve 2 {'22' * 16}", "refused")
            owner.stop()
            refused(binary, root, "journal_identity_changed_quarantine" if case == "journal_replaced"
                    else "recovery_quarantine_no_cleanup")
    return finish_case(binary, root, case, baseline, host_dns_hash)


def finish_case(binary, root, case, baseline, host_dns_hash):
    journal_path = root / ("journal-original" if case == "journal_replaced" else "journal")
    records = []
    for line in journal_path.read_bytes().splitlines():
        try:
            records.append(json.loads(line)["payload"])
        except (json.JSONDecodeError, KeyError):
            pass  # The deliberately incomplete tail is reported by its case.
    final_inventory = inventory()
    active_path = root / "observed-active.json"
    active = json.loads(active_path.read_text()) if active_path.exists() else None
    run(["/usr/bin/umount", "/etc/resolv.conf"])
    assert hashlib.sha256(Path("/etc/resolv.conf").read_bytes()).hexdigest() == host_dns_hash
    return {"case": case, "result": "pass", "journalRecords": len(records),
            "phases": [record["phase"] for record in records],
            "baselineSha256": digest(baseline), "scope": "private_linux_namespaces",
            "nativeBaseline": baseline, "nativeActive": active, "nativeFinal": final_inventory,
            "activation": "unavailable"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--inside", choices=CASES)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve(strict=True))
    if args.inside:
        print(json.dumps(inside(binary, args.inside), sort_keys=True))
        return
    assert os.environ.get("KVPN_MACHINE_OWNER_LAB") == "LAB_ONLY"
    assert os.geteuid() == 0
    before = inventory()
    storage_before = sorted(str(path) for path in Path("/tmp").glob("kvp-machine-owner-*"))
    refused(binary, Path("/tmp/unused-owner-lab"), "private_namespaces_required")
    results = []
    for case in CASES:
        result = run(["/usr/bin/unshare", "--net", "--mount", "--propagation", "private",
                      sys.executable, str(Path(__file__).resolve()), binary, "--inside", case], text=True)
        results.append(json.loads(result.stdout))
        print(json.dumps({"case": case, "result": "pass"}), flush=True)
    after = inventory()
    storage_after = sorted(str(path) for path in Path("/tmp").glob("kvp-machine-owner-*"))
    assert storage_before == storage_after, "scenario storage leaked into inherited /tmp"
    if before != after:
        changes = {}
        for key in before:
            if before[key] != after[key]:
                changes[key] = {"beforeSha256": digest(before[key]), "afterSha256": digest(after[key])}
                if isinstance(before[key], list):
                    changes[key]["counts"] = [len(before[key]), len(after[key])]
                    changes[key]["changedFields"] = [sorted(name for name in set(a) | set(b)
                                                              if a.get(name) != b.get(name))
                                                      for a, b in zip(before[key], after[key]) if a != b]
        print(json.dumps({"hostDifference": changes}), flush=True)
    assert before == after, "host network or resolver changed"
    report = {"mode": "LAB_ONLY", "native": True, "cases": results,
              "observedAtUtc": datetime.now(timezone.utc).isoformat(),
              "binarySha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
              "hostBaselineUnchanged": True, "hostBeforeSha256": digest(before),
              "hostStorageUnchanged": True,
              "hostAfterSha256": digest(after), "machineOwnership": "unavailable",
              "activation": "unavailable", "fallback": False}
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"nativeCasesPassed": len(results), "hostBaselineUnchanged": True}))


if __name__ == "__main__":
    main()
