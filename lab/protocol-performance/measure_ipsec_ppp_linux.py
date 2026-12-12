"""Attribute Linux LAB_ONLY IPsec data path costs using the existing authenticated peers."""

import argparse
from hashlib import file_digest
import json
import shutil
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-protocols"))
import run_linux_lab as lab
from prepare_linux_root import prepare
from measure_openvpn_linux import SKMEM, counter_deltas, interface_counters, read_counters

PORT = 45202
DURATION = 3


class Namespace:
    def __init__(self, label, side):
        self.label = label
        self.side = side

    def run(self, *args, timeout=8):
        return lab.ns(self.label, *args, timeout=timeout).stdout


def observe(ns, l2tp):
    stack = read_counters(ns)
    xfrm_lines = ns.run("/usr/bin/cat", "/proc/net/xfrm_stat").decode().splitlines()
    xfrm = {key: int(count) for key, count in (line.split() for line in xfrm_lines)}
    state = {"stack": stack, "xfrm": xfrm, "wire": interface_counters(ns, "kvp" + ns.side)}
    # Read only statistics from a listing whose output omits key material.
    listing = ns.run(lab.IP, "-s", "xfrm", "state", "list", "nokeys").decode()
    replay_stats = re.findall(r"replay-window\s+(\d+)\s+replay\s+(\d+)\s+failed\s+(\d+)", listing)
    if len(replay_stats) == 2:
        state["sa"] = {key: sum(int(row[index]) for row in replay_stats)
                       for index, key in enumerate(("beyondWindow", "duplicateSequence", "integrityFailed"))}
    if l2tp:
        state["ppp"] = interface_counters(ns, "ppp0")
        sockets = list(SKMEM.finditer(ns.run("/usr/bin/ss", "-Haunm", "sport = :1701").decode()))
        if len(sockets) == 1:
            state["l2tp_socket"] = {"drops": int(sockets[0]["drops"])}
    return state


def trial(exe, peers, l2tp, reverse, target=None, mss=None):
    target_addresses = ["10.254.83.1", "10.254.83.2"] if l2tp else ["10.254.81.1", "10.254.81.2"]
    source, peer = target_addresses
    if l2tp:
        route, = json.loads(peers[0].run(lab.IP, "-j", "route", "get", peer, "from", source))
        if route["dev"] != "ppp0":
            raise RuntimeError("PPP route is unavailable")
    with subprocess.Popen([lab.IP, "netns", "exec", peers[1].label, str(exe), "-s", "-1", "-4", "-B", peer,
                           "-p", str(PORT), "-J"], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as listener:
        try:
            until = time.monotonic() + 3
            while not peers[1].run("/usr/bin/ss", "-Hltn", f"sport = :{PORT}").strip():
                if listener.poll() is not None or time.monotonic() >= until:
                    raise RuntimeError("iperf3 lab listener unavailable")
                time.sleep(0.05)
            before = [observe(ns, l2tp) for ns in peers]
            args = ["-c", peer, "-4", "-B", source, "-p", str(PORT), "-J", "-t", str(DURATION), "-P", "4",
                    "--connect-timeout", "2000"]
            if reverse:
                args.append("-R")
            if target:
                args.extend(["-b", f"{target}M"])
            if mss:
                args.extend(["-M", str(mss)])
            data = json.loads(peers[0].run(str(exe), *args, timeout=DURATION + 7))
            partner, _ = listener.communicate(timeout=3)
            if listener.returncode or data.get("error") or json.loads(partner).get("error"):
                raise RuntimeError("iperf3 error")
            after = [observe(ns, l2tp) for ns in peers]
        finally:
            if listener.poll() is None:
                listener.kill()
                listener.wait(timeout=3)
    start, end = data["start"], data["end"]
    receiver, sender = end["sum_received"], end["sum_sent"]
    if (receiver["bytes"] <= 0 or receiver["seconds"] < DURATION * 0.9 or len(start["connected"]) != 4
            or any((p["local_host"], p["remote_host"], p["remote_port"]) != (source, peer, PORT)
                   for p in start["connected"])):
        raise RuntimeError("incomplete or mismatched receiver result")
    delta = [{key: counter_deltas(pre[key], post[key]) for key in pre if key in post}
             for pre, post in zip(before, after)]
    return dict(protocol="l2tp_ipsec" if l2tp else "ikev2_ipsec",
                reverse=reverse, targetMbpsPerStream=target, tcpMssRequested=mss,
                receivedBytes=receiver["bytes"], seconds=receiver["seconds"],
                receiverMbps=round(receiver["bits_per_second"] / 1e6, 3),
                retransmissions=sender["retransmits"], endpointDeltas=delta)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-only", action="store_true", required=True)
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--iperf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    exe = args.iperf.resolve(strict=True)
    with exe.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != "41862b6f29d72eef193fe947d0f0451e377ea93374b3fe96b4808c64c7f3d4f6":
            parser.error("unexpected iperf image")
    mounts = Path("/proc/self/mountinfo").read_text()
    links = json.loads(lab.run([lab.IP, "-j", "link", "show"]).stdout)
    hosts_empty = [link["ifname"] for link in links] == ["lo"]
    if not hosts_empty or not (Path("/run/robert-ipsec-private").is_file() and " /run " in mounts):
        parser.error("isolated network and mount namespaces required")
    if lab.run([lab.IP, "netns", "list"]).stdout.strip():
        parser.error("private namespace registry must be empty")
    before = lab.snapshot()
    res = []
    with tempfile.TemporaryDirectory(prefix="robert-ipsec-", dir="/dev/shm") as name:
        work = Path(name)
        lab.RUNTIME = work
        baseline = work / "direct-sa"
        baseline.mkdir()
        template = baseline / "template"
        prepare(args.packages, template)
        shutil.copy2(Path("/lib/x86_64-linux-gnu/libgcc_s.so.1").resolve(),
                     template / "usr/lib/x86_64-linux-gnu/libgcc_s.so.1")
        lab.write(template, "etc/passwd", "root:x:0:0:LAB_ONLY:/root:/usr/bin/bash\n")
        lab.write(template, "etc/group", "root:x:0:\n")
        lab.write(template, "etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")
        modules = template / "usr/lib/x86_64-linux-gnu/ossl-modules"
        modules.mkdir(parents=True, exist_ok=True)
        shutil.copy2("/usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so", modules / "legacy.so")
        # Trigger measurement after the bidirectional ping of the existing fixture.
        ping = lab.ping

        def ping_and_measure(label, address, source=None, *, success=True):
            result = ping(label, address, source, success=success)
            if label == "ikb" and success:
                peers = [Namespace("ika", "a"), Namespace("ikb", "b")]
                for reverse, target in ((False, None), (True, None), (True, 250)):
                    res.append(trial(exe, peers, False, reverse, target))
            return result

        lab.ping = ping_and_measure
        ike = lab.ipsec(baseline, l2tp=False)
        lab.ping = ping

        l2tp_traffic = lab.l2tp_traffic

        def l2tp_and_measure(labels, roots, processes, **options):
            l2tp_traffic(labels, roots, processes, **options)
            peers = [Namespace(label, side) for label, side in zip(labels, "ab")]
            for reverse, target, mss in ((False, None, None), (True, None, None),
                                         (True, 50, None), (True, None, 1120)):
                res.append(trial(exe, peers, True, reverse, target, mss))

        lab.l2tp_traffic = l2tp_and_measure
        l2tp = lab.ipsec(baseline, l2tp=True)
        if not (ike["passed"] and l2tp["passed"] and ike["cleanup"] and l2tp["cleanup"]
                and lab.snapshot() == before and not lab.run([lab.IP, "netns", "list"]).stdout.strip()):
            raise RuntimeError("IPsec fixture restoration or positive/negative controls failed")
    if len(res) != 7:
        raise RuntimeError("Incomplete IPsec measurements")
    with args.output.open("x", encoding="utf-8") as file:
        json.dump({"scope": "LAB_ONLY private direct IKEv2 and L2TP/IPsec PPP", "restored": True, "cases": res},
                  file, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
