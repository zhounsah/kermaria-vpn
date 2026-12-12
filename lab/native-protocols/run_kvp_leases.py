#!/usr/bin/env python3
"""LAB_ONLY regression for kvp-ipsec vici-managed-lease against two real charon peers.

Use a trusted root produced by prepare_linux_root.py. The outer process creates a
private network, mount and PID namespace. All test identities live on its tmpfs.
There is no Windows WFP or managed libipsec data-plane claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import stat
import subprocess
import sys

import run_linux_lab as lab


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def private_path(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "absolute local path required")
    for item in (path, *path.parents):
        mode = item.stat()
        sticky_parent = item != path and stat.S_ISDIR(mode.st_mode) and mode.st_mode & stat.S_ISVTX
        require(mode.st_uid == 0 and (not mode.st_mode & 0o022 or sticky_parent), "untrusted lab path")


def stage_template(source):
    work = Path("/run/kvp-interop")
    work.mkdir(mode=0o700)
    # The existing runner confines diagnostics to this private in-memory volume.
    lab.RUNTIME = work
    root = work / "template"
    shutil.copytree(source, root, symlinks=True,
                    ignore=lambda path, _: {"dev"} if Path(path) == source else set())
    (root / "dev").mkdir()
    shutil.copy2(Path("/lib/x86_64-linux-gnu/libgcc_s.so.1").resolve(),
                 root / "usr/lib/x86_64-linux-gnu/libgcc_s.so.1")
    lab.write(root, "etc/passwd", "root:x:0:0:LAB_ONLY:/root:/usr/bin/bash\n")
    lab.write(root, "etc/group", "root:x:0:\n")
    lab.write(root, "etc/nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")
    crypto = root / "usr/lib/x86_64-linux-gnu/ossl-modules"
    crypto.mkdir(parents=True, exist_ok=True)
    shutil.copy2("/usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so", crypto / "legacy.so")
    return work


def prepare_peers(work, labels, roots, processes, l2tp):
    ca = work / "ephemeral-ca"
    ca.mkdir()
    lab.run(["/usr/bin/openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-keyout", ca / "ca.key", "-out", ca / "ca.crt", "-days", "1",
             "-subj", "/CN=Kermaria LAB_ONLY CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    certificates = []
    for i, (label, root) in enumerate(zip(labels, roots)):
        # The managed lease requires private transport endpoints.
        interface = "kvp" + "ab"[i]
        lab.ns(label, lab.IP, "addr", "del", f"198.18.80.{i+1}/30", "dev", interface)
        lab.ns(label, lab.IP, "addr", "add", f"10.245.80.{i+1}/30", "dev", interface)
        lab.certificate(root, f"vpn-{'ab'[i]}.lab.invalid", ca)
        certificates.append(lab.run(["/usr/bin/openssl", "x509", "-in", root / "run/identity.crt",
                                     "-outform", "DER"]).stdout)
        lab.start_charon(label, root, processes)
        lab.swan(label, root, "--load-creds")
    if not l2tp:
        lab.ns(labels[1], lab.IP, "addr", "add", "10.254.81.2/32", "dev", "lo")
    lab.write(roots[0], "etc/swanctl/swanctl.conf", f"""connections {{
  peer {{
    version = {1 if l2tp else 2}
    local_addrs = 10.245.80.1
    remote_addrs = 10.245.80.2
    proposals = aes256-sha256-modp2048
    {'' if l2tp else 'vips = 0.0.0.0'}
    local {{
      auth = pubkey
      id = vpn-a.lab.invalid
      certs = identity.pem
    }}
    remote {{
      auth = pubkey
      id = vpn-b.lab.invalid
    }}
    children {{
      data {{
        local_ts = {'dynamic[17/1701]' if l2tp else 'dynamic'}
        remote_ts = {'dynamic[17/1701]' if l2tp else '10.254.81.2/32'}
        mode = {'transport' if l2tp else 'tunnel'}
        esp_proposals = aes256-sha256
        start_action = none
      }}
    }}
  }}
}}
""", True)
    lab.swan(labels[0], roots[0], "--load-conns")
    return {
        "serverEndpoint": "10.245.80.2", "peerEndpoint": "10.245.80.1",
        "clientAddress": "10.254.83.1" if l2tp else "10.254.81.1",
        "serverIdentity": "vpn-b.lab.invalid", "peerIdentity": "vpn-a.lab.invalid",
        "serverCertificateHex": certificates[1].hex(), "peerCertificateHex": certificates[0].hex(),
        "serverCertificateSha256": hashlib.sha256(certificates[1]).hexdigest(),
        "peerCertificateSha256": hashlib.sha256(certificates[0]).hexdigest(),
        "protectedPrefixes": ["10.254.81.2/32"],
    }


def counters(labels, roots, l2tp):
    observations = []
    for label, root in zip(labels, roots):
        report = lab.swan(label, root, "--list-sas").stdout
        version = b"IKEv1" if l2tp else b"IKEv2"
        require(report.count(b"ESTABLISHED") == 1 and report.count(b"INSTALLED") == 1
                and version in report and b"ESP" in report, "missing or ambiguous association")
        values = re.findall(rb"\b(in|out)\s+[^\n]*?\s(\d+) bytes", report)
        require(len(values) == 2 and {key for key, _ in values} == {b"in", b"out"}, "missing ESP counters")
        observations.append({key.decode(): int(count) for key, count in values})
    return observations


def verify_cleartext_refusal(labels, roots):
    # Both L2TP peers still have their LAB_ONLY IPsec-only rules. The exact
    # association is already gone. Verify the drop counters, not a ping timeout.
    counts = []
    for i, (label, root) in enumerate(zip(labels, roots)):
        def drops():
            raw = lab.rootcmd(label, root, "/usr/sbin/iptables-nft", "-nvxL", "OUTPUT").stdout
            rows = [line for line in raw.splitlines() if b"DROP" in line and b"udp dpt:1701" in line
                    and b"dir out" in line and b"pol none" in line]
            require(len(rows) == 1, "missing IPsec-only data gate")
            return int(rows[0].split()[0])
        before = drops()
        destination = f"10.245.80.{2-i}"
        # The transport itself must remain reachable after the CHILD closes.
        lab.ns(label, "/usr/bin/ping", "-n", "-c", "1", "-W", "2", destination)
        lab.ns(label, sys.executable, "-I", "-B", "-c",
               "import socket, sys\n"
               "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:\n"
               "    try: sender.sendto(b'LAB_ONLY', (sys.argv[1], 1701))\n"
               "    except PermissionError: pass\n", destination)
        counts.append(drops() - before)
    require(min(counts) >= 1, "unconfirmed UDP 1701 drop")
    return counts


def exercise(args, work):
    labels, roots = lab.pair("ra", work)
    processes = []
    lease = os.urandom(16).hex()
    l2tp = args.protocol == "l2tp_ipsec"

    def request(operation, expected, profile=None):
        packet = {"operation": operation, "protocol": args.protocol, "leaseId": lease}
        if profile is not None:
            packet["profile"] = profile
        result = lab.ns(labels[1], str(args.helper), "vici-managed-lease",
                        "unix://" + str(roots[1] / "run/charon.vici"),
                        data=json.dumps(packet).encode(), ok=False)
        if expected == "denied":
            require(result.returncode == 1 and not result.stdout, "expected lease refusal")
            return None
        require(result.returncode == 0, "helper refused " + operation)
        reply = json.loads(result.stdout)
        require(reply.get("state") == expected, "unexpected lease state")
        return reply

    try:
        profile = prepare_peers(work, labels, roots, processes, l2tp)
        request("stage", "denied", dict(profile, peerCertificateSha256="0" * 64))
        request("stage", "staged", profile)
        request("observe", "waiting", profile)
        request("stage", "denied", profile)
        lab.swan(labels[0], roots[0], "--initiate", "--child", "data")
        before = counters(labels, roots, l2tp)
        state = request("observe", "established", profile)
        require(all(state.get(key, 0) > 0 for key in ("inboundSpi", "outboundSpi", "ikeId", "requestId")),
                "incomplete association")
        if l2tp:
            lab.l2tp_traffic(labels, roots, processes, server_address=profile["serverEndpoint"])
        else:
            for i, origin in enumerate(labels):
                lab.ping(origin, f"10.254.81.{2-i}", f"10.254.81.{i+1}")
        after = counters(labels, roots, l2tp)
        for previous, current in zip(before, after):
            require(all(current[key] > previous[key] for key in ("in", "out")), "missing protected traffic")
        require(request("observe", "established", profile) == state, "association changed")
        request("close", "closed")
        request("close", "closed")
        for i, origin in enumerate(labels):
            require(b"ESTABLISHED" not in lab.swan(origin, roots[i], "--list-sas").stdout, "active association")
            lab.ping(origin, f"10.254.83.{2-i}" if l2tp else f"10.254.81.{2-i}",
                     "ppp0" if l2tp else f"10.254.81.{i+1}", success=False)
        for query in ("--list-conns", "--list-pools"):
            require(lease.encode() not in lab.swan(labels[1], roots[1], query).stdout, "lease residue")
        cleartext = verify_cleartext_refusal(labels, roots) if l2tp else None
        return {"protocol": args.protocol, "helper_sha256": args.helper_sha256,
                "clear_udp_1701_drop_delta": cleartext,
                "divergent_pin_refused": True, "duplicate_stage_refused": True,
                "states": ["staged", "waiting", "established", "established", "closed", "closed"],
                "icmp_each_direction": "3/3", "esp_before": before, "esp_after": after,
                "traffic_after_close": "blocked", "lease_withdrawn": True}
    finally:
        require(lab.clean(labels, roots, processes), "cleanup failed")
        require(not lab.run([lab.IP, "netns", "list"]).stdout.strip(), "namespace residue")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-only", action="store_true", required=True)
    parser.add_argument("--template", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--helper-sha256", required=True)
    parser.add_argument("--protocol", choices=["ikev2", "l2tp_ipsec"], required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, "root only")
    for path in (args.template, args.helper):
        private_path(path)
    require(hashlib.sha256(args.helper.read_bytes()).hexdigest() == args.helper_sha256, "helper digest")
    original = os.environ.get("KVP_LEASE_PARENT_NAMESPACES")
    current = "|".join(os.readlink("/proc/self/ns/" + kind) for kind in ("net", "mnt", "pid"))
    if original is None:
        before = lab.snapshot()
        try:
            result = subprocess.run(["/usr/bin/unshare", "--mount", "--net", "--pid", "--fork", "--mount-proc",
                                     "--propagation", "private", "--kill-child", sys.executable, "-B",
                                     str(Path(__file__).resolve()), *sys.argv[1:]], timeout=100,
                                    env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C",
                                         "KVP_LEASE_PARENT_NAMESPACES": current})
        finally:
            require(before == lab.snapshot(), "host network changed")
        require(result.returncode == 0, "isolated run failed")
        print("LAB_ONLY host_network_unchanged=true temporary_namespace_exited=true")
        return
    require(os.getpid() == 1 and len(original.split("|")) == 3 and
            all(a != b for a, b in zip(original.split("|"), current.split("|"))), "namespace isolation")
    links = json.loads(lab.run([lab.IP, "-j", "link"]).stdout)
    require([link["ifname"] for link in links] == ["lo"], "unexpected parent link")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    lab.run(["/usr/bin/mount", "-t", "tmpfs", "-o", "mode=0700,size=512M", "tmpfs", "/run"])
    report = exercise(args, stage_template(args.template))
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Keep daemon output, certificate metadata and raw IPC outside evidence.
        print("LAB_ONLY failure=" + type(error).__name__, file=sys.stderr)
        sys.exit(1)
