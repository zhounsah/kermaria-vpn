"""Read receiver and ICMP measurements in already isolated Linux reference fixtures."""

from hashlib import file_digest
import json
import math
import os
from pathlib import Path
import re
import select
from statistics import median
import subprocess as sp
import time

IPERF_HASH = "41862b6f29d72eef193fe947d0f0451e377ea93374b3fe96b4808c64c7f3d4f6"
IP = "/usr/sbin/ip"
PING = "/usr/bin/ping"
SS = "/usr/bin/ss"
SECONDS = 5
OMIT = 1
SAMPLES = 20
PORT = 45213
RTT = re.compile(rb"time[=<]([0-9.]+) ms")


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def ping_args(source, peer):
    return [PING, "-4", "-n", "-c", str(SAMPLES), "-i", "0.1", "-W", "1", "-I", source, peer]


def ping_result(output):
    values = sorted(float(sample) for sample in RTT.findall(output))
    require(len(values) <= SAMPLES, "unexpected ICMP sample count")
    return {"sent": SAMPLES, "received": len(values),
            "medianMs": median(values) if values else None,
            "p95Ms": values[math.ceil(0.95 * len(values)) - 1] if values else None}


def invoke(endpoint, args, env, timeout=6):
    prefix, _, _, fds = endpoint
    result = sp.run(prefix + args, pass_fds=fds, stdin=sp.DEVNULL, env=env,
                    stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=timeout)
    require(result.returncode == 0, "reference fixture command refused")
    return result.stdout


def route_mtu(endpoint, peer, env):
    _, source, expected, _ = endpoint
    routes = json.loads(invoke(endpoint, [IP, "-j", "route", "get", peer, "from", source], env))
    require(len(routes) == 1 and routes[0].get("dev") == expected, "reference route changed")
    links = json.loads(invoke(endpoint, [IP, "-j", "link", "show", "dev", expected], env))
    require(len(links) == 1, "reference interface unavailable")
    return links[0]["mtu"]


def start(endpoint, args, env):
    prefix, _, _, fds = endpoint
    return sp.Popen(prefix + args, pass_fds=fds, stdin=sp.DEVNULL, env=env,
                    stdout=sp.PIPE, stderr=sp.DEVNULL)


def stop(process):
    if process is not None and process.poll() is None:
        process.kill()
        process.wait(timeout=3)
    if process is not None:
        process.stdout.close()


def trial(iperf, initiator, listener, transport, streams, env):
    _, source, _, _ = initiator
    _, peer, _, _ = listener
    receiver = start(listener, [iperf, "-s", "-1", "-4", "-B", peer, "-p", str(PORT)], env)
    sender = ping = None
    try:
        until = time.monotonic() + 3
        while not invoke(listener, [SS, "-H", "-ltn", f"sport = :{PORT}"], env).strip():
            require(receiver.poll() is None and time.monotonic() < until, "iperf receiver unavailable")
            time.sleep(0.05)
        args = [iperf, "-c", peer, "-4", "-B", source, "-p", str(PORT), "-P", str(streams),
                "-t", str(SECONDS), "-O", str(OMIT), "--json-stream", "--connect-timeout", "2000"]
        if transport == "udp":
            args.extend(["-u", "-b", "10M", "-l", "1200", "--dont-fragment"])
        sender = start(initiator, args, env)
        deadline = time.monotonic() + SECONDS + OMIT + 9
        pending = b""
        started, end = None, None
        complete_under_load = False
        while time.monotonic() < deadline:
            ready, _, _ = select.select([sender.stdout], [], [], max(0, deadline - time.monotonic()))
            if not ready:
                break
            block = os.read(sender.stdout.fileno(), 65536)
            if not block:
                break
            pending += block
            require(len(pending) <= 524288, "iperf stream too large")
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                item = json.loads(line)
                event, payload = item["event"], item["data"]
                if event == "start":
                    started = payload
                elif event == "interval" and ping is None and payload["sum"].get("omitted") is False:
                    ping = start(initiator, ping_args(source, peer), env)
                elif event == "end":
                    end = payload
                    complete_under_load = ping is not None and ping.poll() is not None
        require(sender.wait(timeout=2) == 0 and receiver.wait(timeout=3) == 0 and started and end,
                "iperf window incomplete")
        require(complete_under_load, "ICMP samples did not fit inside the measured load")
        latency = ping_result(ping.stdout.read())
        peers = started["connected"]
        require(len(peers) == streams and not any(
            (p["local_host"], p["remote_host"], p["remote_port"]) != (source, peer, PORT) for p in peers
        ), "iperf tuple mismatch")
        rx, tx = end["sum_received"], end["sum_sent"]
        require(rx["bytes"] > 0 and rx["seconds"] >= SECONDS * 0.9, "empty or short receiver result")
        return {"load": transport, "streams": streams, "receiverSeconds": rx["seconds"],
                "receivedBytes": rx["bytes"], "receiverMbps": rx["bits_per_second"] / 1e6,
                "retransmissions": tx.get("retransmits") if transport == "tcp" else None,
                "jitterMs": rx.get("jitter_ms") if transport == "udp" else None,
                "udpSenderPackets": tx.get("packets") if transport == "udp" else None,
                "udpSequenceSpan": rx.get("packets") if transport == "udp" else None,
                "udpGapPackets": rx.get("lost_packets") if transport == "udp" else None,
                "icmpDuringLoad": latency}
    finally:
        for process in (ping, sender, receiver):
            stop(process)


def measure(provider, a, b):
    iperf = Path(os.environ["KVP_REF_IPERF"]).resolve(strict=True)
    with iperf.open("rb") as stream:
        require(file_digest(stream, "sha256").hexdigest() == IPERF_HASH, "unexpected iperf image")
    env = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C",
           "LD_LIBRARY_PATH": os.environ["KVP_REF_IPERF_LIB"]}
    plan = [("tcp", 1), ("tcp", 4), ("udp", 1)]
    passes = int(os.environ.get("KVP_REF_PASSES", "3"))
    require(1 <= passes <= 3, "invalid reference repeat count")
    mtu = [route_mtu(a, b[1], env), route_mtu(b, a[1], env)]
    report = {"provider": provider, "scope": "LAB_ONLY WSL private reference peers", "iperfSha256": IPERF_HASH,
              "nominalSeconds": SECONDS, "omitSeconds": OMIT, "udpPayloadBytes": 1200, "udpOfferedMbps": 10,
              "deviceMtu": mtu, "passes": passes, "windows": []}
    for repeat in range(1, passes + 1):
        for index in (0, 1) if repeat % 2 else (1, 0):
            sender, receiver = (a, b) if index == 0 else (b, a)
            way = "a-b" if index == 0 else "b-a"
            ping = start(sender, ping_args(sender[1], receiver[1]), env)
            try:
                output, _ = ping.communicate(timeout=6)
                idle = ping_result(output)
            finally:
                stop(ping)
            report["windows"].append({"pass": repeat, "direction": way, "load": "idle", "icmpIdle": idle})
            for index in range(len(plan)):
                transport, streams = plan[(index + repeat - 1) % len(plan)]
                data = trial(str(iperf), sender, receiver, transport, streams, env)
                report["windows"].append(dict(data, direction=way, **{"pass": repeat}))
            require(route_mtu(sender, receiver[1], env) == mtu[0 if way == "a-b" else 1], "MTU changed")
    with open(os.environ["KVP_REF_OUTPUT"], "x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
