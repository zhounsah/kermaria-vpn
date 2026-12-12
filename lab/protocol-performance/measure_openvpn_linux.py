"""Measure OpenVPN data plane inside the existing authenticated Linux LAB_ONLY fixture."""

import argparse
from hashlib import file_digest
import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

SUPPORT = Path(__file__).resolve().parents[2] / "crates/kvp-openvpn/tests/support"
sys.path.insert(0, str(SUPPORT))
import native_tun_lab as lab
import rust_active_lab as rust

COUNTERS = (
    "IpFragCreates", "IpReasmReqds", "IpReasmOKs", "IpReasmFails",
    "UdpInDatagrams", "UdpInErrors", "UdpRcvbufErrors", "UdpSndbufErrors",
    "TcpRetransSegs", "TcpExtTCPTimeouts", "TcpExtTCPFastRetrans", "TcpExtTCPSpuriousRTOs",
)
PORT = 45201
DURATION = 3
OPENVPN_PORT = 21194
SKMEM = re.compile(r"skmem:\(r(?P<queued>\d+),rb(?P<limit>\d+),[^)]*?\bd(?P<drops>\d+)\)")

# Fixed rates are per stream. Reverse sends from peer 1. Independent forward
# from peer 1 sends in the same data direction without iperf's reverse control.
CASES = {
    "native": [
        ("veth", 2, False, 4, None, None),
        ("veth", 2, True, 4, None, None),
    ],
    "tunnel": [
        ("tun", 2, False, 4, None, None),
        ("tun", 2, True, 4, None, None),
        ("tun", 1, False, 4, None, None),
        ("tun", 2, True, 4, 1300, None),
        ("tun", 2, True, 4, None, 50),
        ("tun", 2, True, 4, None, 150),
    ],
}


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def read_counters(ns):
    output = ns.run("/usr/bin/nstat", "-asz", *COUNTERS).decode()
    fields = (line.split() for line in output.splitlines())
    counts = {row[0]: int(row[1]) for row in fields if len(row) >= 2 and row[0] in COUNTERS}
    lab.require(counts.keys() == set(COUNTERS), "counter-fields-missing")
    return counts


def counter_deltas(before, after):
    delta = {key: after[key] - previous for key, previous in before.items()}
    lab.require(all(value >= 0 for value in delta.values()), "counter-reset")
    return delta


def interface_counters(ns, device):
    link, = json.loads(ns.run(lab.IP, "-s", "-j", "link", "show", "dev", device))
    stats = link["stats64"]
    return {f"{direction}{metric.capitalize()}": stats[direction][metric]
            for direction in ("rx", "tx") for metric in ("packets", "dropped", "errors")}


def counters_for(ns, tunnel):
    counts = {"stack": read_counters(ns), "wire": interface_counters(ns, "wire")}
    if tunnel:
        counts["tunnel"] = interface_counters(ns, "kvptun")
        rows = ns.run("/usr/bin/ss", "-Haunm", f"sport = :{OPENVPN_PORT}").decode()
        memory = list(SKMEM.finditer(rows))
        lab.require(len(memory) == 1, "openvpn-socket-memory-missing-or-ambiguous")
        counts["udpSocket"] = {key: int(count) for key, count in memory[0].groupdict().items()}
    return counts


def tcp_transfer(record):
    lab.require(isinstance(record, dict), "iperf-tcp-transfer-missing")
    start, end = record.get("start"), record.get("end")
    byte_count, rate = record.get("bytes"), record.get("bits_per_second")
    lab.require(type(byte_count) is int and byte_count >= 0
                and all(type(value) in (int, float) and math.isfinite(value) for value in (start, end, rate))
                and 0 <= start < end and rate >= 0, "iperf-tcp-transfer-invalid")
    # In iperf client JSON, a forward stream's receiver.seconds can echo the sender clock.
    # Use the role's own interval bounds, which are also used for its reported bitrate.
    seconds = end - start
    lab.require(math.isclose(rate, byte_count * 8 / seconds, rel_tol=1e-6), "iperf-tcp-bitrate-mismatch")
    return byte_count, seconds, rate


def tcp_metrics(sender, receiver):
    sent_bytes, sender_seconds, _ = tcp_transfer(sender)
    received_bytes, receiver_seconds, receiver_bps = tcp_transfer(receiver)
    retransmissions = sender.get("retransmits")
    lab.require(type(retransmissions) is int and retransmissions >= 0, "iperf-tcp-sender-retransmissions-invalid")
    return {
        "sentBytes": sent_bytes, "senderSeconds": sender_seconds,
        "receivedBytes": received_bytes, "receiverSeconds": receiver_seconds,
        "receiverMbps": round(receiver_bps / 1e6, 3), "senderRetransmissions": retransmissions,
    }


def tcp_summary(end, connected):
    sockets = [peer.get("socket") for peer in connected]
    lab.require(all(type(socket_id) is int and socket_id >= 0 for socket_id in sockets)
                and len(set(sockets)) == len(sockets), "iperf-tcp-connected-sockets-invalid")
    streams = end.get("streams")
    lab.require(isinstance(streams, list) and len(streams) == len(sockets), "iperf-tcp-stream-count-mismatch")
    remaining = set(sockets)
    per_stream = []
    for stream in streams:
        lab.require(isinstance(stream, dict), "iperf-tcp-stream-invalid")
        sender, receiver = stream.get("sender"), stream.get("receiver")
        metrics = tcp_metrics(sender, receiver)
        socket_id = sender.get("socket")
        lab.require(type(socket_id) is int and socket_id in remaining
                    and type(receiver.get("socket")) is int and receiver["socket"] == socket_id,
                    "iperf-tcp-stream-socket-mismatch")
        remaining.remove(socket_id)
        per_stream.append({"socketId": socket_id, **metrics})

    aggregate = tcp_metrics(end.get("sum_sent"), end.get("sum_received"))
    # Only add counters. The reported durations and bitrates use their own windows.
    for field in ("sentBytes", "receivedBytes", "senderRetransmissions"):
        lab.require(aggregate[field] == sum(stream[field] for stream in per_stream),
                    "iperf-tcp-aggregate-mismatch-" + field)
    return aggregate, per_stream


def run_trial(exe, peers, case):
    path, initiator, reverse, streams, mss, per_stream_mbps = case
    tunnel = path == "tun"
    prefix = "10.254.0." if tunnel else "192.0.2."
    client_address, server_address = prefix + str(initiator), prefix + str(3 - initiator)
    client_ns, server_ns = peers[initiator - 1], peers[2 - initiator]
    with subprocess.Popen(
        server_ns.prefix() + [str(exe), "-s", "-1", "-4", "-B", server_address, "-p", str(PORT), "-J"],
        pass_fds=(server_ns.fd,), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        preexec_fn=lambda parent=os.getpid(): lab.backend_parent_death(parent),
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
    ) as server:
        try:
            until = time.monotonic() + 2
            while not server_ns.run("/usr/bin/ss", "-Hltn", f"sport = :{PORT}").strip():
                lab.require(server.poll() is None and time.monotonic() < until, "iperf-pair-not-listening")
                time.sleep(0.05)
            before = [counters_for(ns, tunnel) for ns in peers]
            args = ["-c", server_address, "-4", "-B", client_address, "-p", str(PORT), "-J", "-t",
                    str(DURATION), "-P", str(streams), "--connect-timeout", "2000"]
            if reverse:
                args.append("-R")
            if mss:
                args.extend(["-M", str(mss)])
            if per_stream_mbps:
                args.extend(["-b", f"{per_stream_mbps}M"])
            report = json.loads(client_ns.run(str(exe), *args, timeout=DURATION + 7))
            server_output, _ = server.communicate(timeout=3)
            lab.require(server.returncode == 0 and not json.loads(server_output).get("error"),
                        "iperf-peer-failed")
            after = [counters_for(ns, tunnel) for ns in peers]
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=3)
    start, end = report["start"], report["end"]
    measurement = start["test_start"]
    lab.require(
        not report.get("error") and len(start["connected"]) == streams
        and all((p["local_host"], p["remote_host"], p["remote_port"]) ==
                (client_address, server_address, PORT) for p in start["connected"])
        and measurement["num_streams"] == streams and bool(measurement["reverse"]) == reverse
        and measurement["duration"] == DURATION and measurement["protocol"] == "TCP"
        and type(measurement.get("omit")) is int and measurement["omit"] == 0
        and (not per_stream_mbps or measurement["target_bitrate"] == per_stream_mbps * 1_000_000),
        "iperf-measurement-mismatch",
    )
    aggregate, per_stream = tcp_summary(end, start["connected"])
    receiver_seconds = aggregate.pop("receiverSeconds")
    lab.require(aggregate["receivedBytes"] > 0 and receiver_seconds >= DURATION * 0.9,
                "iperf-incomplete-receiver-result")
    endpoints = []
    for pre, post in zip(before, after):
        delta = {key: counter_deltas(pre[key], post[key]) for key in pre if key != "udpSocket"}
        if tunnel:
            first, last = pre["udpSocket"], post["udpSocket"]
            lab.require(first["limit"] == last["limit"] and last["drops"] >= first["drops"],
                        "openvpn-socket-counters-changed")
            delta["udpSocket"] = {"receiveBufferBytes": first["limit"], "dropped": last["drops"] - first["drops"],
                                  "queuedBeforeBytes": first["queued"], "queuedAfterBytes": last["queued"]}
        endpoints.append(delta)
    return {
        "path": path, "initiator": initiator, "sender": 3 - initiator if reverse else initiator,
        "reverse": reverse, "streams": streams, "tcpMssRequested": mss,
        "tcpTargetPerStreamMbps": per_stream_mbps, "seconds": receiver_seconds,
        "requestedSeconds": measurement["duration"], "omitSeconds": measurement["omit"],
        **aggregate, "perStream": per_stream,
        "endpointDeltas": endpoints,
    }


def exercise(iperf, probe, plan, order_offset, python_rx_buffer_kib):
    # The upstream signed fixture already uses a counter callback as an
    # observation point. Take samples after its bidirectional ICMP succeeds.
    # Its lifetime, authority, topology and cleanup checks remain in charge.
    observe = lab.tun_counters
    peers = []
    calls = 0
    measurements = []
    cases = CASES["native"] + CASES["tunnel"] if plan == "full" else CASES[plan]
    offset = order_offset % len(cases)
    cases = cases[offset:] + cases[:offset]

    def observe_and_measure(ns):
        nonlocal calls
        info = observe(ns)
        calls += 1
        if calls <= 2:
            peers.append(ns)
        if calls == 4:
            lab.require(len(peers) == 2 and peers[0] is not peers[1] and ns is peers[1],
                        "fixture-observation-order-changed")
            measurements.extend(run_trial(iperf, peers, case) for case in cases)
        return info

    if probe:
        rust.PROBE = str(probe)
        lab.Backend = rust.RustBackend
        lab.configuration = rust.configuration
        lab.create_material = rust.material
    elif python_rx_buffer_kib:
        configure = lab.configuration

        def configure_reference(directory, side, pins):
            config = configure(directory, side, pins)
            if side == "client":
                config += f"rcvbuf {python_rx_buffer_kib * 1024}\n"
            return config

        lab.configuration = configure_reference
    lab.tun_counters = observe_and_measure
    lab.run_lab("none")
    lab.require(len(measurements) == len(cases), "missing-measurements")
    return measurements


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-only", action="store_true", required=True)
    parser.add_argument("--iperf", type=Path, required=True)
    parser.add_argument("--iperf-sha256", required=True)
    parser.add_argument("--rust-controller", type=Path)
    parser.add_argument("--rust-sha256")
    parser.add_argument("--plan", choices=("native", "tunnel", "full"), default="full")
    parser.add_argument("--order-offset", type=int, default=0)
    parser.add_argument("--python-rx-buffer-kib", type=int, default=0,
                        help="request an OpenVPN UDP receive buffer on peer 2 of the Python reference")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists() or bool(args.rust_controller) != bool(args.rust_sha256):
        parser.error("Use a new output and pin the optional Rust controller")
    if not 0 <= args.python_rx_buffer_kib <= 1024 or (args.rust_controller and args.python_rx_buffer_kib):
        parser.error("The optional 1–1024 KiB receive buffer is for the Python reference only")
    iperf = args.iperf.resolve(strict=True)
    probe = args.rust_controller.resolve(strict=True) if args.rust_controller else None
    if sha256(iperf) != args.iperf_sha256.lower() or (probe and sha256(probe) != args.rust_sha256.lower()):
        parser.error("Unexpected measurement tool or controller digest")

    def interrupted(_signum, _frame):
        raise lab.Refused("interrupted")

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    os.environ["KVP_OPENVPN_NATIVE_TUN"] = "LAB_ONLY"
    if probe:
        os.environ["KVP_OPENVPN_RUST_ACTIVE"] = "LAB_ONLY"
    try:
        cases = exercise(iperf, probe, args.plan, args.order_offset, args.python_rx_buffer_kib)
    except (lab.Refused, OSError, ValueError, subprocess.SubprocessError) as error:
        # Keep child options, outputs and paths out of error logs.
        raise SystemExit("LAB_ONLY benchmark refused: " +
                         (str(error) if isinstance(error, lab.Refused) else type(error).__name__)) from None
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump({"scope": "LAB_ONLY WSL private network namespaces",
                   "controller": "Rust signed LAB" if probe else "Python LAB reference",
                   "iperfSha256": args.iperf_sha256.lower(),
                   "controllerSha256": args.rust_sha256.lower() if probe else None,
                   "pythonPeer2ReceiveBufferRequestedKiB": args.python_rx_buffer_kib or None,
                   "fixtureRestored": True, "cases": cases}, stream, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
