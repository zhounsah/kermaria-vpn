"""Validate paired receiver/sender accounting and summarize a real speedtest run."""
import argparse
import json
from pathlib import Path
import statistics


def summarize(client, gateway):
    lines = client.read_text(encoding="utf-8-sig").splitlines()
    events = [json.loads(line) for line in lines if line.startswith("{")]
    server = json.loads(gateway.read_text(encoding="utf-8-sig"))
    if any(e.get("stage") == "failed" for e in events) or not any("KVPN_NATIVE_EXIT_0" in line for line in lines):
        raise ValueError("Benchmark did not complete successfully")
    if server.get("host_network_unchanged") is not True or any("error_type" in x for x in server.get("speedtests", [])):
        raise ValueError("Server/scope evidence contains errors")
    report = summarize_events(events, server)
    report["scope"] = "LAB_ONLY_TCP_SINGLE_STREAM_WINDOWS_VM_TO_ISOLATED_LINUX_GATEWAY"
    report["host_network_unchanged"] = True
    return report


def summarize_events(events, server):
    """Validate paired observations; caller must separately validate execution scope and completion."""
    if any(e.get("stage") == "failed" for e in events) or any("error_type" in x for x in server.get("speedtests", [])):
        raise ValueError("Benchmark records contain errors")
    observations = [e for e in events if e.get("stage") == "speed_result"]
    peers = server["speedtests"]
    if len(observations) != 32 or len(peers) != 32:
        raise ValueError("Expected warmup + 3 samples in both directions for four paths")
    ids = [x["testId"] for x in observations]
    if len(set(ids)) != len(ids) or set(ids) != {x["testId"] for x in peers}:
        raise ValueError("Uncorrelated/reused measurement ID")
    for item in observations:
        match = [x for x in peers if x["testId"] == item["testId"]]
        if len(match) != 1:
            raise ValueError("Ambiguous receiver record")
        other = match[0]
        for field in ["protocol", "direction", "run", "warmup", "bytes", "frames"]:
            if item[field] != other[field]:
                raise ValueError("Sender/receiver mismatch: " + field)
        if item.get("accountingConfirmed") is not True or other.get("accountingConfirmed") is not True:
            raise ValueError("Accounting not confirmed by both endpoints")
        rate = item["bytes"] * 8 / item["receiverSeconds"] / 1000000
        if abs(rate - item["receiverMbitPerSecond"]) > 0.00001 or abs(rate - other["receiverMbitPerSecond"]) > 0.00001:
            raise ValueError("Useful receiver rate arithmetic mismatch")
    report = {"scope": "LAB_ONLY_TCP_SINGLE_STREAM",
              "method": "3 x 15 seconds each direction, 2 second warmups excluded, 256 KiB random payload frames",
              "results": {}}
    addresses = {"baseline": ("198.18.90.2", "198.18.90.1"), "wireguard": ("10.254.86.2", "10.254.86.1"),
                 "ikev2": ("10.254.84.2", "10.254.84.1"), "l2tp_ipsec": ("10.254.85.2", "10.254.85.1")}
    for protocol, pair in addresses.items():
        latency = [e for e in events if e.get("stage") == "speed_latency" and e["protocol"] == protocol]
        if len(latency) != 1 or latency[0]["samples"] != 10:
            raise ValueError("Latency context missing")
        group = {"latency": latency[0]}
        for direction in ["upload", "download"]:
            samples = [e for e in observations if e["protocol"] == protocol and e["direction"] == direction and not e["warmup"]]
            if len(samples) != 3 or sorted(x["run"] for x in samples) != [1, 2, 3]:
                raise ValueError("Three independent repetitions required")
            if any((x["localAddress"], x["serverAddress"]) != pair or not 13.5 <= x["receiverSeconds"] <= 35 for x in samples):
                raise ValueError("Endpoint/duration evidence invalid")
            rates = [x["receiverMbitPerSecond"] for x in samples]
            group[direction] = {"medianMbitPerSecond": statistics.median(rates), "minimumMbitPerSecond": min(rates),
                "maximumMbitPerSecond": max(rates), "samplesMbitPerSecond": rates,
                "receivedBytes": sum(x["bytes"] for x in samples), "medianClientVmCpuPercent": statistics.median(x["clientVmCpuPercent"] for x in samples)}
        if protocol != "baseline":
            if not any(e.get("stage") == "connected" and e.get("protocol") == protocol for e in events) or not any(e.get("stage") == "disconnected" and e.get("protocol") == protocol for e in events):
                raise ValueError("Native lifecycle proof missing")
        report["results"][protocol] = group
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", type=Path, required=True)
    parser.add_argument("--gateway", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = summarize(args.client, args.gateway)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for protocol, row in report["results"].items():
        print(protocol, "upload", round(row["upload"]["medianMbitPerSecond"], 2), "download", round(row["download"]["medianMbitPerSecond"], 2), "Mbit/s")
