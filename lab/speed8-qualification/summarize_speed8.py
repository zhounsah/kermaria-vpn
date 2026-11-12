"""Aggregate native iperf3 receiver results and time-aligned guest CPU samples."""
import argparse
from collections import defaultdict
from datetime import datetime
import json
from pathlib import Path
import statistics


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def aggregate(root):
    result = {"mode": "LAB_ONLY_NATIVE_IPERF3_RECEIVER", "results": []}
    windows = []
    for backend in ("kermaria", "wireguard"):
        groups = defaultdict(list)
        rows = read(root / backend / "summary.json")
        if len(rows) != 12:
            raise ValueError("Expected three passes, two protocols and two directions")
        for row in rows:
            data = read(root / backend / f"{row['pass']}-{row['protocol']}-{row['direction']}.json")
            if data.get("error") or not data["start"]["connected"]:
                raise ValueError("Invalid iperf result")
            if any(c["local_host"] != "10.254.88.2" or c["remote_host"] != "10.254.88.1"
                   for c in data["start"]["connected"]):
                raise ValueError("Measurement outside the tunnel")
            rx = data["end"]["sum_received"]
            if abs(row["mbps"] - rx["bits_per_second"] / 1e6) > 1e-6:
                raise ValueError("Summary differs from receiver result")
            groups[row["protocol"], row["direction"]].append(row)
            if backend == "kermaria":
                windows.append((instant(row["started"]), instant(row["ended"]), row["protocol"]))
        for (protocol, direction), members in sorted(groups.items()):
            item = {"backend": backend, "protocol": protocol, "direction": direction, "passes": len(members),
                    "receiver_mbps_median": statistics.median(r["mbps"] for r in members),
                    "receiver_mbps_min": min(r["mbps"] for r in members),
                    "receiver_mbps_max": max(r["mbps"] for r in members),
                    "iperf_client_cpu_percent_median": statistics.median(r["cpu"]["host_total"] for r in members),
                    "iperf_server_cpu_percent_median": statistics.median(r["cpu"]["remote_total"] for r in members)}
            if protocol == "udp":
                item.update(jitter_ms_median=statistics.median(r["jitterMs"] for r in members),
                            loss_percent_median=statistics.median(r["lostPercent"] for r in members),
                            loss_percent_max=max(r["lostPercent"] for r in members))
            result["results"].append(item)
    result["kermaria_guest_cpu"] = {}
    for role in ("Client", "Controller"):
        samples = read(root / f"cpu-qualified-{role}.json")
        stats = {}
        for protocol in ("tcp", "udp"):
            active = [s for s in samples if s.get("guestCpuPercent") is not None and any(
                a <= instant(s["utc"]) <= b and p == protocol for a, b, p in windows)]
            if not active:
                raise ValueError("No CPU sample during measurement")
            stats[protocol] = {"samples": len(active), "logical_processors": active[0]["logicalProcessors"],
                               "guest_percent_mean": statistics.fmean(s["guestCpuPercent"] for s in active),
                               "guest_percent_max": max(s["guestCpuPercent"] for s in active)}
        result["kermaria_guest_cpu"][role] = stats
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    result = aggregate(args.evidence)
    output = json.dumps(result, indent=2)
    (args.evidence / "measurements.json").write_text(output, encoding="utf-8")
    print(output)
