"""Aggregate completed campaign receipts. Output contains measurements and short receipt IDs."""
import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
import csv
from datetime import datetime, timedelta
from ipaddress import IPv4Address
import json
import math
import re
from pathlib import Path
from statistics import median


STAGES = ("Native", "SoftEther", "Before", "After")
KEYS = ("load", "direction", "seconds", "omitSeconds", "streams", "offeredMbps", "udpPayloadBytes")
MAX_BYTES = 64 * 1024 * 1024


def read(path):
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"{path.name}: oversized evidence")
    return json.loads(path.read_text(encoding="utf-8-sig"))


def utc(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.utcoffset() is None:
        raise ValueError("A timestamp has no UTC offset")
    return stamp


def number(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"Invalid measurement: {value!r}")
    return value


def packet_count(value):
    if type(value) is not int or value < 0:
        raise ValueError(f"Invalid packet count: {value!r}")
    return value


def expected_cells(manifest):
    directions = manifest.get("directions", ["forward", "reverse"])
    if not isinstance(directions, list) or not directions or any(item not in ("forward", "reverse") for item in directions) or len(set(directions)) != len(directions):
        raise ValueError("invalid run directions")
    for direction in directions:
        repeat = range(1, manifest["passes"] + 1)
        for streams in manifest["tcpStreams"]:
            yield ("tcp", direction, manifest["seconds"], manifest["omitSeconds"], streams, None, None), set(repeat)
        for rate in manifest["udpMbps"]:
            yield ("udp", direction, manifest["seconds"], manifest["omitSeconds"], 1,
                   rate, manifest["udpPayloadBytes"]), set(repeat)
        if manifest["enduranceSeconds"]:
            yield ("endurance", direction, manifest["enduranceSeconds"], manifest["omitSeconds"],
                   manifest["tcpStreams"][-1], None, None), {1}


def validate_cell(root, manifest, row):
    name = row["resultFile"]
    if Path(name).name != name or not name.endswith(".json"):
        raise ValueError("Invalid raw receipt name")
    evidence = read(root / name)
    if manifest.get("requestServerOutput", True) is False and any(
            key in evidence for key in ("server_output_json", "server_output_text")):
        raise ValueError(f"{name}: unexpected optional peer output")
    test = evidence["start"]["test_start"]
    peers = evidence["start"]["connected"]
    if (evidence.get("error") or len(peers) != row["streams"]
            or any((p["local_host"], p["remote_host"], p["remote_port"]) !=
                   (manifest["source"], manifest["peer"], manifest["port"]) for p in peers)
            or test["protocol"] != ("UDP" if row["load"] == "udp" else "TCP")
            or test["duration"] != row["seconds"] or test["omit"] != row["omitSeconds"]
            or bool(test["reverse"]) != (row["direction"] == "reverse")):
        raise ValueError(f"{name}: mismatched tuple or workload")
    start = utc(row["startedUtc"])
    end = utc(row["endedUtc"])
    if not utc(manifest["startedUtc"]) <= start < end <= utc(manifest["endedUtc"]):
        raise ValueError(f"{name}: invalid measurement window")
    rx = evidence["end"]["sum_received"]
    tx = evidence["end"]["sum_sent"]
    if (number(rx["seconds"]) < row["seconds"] * 0.9 or not number(tx["bytes"]) or
            not math.isclose(number(rx["bits_per_second"]), number(rx["bytes"]) * 8 / rx["seconds"], rel_tol=0.001) or
            not math.isclose(number(row["receiverMbps"]), number(rx["bits_per_second"]) / 1e6)
            or rx["bytes"] != row["receivedBytes"]):
        raise ValueError(f"{name}: inconsistent receiver result")
    if row["load"] == "udp":
        if (test["blksize"] != row["udpPayloadBytes"] or
                test["target_bitrate"] != row["offeredMbps"] * 1_000_000 or
                number(rx["lost_percent"]) > 100 or not number(rx["packets"]) or
                not math.isclose(number(rx["jitter_ms"]), number(row["jitterMs"])) or
                not math.isclose(number(rx["lost_percent"]), number(row["lossPercent"]))):
            raise ValueError(f"{name}: inconsistent UDP result")
        packets, lost = packet_count(rx["packets"]), packet_count(rx["lost_packets"])
        if lost > packets or row.get("packets", packets) != packets or row.get("lostPackets", lost) != lost:
            raise ValueError(f"{name}: inconsistent UDP packet counts")
        sender_packets = packet_count(tx["packets"]) if "packets" in tx else None
        payload_bytes = packet_count(rx["bytes"])
        delivered, remaining = divmod(payload_bytes, row["udpPayloadBytes"])
        row.update(packets=packets, lostPackets=lost, senderPackets=sender_packets,
                   receivedPayloadDatagrams=delivered if remaining == 0 else None)
    elif not number(rx["bytes"]) or tx.get("retransmits") != row["retransmissions"]:
        raise ValueError(f"{name}: inconsistent TCP result")
    # Keep the original iperf CPU measurements. Unavailable fields stay null.
    cpu = evidence["end"].get("cpu_utilization_percent", {})
    row["iperfClientCpuPercent"] = cpu.get("host_total")
    row["iperfPeerCpuPercent"] = cpu.get("remote_total")
    if row["load"] == "endurance":
        # In reverse mode the client is the receiver. Its aggregate is also
        # authoritative when the peer's embedded sum_received is still zero.
        receiver = evidence if row["direction"] == "reverse" else evidence.get("server_output_json", {})
        rates = [number(interval["sum"]["bits_per_second"]) / 1e6
                 for interval in receiver.get("intervals", [])
                 if not interval["sum"].get("omitted") and interval["sum"].get("sender") is False
                 and interval["sum"]["seconds"] >= 0.9]
        row["sustained"] = {
            "receiverIntervals": len(rates),
            "receiverMbpsMin": min(rates, default=None),
            "receiverMbpsMedian": median(rates) if rates else None,
            "zeroRateIntervals": rates.count(0) if rates else None,
        }


def read_resources(root):
    resources = {}
    for path in sorted(root.glob("resources-*.jsonl")):
        if path.stat().st_size > MAX_BYTES:
            raise ValueError(f"{path.name}: oversized resource evidence")
        file_samples = [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines()]
        if not file_samples:
            raise ValueError(f"{path.name}: empty resource evidence")
        role = file_samples[0]["role"]
        stamps = [utc(sample["utc"]) for sample in file_samples]
        if (role in resources or any(s["role"] != role or s["schema"] != 1 for s in file_samples)
                or any(a >= b for a, b in zip(stamps, stamps[1:]))):
            raise ValueError(f"{path.name}: mixed, duplicate, or unordered samples")
        resources[role] = list(zip(stamps, file_samples))
    return resources


def delta(samples, key):
    values = [sample[key] for sample in samples]
    if any(v is None for v in values) or any(a > b for a, b in zip(values, values[1:])):
        return None
    return values[-1] - values[0]


def cell_resources(resources, row):
    start = utc(row["startedUtc"]) + timedelta(seconds=row["omitSeconds"])
    end = utc(row["endedUtc"])
    result = {}
    for role, samples in resources.items():
        window = [(stamp, sample) for stamp, sample in samples
                  if start <= stamp and (end - stamp).total_seconds() * 1000 >= sample["collectionMs"]]
        data = {"samples": len(window)}
        result[role] = data
        if not window:
            continue
        first, last = window[0][0], window[-1][0]
        data["spanSeconds"] = (last - first).total_seconds()
        guest = [sample["guestCpuPercent"] for _, sample in window[1:]
                 if sample["guestCpuPercent"] is not None]
        data["guestCpuPercentMax"] = max(guest, default=None)
        if len(window) >= 2 and all("systemTcpV4SegmentsResent" in sample for _, sample in window):
            data["systemTcpV4SegmentsResentDelta"] = delta([sample for _, sample in window],
                                                         "systemTcpV4SegmentsResent")
        tracks = defaultdict(list)
        adapters = defaultdict(list)
        for _, sample in window:
            for proc in sample["processes"]:
                tracks[proc["id"], proc["started"], proc["name"]].append(proc)
            for net in sample["interfaces"]:
                adapters[net["index"]].append(net)
        data["processes"] = []
        for (_, _, name), track in tracks.items():
            present = [p for p in track if p["present"]]
            cpu = None
            if len(present) == len(window) and data["spanSeconds"] > 0:
                cpu_seconds = delta(present, "cpuSeconds")
                if cpu_seconds is not None:
                    cpu = 100 * cpu_seconds / data["spanSeconds"]
            data["processes"].append({
                "name": name, "samplesPresent": len(present), "usedCorePercentMean": cpu,
                "workingSetBytesMax": max((p["workingSetBytes"] for p in present), default=None),
                "privateBytesMax": max((p["privateBytes"] for p in present), default=None),
            })
        data["interfaceDeltas"] = []
        for index, track in adapters.items():
            fields = ("rxBytes", "txBytes", "rxDiscards", "txDiscards", "rxErrors", "txErrors")
            observed = len(track) == len(window) >= 2 and all(t["statsAvailable"] for t in track)
            data["interfaceDeltas"].append({
                "interfaceIndex": index,
                **{field: delta(track, field) if observed else None for field in fields},
            })
    return result


def read_engine_events(root):
    """Count only the existing events on the attested hub and destination ports."""
    log = root / "engine-events.jsonl"
    scope_file = root / "engine-scope.json"
    if not log.exists() and not scope_file.exists():
        return None
    scope = read(scope_file)
    if scope["mode"] not in ("LAB_ONLY", "ACTIVE_CANDIDATE", "COMMERCIAL"):
        raise ValueError("Invalid engine audit mode")
    if not scope["organizationId"] or not scope["hubId"]:
        raise ValueError("Missing engine audit scope")
    selected = {
        "delivery_queue_full": scope["sessionPort"],
        "bridge_delivery_queue_full": scope.get("bridgePort"),
        "bridge_capture_oversized_rejected": scope.get("bridgePort"),
    }
    if selected["delivery_queue_full"] is None or any(
            type(p) is not int or p <= 0 for p in selected.values() if p is not None):
        raise ValueError("Invalid engine port")
    events = {name: [] for name, port in selected.items() if port is not None}
    if log.stat().st_size > MAX_BYTES:
        raise ValueError("Select the bounded event window for one engine")
    with log.open(encoding="utf-8-sig") as file:
        for line in file:
            item = json.loads(line)
            name = item.get("event")
            if (name in events and item.get("port_id") == selected[name]
                    and item.get("organization_id") == scope["organizationId"]
                    and item.get("hub_id") == scope["hubId"] and item.get("mode") == scope["mode"]):
                events[name].append(number(item["timestamp_unix_ms"]))
    return {name: sorted(values) for name, values in events.items()}


def event_counts(events, row):
    start = utc(row["startedUtc"]).timestamp() * 1000
    end = utc(row["endedUtc"]).timestamp() * 1000
    return {name: bisect_right(values, end) - bisect_left(values, start)
            for name, values in events.items()}


def queue_deltas(root, rows):
    path = root / "queues.json"
    if not path.exists():
        return None
    capture = read(path)
    before, after = capture["before"], capture["after"]
    if not before["instance"] or before["instance"] != after["instance"]:
        raise ValueError("Queue instances differ")
    if (utc(before["utc"]) > min(utc(r["startedUtc"]) for r in rows) or
            utc(after["utc"]) < max(utc(r["endedUtc"]) for r in rows)):
        raise ValueError("Queue snapshots do not enclose the traffic series")
    if before["counters"].keys() != after["counters"].keys():
        raise ValueError("Queue counter sets differ")
    result = {}
    for key, old in before["counters"].items():
        new = after["counters"][key]
        for value in (old, new):
            if type(value) not in (int, str) or not str(value).isascii() or not str(value).isdecimal():
                raise ValueError(f"{key}: expected a nonnegative integer queue counter")
        difference = int(new) - int(old)
        result[key] = difference if difference >= 0 else None
    return result


def load(root):
    manifest = read(root / "run.json")
    if manifest["schema"] != 1 or manifest["state"] != "complete" or manifest["stage"] not in (*STAGES, "Loopback"):
        raise ValueError(f"{root.name}: incomplete or unsupported run")
    for label in ("scenario", "engine", "receipt"):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}", manifest[label]):
            raise ValueError(f"Invalid {label}")
    if not manifest["iperfVersion"].startswith("iperf 3.") or not re.fullmatch(r"[0-9a-fA-F]{64}", manifest["iperfSha256"]):
        raise ValueError("Invalid iperf identity")
    local = manifest["stage"] == "Loopback"
    if any(IPv4Address(manifest[key]).is_loopback != local for key in ("source", "peer")):
        raise ValueError("Loopback addresses disagree with the declared stage")
    if not local and manifest["source"] == manifest["peer"]:
        raise ValueError("Identical addresses in a network measurement")
    if (not 1 <= manifest["passes"] <= 10
            or not (manifest["tcpStreams"] or manifest["udpMbps"])
            or (manifest["enduranceSeconds"] and not manifest["tcpStreams"])):
        raise ValueError("Missing or invalid load plan")
    request_server_output = manifest.get("requestServerOutput", True)
    if type(request_server_output) is not bool:
        raise ValueError("Invalid peer output mode")
    groups = defaultdict(list)
    rows = read(root / "cells.json")["rows"]
    if len({r["resultFile"] for r in rows}) != len(rows):
        raise ValueError("Reused raw result in distinct cells")
    for row in rows:
        validate_cell(root, manifest, row)
        groups[tuple(row[field] for field in KEYS)].append(row)
    expected = dict(expected_cells(manifest))
    if (groups.keys() != expected.keys() or
            any(sorted(r["pass"] for r in members) != sorted(expected[key])
                for key, members in groups.items())):
        raise ValueError(f"{root.name}: missing, extra, or duplicate cells")
    resources = read_resources(root)
    observed_events = read_engine_events(root)
    icmp_path = root / "icmp.json"
    icmp = read(icmp_path) if icmp_path.exists() else None
    summary = {
        "scenario": manifest["scenario"], "stage": manifest["stage"], "engine": manifest["engine"],
        "receipt": manifest["receipt"], "adapterIpv4Mtu": manifest["route"]["mtu"],
        "requestServerOutput": request_server_output,
        "icmp": {key: icmp[key] for key in ("sent", "received", "minMs", "medianMs", "p95Ms",
                 "belowResolution", "dfIpv4PacketBytesEchoed")} if icmp else None,
        "queueDeltas": queue_deltas(root, rows),
    }
    tool = (manifest["iperfVersion"], manifest["iperfSha256"].upper(), (manifest["cygwinSha256"] or "").upper())
    measurements = []
    for key, members in groups.items():
        rates = [row["receiverMbps"] for row in members]
        row = dict(zip(KEYS, key))
        row.update(iperfVersion=tool[0], passes=len(members),
                   receiverMbpsMedian=median(rates), receiverMbpsMin=min(rates), receiverMbpsMax=max(rates))
        for name in ("jitterMs", "lossPercent", "retransmissions", "iperfClientCpuPercent", "iperfPeerCpuPercent"):
            values = [m[name] for m in members if m[name] is not None]
            row[name + "Median"] = median(values) if len(values) == len(members) else None
            if name == "lossPercent":
                row["lossPercentMax"] = max(values, default=None)
        if row["load"] == "udp":
            row["offeredPacketsPerSecond"] = row["offeredMbps"] * 1_000_000 / (row["udpPayloadBytes"] * 8)
            row["udpReceiverSequenceSpanTotal"] = sum(member["packets"] for member in members)
            row["udpReceiverGapPacketsTotal"] = sum(member["lostPackets"] for member in members)
            row["udpReceiverGapPercent"] = 100 * row["udpReceiverGapPacketsTotal"] / row["udpReceiverSequenceSpanTotal"]
            for field, column in (("senderPackets", "udpSenderPacketsTotal"),
                                  ("receivedPayloadDatagrams", "udpPayloadDatagramsReceivedTotal")):
                counts = [member[field] for member in members]
                row[column] = sum(counts) if all(count is not None for count in counts) else None
        row["resourceWindows"] = [cell_resources(resources, member) for member in members]
        if observed_events is not None:
            row["engineEventWindows"] = [event_counts(observed_events, member) for member in members]
        if row["load"] == "endurance":
            row["sustained"] = members[0]["sustained"]
        measurements.append((tool, key, row))
    endpoint = (manifest["source"], manifest["peer"], manifest["port"], manifest["route"]["mtu"])
    return summary, measurements, endpoint


def aggregate(roots):
    runs = []
    groups = defaultdict(dict)
    seen = set()
    endpoint_pairs = {}
    stages_by_scenario = defaultdict(set)
    for root in roots:
        summary, rows, endpoint = load(root)
        scenario, stage = summary["scenario"], summary["stage"]
        stages_by_scenario[scenario].add(stage)
        if "Loopback" in stages_by_scenario[scenario] and len(stages_by_scenario[scenario]) > 1:
            raise ValueError(f"{scenario}: loopback mixed with VPN comparison data")
        if stage in ("Before", "After"):
            candidate_key = (summary["engine"], endpoint)
            if endpoint_pairs.setdefault(scenario, candidate_key) != candidate_key:
                raise ValueError(f"{scenario}: Kermaria protocol, endpoint, port or MTU changed")
        identity = scenario, stage
        if identity in seen:
            raise ValueError(f"{identity}: duplicate run")
        seen.add(identity)
        runs.append(summary)
        for tool, key, row in rows:
            groups[scenario, tool, key, row["passes"], summary["requestServerOutput"]][stage] = row
    matrix = []
    for (scenario, tool, key, passes, request_server_output), stages in groups.items():
        group = {"scenario": scenario, "iperfVersion": tool[0], "iperfSha256": tool[1], "cygwinSha256": tool[2],
                 **dict(zip(KEYS, key)), "passes": passes, "requestServerOutput": request_server_output, "stages": stages}
        group["missingStages"] = [] if "Loopback" in stages else [stage for stage in STAGES if stage not in stages]
        candidate = stages.get("After")
        if candidate:
            group["candidateThroughputRatios"] = {
                stage: candidate["receiverMbpsMedian"] / row["receiverMbpsMedian"]
                for stage, row in stages.items() if stage != "After" and row["receiverMbpsMedian"] > 0
            }
        reference = stages.get("SoftEther")
        if candidate and reference and reference["receiverMbpsMedian"] > 0:
            floor = reference["receiverMbpsMedian"]
            group["softEtherReference"] = {
                "receiverMbpsMedian": floor,
                "candidateAtLeastReference": candidate["receiverMbpsMedian"] >= floor,
            }
            if group["load"] == "udp":
                for metric in ("lossPercentMedian", "jitterMsMedian"):
                    group["softEtherReference"][metric] = reference[metric]
                    group["softEtherReference"][metric + "AtMostReference"] = candidate[metric] <= reference[metric]
        matrix.append(group)
    return {"schema": 1, "runs": runs, "matrix": matrix}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--csv", type=Path)
    args = parser.parse_args()
    try:
        result = aggregate(args.runs)
        with args.output.open("x", encoding="utf-8") as target:
            json.dump(result, target, indent=2, allow_nan=False)
            target.write("\n")
        if args.csv:
            summaries = {(run["scenario"], run["stage"]): run for run in result["runs"]}
            columns = ("scenario", "stage", "engine", "receipt", "adapterIpv4Mtu", "minMs", "medianMs", "p95Ms",
                       "belowResolution", "dfIpv4PacketBytesEchoed", "iperfVersion", "passes", "requestServerOutput",
                       *KEYS, "receiverMbpsMedian",
                       "receiverMbpsMin", "receiverMbpsMax", "jitterMsMedian", "lossPercentMedian",
                       "lossPercentMax", "offeredPacketsPerSecond", "udpSenderPacketsTotal",
                       "udpReceiverSequenceSpanTotal", "udpReceiverGapPacketsTotal", "udpReceiverGapPercent",
                       "udpPayloadDatagramsReceivedTotal", "retransmissionsMedian", "iperfClientCpuPercentMedian",
                       "iperfPeerCpuPercentMedian", "ratioNative", "ratioSoftEther", "ratioBefore", "missingStages")
            with args.csv.open("x", encoding="utf-8", newline="") as target:
                writer = csv.DictWriter(target, fieldnames=columns, extrasaction="ignore")
                writer.writeheader()
                for cell in result["matrix"]:
                    for stage, row in cell["stages"].items():
                        ratios = cell.get("candidateThroughputRatios", {}) if stage == "After" else {}
                        summary = summaries[cell["scenario"], stage]
                        writer.writerow({**row, **summary, **(summary["icmp"] or {}),
                                         "ratioNative": ratios.get("Native"), "ratioSoftEther": ratios.get("SoftEther"),
                                         "ratioBefore": ratios.get("Before"), "missingStages": ",".join(cell["missingStages"])})
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        parser.exit(1, f"Comparison failed: {error}\n")


if __name__ == "__main__":
    main()
