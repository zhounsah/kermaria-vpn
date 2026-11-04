"""Correlate two real ICMP Ethernet frames across Windows, agent, relay and PktMon."""
import hashlib
import json
import pathlib
import re
import struct
from datetime import datetime, timezone

BASE = pathlib.Path(__file__).resolve().parent
IP = {"QUAL": bytes((198, 19, 10, 1)), "C2": bytes((198, 19, 10, 2))}
MAC = {"QUAL": bytes.fromhex("C66DDDFE5AFB"), "C2": bytes.fromhex("BAE834219C57")}
CHOSEN = (("C2", "QUAL", 8), ("QUAL", "C2", 20))


def load(name):
    return json.loads((BASE / name).read_text(encoding="utf-8-sig"))


def frames(role):
    raw = (BASE / "captures" / f"ethernet-trial3-{role}.pcapng").read_bytes()
    offset = 0
    result = []
    while offset + 12 <= len(raw):
        block, size = struct.unpack_from("<II", raw, offset)
        if size < 12 or offset + size > len(raw):
            raise ValueError("Invalid pcapng block")
        if block == 6:
            interface, high, low, length, original = struct.unpack_from("<IIIII", raw, offset + 8)
            frame = raw[offset + 28:offset + 28 + length]
            if length != original or len(frame) != length:
                raise ValueError("Truncated packet")
            if len(frame) >= 14 + 20 + 8 and frame[12:14] == b"\x08\x00" and frame[23] == 1:
                header = (frame[14] & 15) * 4
                icmp = frame[14 + header:]
                result.append({"interface": interface, "frame": frame, "sha256": hashlib.sha256(frame).hexdigest().upper(),
                               "src_ip": frame[26:30], "dst_ip": frame[30:34], "src_mac": frame[6:12], "dst_mac": frame[0:6],
                               "icmp_type": icmp[0], "icmp_id": int.from_bytes(icmp[4:6], "big"),
                               "icmp_seq": int.from_bytes(icmp[6:8], "big"), "length": length})
        offset += size
    if offset != len(raw):
        raise ValueError("Trailing pcapng bytes")
    return result


def packet_text(role, source, destination, sequence, component, direction):
    lines = (BASE / "captures" / f"ethernet-trial3-{role}.txt").read_text(encoding="utf-16", errors="replace").splitlines()
    needle = f"{source} > {destination}: ICMP echo request, id 1, seq {sequence},"
    found = []
    for index, line in enumerate(lines):
        if needle not in line or "Déposer" in line or "Drop" in line:
            continue
        preceding = lines[max(0, index - 3):index]
        metadata = next((v for v in preceding if re.search(rf"Direction {direction} .*Composant {component}, Edge 1", v)), None)
        if metadata is not None:
            found.append({"line": index + 1, "packet": line.strip(), "component": component,
                          "direction": direction, "metadata": metadata.strip()})
    if len(found) != 1:
        raise ValueError(f"PktMon {role} {sequence} {direction}: {len(found)} matches")
    return found[0]


def agent_stages(events, digest, stages):
    found = {}
    for row in events:
        entry = json.loads(row["RawJson"])
        result = entry.get("result", "")
        if f"sha256={digest}" not in result:
            continue
        match = re.search(r"frame stage=(\w+) session=([0-9A-F]+) generation=(\d+) epoch=(\d+) admission=(\d+) bytes=(\d+) sha256=([0-9A-F]+)", result)
        if match and match.group(1) in stages:
            if match.group(1) in found:
                raise ValueError("Duplicate agent frame stage")
            found[match.group(1)] = {"record_id": row["RecordId"], "utc": entry["timestamp"], "stage": match.group(1),
                                      "session": match.group(2), "generation": match.group(3), "epoch": int(match.group(4)),
                                      "admission": int(match.group(5)), "bytes": int(match.group(6)), "sha256": digest,
                                      "semantics": "local_stage_completion"}
    if set(found) != set(stages):
        raise ValueError(f"Missing agent stages: {set(stages) - set(found)}")
    return found


def main():
    logs = load("active-sessions-trial3.json")
    clients = {item["Role"]: item for item in logs["Clients"]}
    server = [json.loads(line) for line in logs["Relay"]["ServerStderr"]]
    components = {item["Role"]: (item["Miniport"][0] if isinstance(item["Miniport"], list) else item["Miniport"])
                  for item in load("pktmon-components.json")}
    pings = {item["Role"]: item for item in load("ethernet-pings-trial3.json")}
    captures = {role: frames(role) for role in IP}
    results = []
    for source, target, sequence in CHOSEN:
        candidates = [item for item in captures[source] if item["src_ip"] == IP[source] and item["dst_ip"] == IP[target]
                      and item["src_mac"] == MAC[source] and item["dst_mac"] == MAC[target]
                      and item["icmp_type"] == 8 and item["icmp_seq"] == sequence]
        if len(candidates) != 1:
            raise ValueError(f"Source packet candidates: {source} {sequence} {len(candidates)}")
        packet = candidates[0]
        if len([item for item in captures[target] if item["frame"] == packet["frame"]]) != 1:
            raise ValueError("Exact Ethernet frame missing in destination capture")
        if packet["length"] != 74 or packet["icmp_id"] != 1:
            raise ValueError("Unexpected ICMP frame")
        outgoing = agent_stages(clients[source]["Events"], packet["sha256"], ("tx_pull_local", "quic_write_local"))
        incoming = agent_stages(clients[target]["Events"], packet["sha256"], ("quic_read_local", "rx_push_local"))
        relay = [item for item in server if item.get("sha256") == packet["sha256"]]
        if len(relay) != 2 or {(v["stage"], v["port_id"]) for v in relay} != {
            ("quic_read_local", 1 if source == "QUAL" else 2),
            ("delivery_queued_local", 1 if target == "QUAL" else 2),
        }:
            raise ValueError("Relay per-frame stages missing")
        if components[source]["DriverName"] != "KermariaVpnLabDataTrial.sys" or components[target]["DriverName"] != "KermariaVpnLabDataTrial.sys":
            raise ValueError("PktMon component is not DATA_TRIAL")
        source_capture = packet_text(source, "198.19.10.1" if source == "QUAL" else "198.19.10.2",
                                     "198.19.10.1" if target == "QUAL" else "198.19.10.2", sequence,
                                     components[source]["Id"], "Tx")
        target_capture = packet_text(target, "198.19.10.1" if source == "QUAL" else "198.19.10.2",
                                     "198.19.10.1" if target == "QUAL" else "198.19.10.2", sequence,
                                     components[target]["Id"], "Rx")
        reply = [item for item in captures[target] if item["src_ip"] == IP[target] and item["dst_ip"] == IP[source]
                 and item["icmp_type"] == 0 and item["icmp_seq"] == sequence and item["icmp_id"] == 1]
        if len(reply) != 1 or pings[source]["PingCode"] != 0:
            raise ValueError("Windows RX/echo reply proof missing")
        results.append({"direction": f"{source}->{target}", "icmp_type": "echo_request", "icmp_id": 1,
                        "icmp_seq": sequence, "ethernet_sha256": packet["sha256"], "ethernet_bytes": packet["length"],
                        "src_mac": MAC[source].hex(":").upper(), "dst_mac": MAC[target].hex(":").upper(),
                        "src_ip": "198.19.10.1" if source == "QUAL" else "198.19.10.2",
                        "dst_ip": "198.19.10.1" if target == "QUAL" else "198.19.10.2",
                        "steps": {
                            "Windows_TX": source_capture,
                            "TX_PULL": outgoing["tx_pull_local"],
                            "QUIC_write": outgoing["quic_write_local"],
                            "relay": relay,
                            "peer_QUIC_read": incoming["quic_read_local"],
                            "RX_PUSH": incoming["rx_push_local"],
                            "NDIS_indication_observed": target_capture,
                            "Windows_RX": {"basis": "destination Windows generated matching ICMP echo reply and source ping received it",
                                           "reply_sha256": reply[0]["sha256"], "ping_code": pings[source]["PingCode"],
                                           "ping_output": pings[source]["PingOutput"]},
                        }, "verification": "EIGHT_STAGES_CORRELATED_NATIVE"})
    output = {"observed_utc": datetime.now(timezone.utc).isoformat(), "run": "p10c2-20261104-1351",
              "scope": "LAB_ONLY two Windows DATA_TRIAL miniports on distinct Private vSwitches",
              "qualification_note": "PktMon miniport Rx plus code path supports NDIS indication; no independent call-site ETW probe.",
              "frames": results}
    (BASE / "transport-eight-steps.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"result": "EIGHT_STAGES_CORRELATED_NATIVE", "frames": [(x["direction"], x["icmp_seq"], x["ethernet_sha256"]) for x in results]}))


if __name__ == "__main__":
    main()
