#!/usr/bin/env python3
"""Check a captured final Windows client + isolated gateway test transcript.

Structural validation is not source authentication: retain the signed payload,
binary hashes, scope/identity checks and original command records separately.
"""
import argparse
import json
from pathlib import Path


def validate(client_path, server_path):
    lines = client_path.read_text(encoding="utf-8-sig").splitlines()
    events = [json.loads(line) for line in lines if line.startswith("{")]
    server = json.loads(server_path.read_text(encoding="utf-8-sig"))
    if not any("KVPN_NATIVE_EXIT_0" in line for line in lines) or not events or any(e.get("stage") == "failed" for e in events):
        raise ValueError("Windows trial did not complete successfully")
    if server.get("host_network_unchanged") is not True or "KVPN_NATIVE_EXIT_0" not in server.get("guest_exit_marker", ""):
        raise ValueError("Gateway scope/exit evidence incomplete")
    result = {"scope": "LAB_ONLY_WINDOWS_NATIVE_CLIENT_LINUX_GATEWAY", "protocols": {}}
    for protocol in ["wireguard", "ikev2", "l2tp_ipsec"]:
        for cycle in [1, 2]:
            matching = [e for e in events if e.get("protocol") == protocol and e.get("cycle") == cycle]
            stages = [e["stage"] for e in matching]
            required = ["connected", "probe", "disconnected"] if cycle == 1 else ["connected", "probe", "revoked", "disconnected"]
            if stages != required or any(e.get("actualNative") is not True or e.get("delegation") != "LAB_ONLY" for e in matching):
                raise ValueError(f"Incomplete or ambiguous native lifecycle: {protocol}/{cycle}")
            probes = [e for e in matching if e["stage"] == "probe"]
            reverse = [e for e in server.get("server_to_client", []) if e.get("protocol") == protocol and e.get("cycle") == cycle]
            if len(probes) != 1 or probes[0].get("pingSuccess") != 3 or len(reverse) != 1 or reverse[0].get("icmp_3_of_3") is not True:
                raise ValueError(f"Bidirectional traffic missing: {protocol}/{cycle}")
        result["protocols"][protocol] = {"bidirectional_icmp": "3/3 each way, two cycles", "normal_disconnect": True, "grant_revocation_disconnect": True}
    result["host_network_unchanged"] = True
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--gateway", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = validate(args.client, args.gateway)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
