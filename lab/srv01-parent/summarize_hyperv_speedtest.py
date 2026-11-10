"""Validate actual Hyper-V execution/topology proofs and paired benchmark records."""
import argparse
import json
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "native-protocols"))
from summarize_speedtest import summarize_events


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def summarize(args):
    before, after = load(args.before), load(args.after)
    expected = {"d65dce9c-1f70-4285-b57d-f2cbeb847b72": "KVP-SPEED8-CLIENT-20261110",
                "f4a2b1ce-d6e3-46c1-9318-7079afdd1765": "KVP-SPEED8-SERVER-20261110"}
    for snapshot in (before, after):
        if (snapshot["host"] != "KERMARIA-SRV-01" or snapshot["hostSmbiosUuid"] != "4c4c4544-004c-4e10-8053-b7c04f563333"
                or {x["id"]: x["name"] for x in snapshot["machines"]} != expected
                or len(snapshot["machines"]) != 2):
            raise ValueError("Hyper-V host/VM identity mismatch")
        for machine in snapshot["machines"]:
            if (machine["logicalProcessors"] != 8 or machine["memoryStartupBytes"] != 4 * 1024**3
                    or machine["dynamicMemory"] is not False or machine["switchType"] != "Private"
                    or machine["switchId"] != "610823e6-33aa-49dd-9772-bb9251439b64"):
                raise ValueError("8 CPU / 4 GiB fixed private lab scope rejected")
    if before["hostL3Sha256"] != after["hostL3Sha256"]:
        raise ValueError("Host L3 observations changed")
    completion = load(args.completion)
    if (completion["exitCode"] != 0 or completion["computer"] != "KVP-SPEED8-CLI"
            or uuid.UUID(completion["machineId"]) != args.client_machine_id):
        raise ValueError("Actual native process success/identity proof missing")
    events = load(args.client)
    if not isinstance(events, list) or not any(e.get("stage") == "complete" for e in events):
        raise ValueError("Native campaign completion missing")
    server = load(args.gateway)
    resources = server["resources"]
    if (uuid.UUID(resources["smbiosUuid"]) != uuid.UUID("ee094c5c-0dd3-49cc-b040-d5a3a8811dea")
            or resources["logicalProcessors"] != 8 or not 3.5 * 1024**3 <= resources["memoryBytes"] <= 4.1 * 1024**3):
        raise ValueError("Linux guest resources/identity rejected")
    final = load(args.final_network)
    if (uuid.UUID(final["machineId"]) != args.client_machine_id or final["computer"] != "KVP-SPEED8-CLI"
            or final["logicalProcessors"] != 8 or not 3.5 * 1024**3 <= final["memoryBytes"] <= 4.1 * 1024**3
            or final["nativeAddresses"] or final["peerRoutes"] or final["activeWireGuardAdapters"]
            or final["nativeProcessCount"] != 0 or final["scheduledTaskResult"] != 0):
        raise ValueError("Native cleanup/resource proof rejected")
    report = summarize_events(events, server)
    report.update(scope="LAB_ONLY_HYPERV_SRV01_8CPU_4GIB_FIXED_PRIVATE_SWITCH", hostL3ObservationsUnchanged=True,
                  clientMachineId=str(args.client_machine_id), serverResources=resources,
                  completion=completion, topologyBefore=before, topologyAfter=after, finalNetwork=final)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("before", "after", "completion", "client", "gateway", "final-network", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--client-machine-id", type=uuid.UUID, required=True)
    args = parser.parse_args()
    result = summarize(args)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    for protocol, row in result["results"].items():
        print(protocol, "upload", round(row["upload"]["medianMbitPerSecond"], 2), "download", round(row["download"]["medianMbitPerSecond"], 2), "Mbit/s")
