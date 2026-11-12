"""Cross-check recorded native observations; does not replace a live VPN test."""
import argparse
import hashlib
import json
from pathlib import Path


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def verify(root):
    control = read(root / "final-controller-observation.json")
    assert control["online"] is True
    state = control["snapshot"]
    assert state["scope"]["organizationId"] == "org-lab"
    assert state["scope"]["machineId"] == "KVP-SPEED8-CLI"
    assert state["desired"]["revision"] == state["applied"]["revision"] == 1
    observed = state["lastObservation"]
    assert observed["appliedRevision"] == observed["desiredRevision"] == 1
    assert observed["status"] == "applied"
    card = observed["adapters"][0]
    assert card["windowsInterfaceId"].lower() == "3e9ec6e2-401e-603d-e229-72b74eaf3e7d"
    assert "10.254.88.2/30" in card["addresses"]
    assert any(s["phase"] == "connected" for s in observed["sessions"])
    manifest = read(root / "artifacts.json")
    assert manifest["sourceCommit"].startswith("35542820")
    hashes = {f["artifact"]: f["sha256"].upper() for f in manifest["files"]}
    for role, dll, prefix in (("Client", "Kermaria.Agent.dll", "qualified-client"),
                              ("Controller", "Speed8Peer.dll", "qualified-peer")):
        network = read(root / f"qualified-network-{role}.json")
        assert network["mtu"] == 1500 and network["prefix"] == 30
        loaded = next(h for h in network["hashes"] if h["Path"].endswith(dll))
        assert loaded["Hash"].upper() == hashes[f"{prefix}/{dll}"]
        final = read(root / f"final-state-{role}.json")
        baseline = read(root / f"baseline-{role}.json")
        for old in baseline["ips"]:
            assert any((old["InterfaceAlias"], old["IPAddress"], old["PrefixLength"]) ==
                       (new["InterfaceAlias"], new["IPAddress"], new["PrefixLength"]) for new in final["ips"])
        for old in baseline["dns"]:
            new = next(n for n in final["dns"] if n["InterfaceAlias"] == old["InterfaceAlias"])
            assert new["ServerAddresses"] == old["ServerAddresses"]
        assert not any(r["DestinationPrefix"] == "0.0.0.0/0" for r in final["routes"])
        assert final["crlSync"]["state"] == "ok"
    cleanup = read(root / "qualified-disconnect-cleanup.json")
    assert not cleanup["tunnelAddresses"] and not cleanup["tunnelRoutes"]
    assert cleanup["mtu"] == 65535 and not cleanup["defaultRoutes"]
    restart = read(root / "wss-qualified-restart.json")
    assert restart["pass"] and restart["online"]
    assert restart["clientPidBefore"] == restart["clientPidAfter"]
    outage = read(root / "wss-network-outage.json")
    assert outage["pidBefore"] == outage["pidAfter"] and not outage["ruleRemaining"]
    capture = read(root / "qualified-capture-analysis.json")
    assert capture["outer_scope_valid"]
    assert capture["sha256"] == hashlib.sha256((root / "quic-qualified.pcapng").read_bytes()).hexdigest()
    for role in ("Client", "Controller"):
        wg = read(root / f"wireguard-cleanup-{role}.json")
        assert wg["processRemaining"] == 0 and not wg["ips"] and not wg["routes"]
    return {"recorded_native_evidence_consistent": True, "source_commit": manifest["sourceCommit"],
            "desired_applied_revision": 1, "outer_quic_packets": capture["counts"]["quic_udp_packets"],
            "offline_check_is_not_live_test": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    result = verify(args.evidence)
    (args.evidence / "verification.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))
