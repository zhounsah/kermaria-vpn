"""Verify captured LAB_ONLY native observations; does not run a VPN or authenticate provenance."""
import argparse
import json
from datetime import datetime
from pathlib import Path


def validate(path: Path) -> dict:
    guests = json.loads(path.read_text(encoding="utf-8-sig"))
    client = next(g for g in guests if g["machine"] == "KVP-SPEED8-CLI")
    gateway = next(g for g in guests if g["machine"] == "KVP-WIN-GW")

    def events(guest, mode):
        outputs = guest["outputs"]
        assert outputs[f"{mode}-exit.txt"] == "0", f"{mode}: nonzero exit"
        assert not outputs[f"{mode}-error.txt"].strip(), f"{mode}: stderr"
        result = [json.loads(s) for s in outputs[f"{mode}-output.txt"].splitlines() if s.strip()]
        assert result and all(e["scope"] == "LAB_ONLY" and e["stage"] != "failed" for e in result)
        return result

    c = events(client, "client")
    g = events(gateway, "listen")
    for guest in (client, gateway):
        assert events(guest, "keygen")[-1]["stage"] == "keygen_complete"
        assert not any(a["IPAddress"] in ("10.254.86.1", "10.254.86.2") for a in guest["addresses"])
        assert not guest["routes"], "native peer route remains"
        assert all(t["state"] != "Running" for t in guest["tasks"])
    assert sum(e["stage"] == "negative_denied" for e in c) == 3
    assert sum(e["stage"] == "revoked" for e in c) == 1
    assert c[-1]["stage"] == "complete" and g[-1]["stage"] == "complete"
    dns = [e for e in c if e["stage"] == "dns_configuration_applied"]
    assert len(dns) == 1 and dns[0]["detail"]["desired"] == ["10.254.86.1"]
    assert "10.254.86.1" in dns[0]["detail"]["observed"]
    assert sum(e["stage"] == "dns_configuration_removed" for e in c) == 1
    starts = [e for e in c if e["stage"] == "connected"]
    ends = [e for e in c if e["stage"] == "disconnected"]
    probes = [e for e in c if e["stage"] == "client_probe"]
    assert len(starts) == len(ends) == len(probes) == 2
    assert len({e["detail"]["session"]["AttemptId"] for e in starts}) == 2
    cycles = []
    for start, end, probe in zip(starts, ends, probes):
        session = start["detail"]["session"]
        observation = session["Observation"]
        assert session["State"] == "Connected" and session["RequestedProtocol"] == "wireguard"
        assert observation["Protocol"] == observation["Transport"] == "wireguard"
        assert observation["Organization"] == "org-lab" and observation["Hub"] == "hub-lab"
        assert observation["LocalAddress"] == "10.254.86.2" and observation["InterfaceIndex"] > 0
        assert observation["InterfaceId"] and observation["LastHandshake"]
        assert observation["TxBytes"] > 0 and observation["RxBytes"] > 0
        assert observation["AuthorizedPrefixes"] == ["10.254.86.1/32"]
        assert observation["AuthorizedDnsServers"] == [], "LAB grant has no DNS authority"
        assert any(r["Prefix"] == "10.254.86.1/32" and r["InterfaceIndex"] == observation["InterfaceIndex"] for r in observation["Routes"])
        assert probe["detail"]["pingSuccess"] == 3
        assert end["detail"]["session"]["Observation"] is None
        first, last = (datetime.fromisoformat(e["timestamp"]) for e in (start, end))
        reverse = [e for e in g if e["stage"] == "gateway_observation" and
                   first <= datetime.fromisoformat(e["timestamp"]) <= last and e["detail"]["pingSuccess"] == 3 and
                   e["detail"]["observation"]["Negotiated"]]
        assert reverse, "no bidirectional traffic in client lifetime"
        cycles.append({"cycle": start["detail"]["cycle"], "attemptId": session["AttemptId"],
                       "clientPings": 3, "reverseTriples": len(reverse), "interface": observation["InterfaceId"]})
    assert ends[1]["detail"]["session"]["DisconnectReason"] == "authorization_denied_or_revoked"
    return {"passed": True, "scope": "LAB_ONLY_WINDOWS_WIREGUARD", "cycles": cycles,
            "negativeAdmissions": 3, "revocation": "signed_local_grant_removed",
            "dns": "ipv4_configuration_applied_and_removed_no_resolution_test",
            "cleanup": "no_native_address_or_peer_route", "managedKerberosScmQualified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = validate(args.evidence)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("PASS: native WireGuard captures consistent; this verifier does not generate connectivity.")
