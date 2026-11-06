"""Compare les relevés natifs enregistrés ; ne se connecte à aucune VM.

Ce vérificateur contrôle la cohérence des preuves, pas leur authenticité.
Les résultats natifs proviennent du banc Windows, jamais de ce programme.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def normalize(value):
    # Les enums CIM désérialisées contiennent parfois value et Value.
    if isinstance(value, dict):
        if set(value) == {"value", "Value"}:
            return value["Value"]
        return {k: normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value


def read(name):
    return normalize(json.loads((ROOT / name).read_text(encoding="utf-8-sig")))


def rows(values):
    return {json.dumps(row, sort_keys=True, ensure_ascii=False) for row in values}


def delta(before, after):
    a, b = rows(before), rows(after)
    return {"Removed": [json.loads(v) for v in sorted(a - b)],
            "Added": [json.loads(v) for v in sorted(b - a)]}


def main():
    positive = read("attempt-05-final-positive.json")
    negative = read("attempt-04-wrong-pin.json")
    result = {"Scope": "RecordedNativeEvidenceConsistencyOnly", "Sides": {}}
    for side, own, index in (("server", "10.253.125.1", 14),
                             ("wpf", "10.253.125.2", 10)):
        before = read(f"baseline-{side}.json")
        after = read(f"final-{side}.json")
        bg, ag = before["Guest"], after["Guest"]
        native = next(v for v in positive["Native"] if v["Side"] == side)
        active_delta = delta(bg["Routes"], native["Routes"])
        expected_prefixes = {"10.253.125.0/30", f"{own}/32", "10.253.125.3/32"}
        additions = active_delta["Added"]
        active_exact = (not active_delta["Removed"]
                        and len(additions) == 3
                        and {v["DestinationPrefix"] for v in additions} == expected_prefixes
                        and all(v["InterfaceIndex"] == index
                                and v["NextHop"] == "0.0.0.0" for v in additions))
        comparisons = {key: delta(bg[key], ag[key]) for key in (
            "Routes", "Addresses", "IpInterfaces", "Adapters", "Services",
            "FirewallProfiles", "FirewallRules", "StoreThumbprints")}
        # Thumbprints are strings, which delta also handles as scalar rows.
        same = all(not d["Added"] and not d["Removed"] for d in comparisons.values())
        expected_id = ("f3449f28-bf6d-44e1-9041-d376dcfae087" if side == "wpf"
                       else "c31f4734-7a60-4851-8925-a4c70175a0e1")
        identities = (before["VmId"] == after["VmId"] == expected_id
                      and before["Topology"] == after["Topology"]
                      and after["SecureBoot"] == "On" and ag["SecureBoot"] is True
                      and bg["Computer"] == ag["Computer"]
                      and bg["Build"] == ag["Build"]
                      and bg["ExeSha256"] == ag["ExeSha256"]
                      and ag["Signature"] == "Valid"
                      and bg["ExecutionPolicy"] == ag["ExecutionPolicy"])
        ping = (native["PingExit"] == 0 and native["PingReplies"] == 3
                and native["PingRequests"] == 3 and native["PingSource"] == own)
        crypto = all(native[k] is True for k in (
            "InitializationCompleted", "Tls13ControlChannel", "Aes256Gcm",
            "TunSubnetConfigured"))
        tun = (native["Addresses"] == [{"InterfaceIndex": index,
                "IPAddress": own, "PrefixLength": 30}]
               and len(native["Tap"]) == 1 and native["Tap"][0]["ifIndex"] == index
               and native["Tap"][0]["Status"] == "Up")
        cleaned = all(v["ProcessStopped"] and v["PrivateKeyRemoved"]
                      and v["OpenVpnProcessCount"] == v["RemainingTaskRules"]
                      == v["RemainingTunnelAddresses"] == 0
                      for run in (positive, negative) for v in run["Teardown"])
        no_process = not ag["OpenVpnProcesses"] and not ag["StandardProfiles"]
        result["Sides"][side] = {
            "IdentityTopologyAndProtectionPreserved": identities,
            "Tls13Aes256GcmTunAndIcmp3of3": crypto and tun and ping,
            "ActiveRouteDelta": active_delta,
            "ActiveRoutesExactlyExpected": active_exact,
            "FinalDeltas": comparisons,
            "BaselineRestored": same and no_process,
            "BothRunsCleaned": cleaned,
            "Passed": identities and crypto and tun and ping and active_exact
                      and same and no_process and cleaned}
    neg = next(v for v in negative["Native"] if v["Side"] == "wpf")
    result["WrongServerPinRejected"] = (
        negative["Assessment"] == "WrongServerPinRejected"
        and neg["PinVerificationFailed"] and not neg["InitializationCompleted"]
        and not neg["Addresses"] and neg["PingReplies"] == 0)
    result["ProductAdmission"] = positive["ProductAdmission"] or negative["ProductAdmission"]
    result["Passed"] = (all(v["Passed"] for v in result["Sides"].values())
                        and result["WrongServerPinRejected"]
                        and not result["ProductAdmission"])
    (ROOT / "verification.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"Passed": result["Passed"], "Sides": {
        k: {key: val for key, val in v.items() if key not in ("ActiveRouteDelta", "FinalDeltas")}
        for k, v in result["Sides"].items()},
        "WrongServerPinRejected": result["WrongServerPinRejected"]}, indent=2))
    return 0 if result["Passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
