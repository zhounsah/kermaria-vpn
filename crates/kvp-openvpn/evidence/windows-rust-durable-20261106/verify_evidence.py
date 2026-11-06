"""Vérifie les relevés assainis du banc Windows, sans exécuter de VPN.

Les signatures authentifient les grants fixture, pas les observations OS.
Une assertion échouée interdit une conclusion positive pour ce relevé.
"""
import base64
import json
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent
READY = "LAB_ONLY tls13=true aes256gcm=true backend_state_observed=true product_connected=false"


def verify(name, expiry=False, legacy_filter=False):
    record = json.loads((ROOT / name).read_text(encoding="utf-8-sig"))
    assert record["Failure"] is None
    assert record["ProductConnected"] is False
    assert len(record["SourceRevision"]) == 40
    assert len(record["Preflight"]) == len(record["Teardown"]) == 2
    assert len(record["BinaryHashes"]) == 2
    assert record["CheckpointRestoreTested"] is False
    grants = {}
    anchor = Ed25519PublicKey.from_public_bytes(base64.b64decode(record["Admission"]["Anchor"], validate=True))
    for side, role, checkpoint, index in (
        ("server", 1, "90cdfe00-15ff-4113-8615-d5c66b6ace3b", 14),
        ("wpf", 2, "7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d", 10),
    ):
        item = record["Admission"]["Records"][side]
        document = base64.b64decode(item["Document"], validate=True)
        anchor.verify(base64.b64decode(item["Signature"], validate=True), document)
        grant = json.loads(document)
        grants[side] = grant
        assert grant["organization"] == "LAB_ONLY" and grant["dns"] == []
        assert grant["scope"] == "KVP_OPENVPN_WINDOWS_TUNNEL_LAB_V1"
        assert grant["role"] == role and 0 < grant["expires"] - grant["issued"] <= 90
        pre = next(p for p in record["Preflight"] if p["Side"] == side)
        assert pre["CheckpointId"] == checkpoint and pre["VmId"] == grant["vm_id"]
        assert pre["Guest"]["Computer"] == grant["guest"]
        assert pre["Guest"]["SecureBoot"] is True and abs(pre["ClockOffsetSeconds"]) <= 5
        assert pre["Guest"]["TapGuid"].strip("{}").lower() == grant["tap_guid"]
        samples = [s for s in record["Native"] if s["Side"] == side]
        assert {s["SampleAfterSeconds"] for s in samples} == {20, 45}
        assert len({s["ControllerPid"] for s in samples}) == 1
        assert len({s["OpenVpn"][0]["ProcessId"] for s in samples}) == 1
        for sample in samples:
            assert sample["ControllerRuntimeMilliseconds"] >= sample["SampleAfterSeconds"] * 1000
            epoch = datetime.fromisoformat(sample["Utc"].replace("Z", "+00:00")).timestamp()
            assert grant["issued"] <= epoch < grant["expires"]
            assert sample["ControllerExited"] is False
            assert sample["PingExit"] == 0 and sample["PingReplies"] == 3
            assert sample["PingSource"] == f"10.253.125.{role}"
            assert sample["PingTarget"] == f"10.253.125.{3-role}"
            assert len(sample["OpenVpn"]) == 1
            assert sample["OpenVpn"][0]["ParentProcessId"] == sample["ControllerPid"]
            assert sample["Tap"][0]["Status"] == "Up"
            assert sample["Tap"][0]["ifIndex"] == index
            assert any(a["IPAddress"] == sample["PingSource"] and a["PrefixLength"] == 30 for a in sample["Addresses"])
            assert len(sample["Routes"]) == 3
            assert {r["DestinationPrefix"] for r in sample["Routes"]} == {"10.253.125.0/30", f"10.253.125.{role}/32", "10.253.125.3/32"}
            assert all(r["InterfaceIndex"] == index and r["NextHop"] == "0.0.0.0" for r in sample["Routes"])
        end = next(p for p in record["Teardown"] if p["Side"] == side)
        assert end.get("CleanupFailed", False) is False
        assert end["BaselineRestored"] is True and end["Before"] == end["After"]
        assert end["OpenVpnRemaining"] == 0 and end["SecureBoot"] is True
        assert end["PrivateKeyRemaining"] is False and end["IssuerKeyRemaining"] is False
        if legacy_filter:
            assert READY not in end["Markers"]
            assert any("state_connected=true" in line and "tls13=true" in line and "aes256gcm=true" in line for line in end["Markers"] if line.startswith("LAB_ONLY observation=true "))
        else:
            assert READY in end["Markers"]
        assert "LAB_ONLY stopped=true reaped=true product_connected=false" in end["Markers"]
        assert {"Tls13", "Aes256Gcm", "Initialization", "TapOpened", "Subnet"} <= set(end["RuntimeDiagnostics"])
        if expiry:
            assert end["StopRequestedUtc"] is None
            exit_epoch = datetime.fromisoformat(end["ExitedUtc"].replace("Z", "+00:00")).timestamp()
            assert grant["expires"] <= exit_epoch <= grant["expires"] + 6
            assert end["ExitCode"] == 1
            assert "LAB_ONLY signed_lease_expired=true" in end["Markers"]
            post = next(p for p in record["Expiry"] if p["Side"] == side)
            assert post["ExitedWithoutStop"] is True and post["ExitCode"] == 1
            assert post["PingReplies"] == 0 and post["OpenVpnRemaining"] == 0
            assert post["TunnelAddresses"] == []
        else:
            assert end["StopRequestedUtc"] is not None
            assert end["ExitCode"] == 0
            assert end["ReplayExitCode"] == 1
            assert end["ReplayMarkers"] == ["LAB_ONLY stage=tunnel_grant_verified", "LAB_ONLY rust_tunnel=failed error=AlreadyExists"]
    assert grants["server"]["own_cert_sha256"] == grants["wpf"]["peer_cert_sha256"]
    assert grants["wpf"]["own_cert_sha256"] == grants["server"]["peer_cert_sha256"]
    assert grants["server"]["nonce"] != grants["wpf"]["nonce"]
    return {"file": name, "source": record["SourceRevision"], "binary_hashes": record["BinaryHashes"], "verified": True}


if __name__ == "__main__":
    results = [verify("native-positive-01.json", legacy_filter=True), verify("native-positive-02.json"), verify("native-expiry-01.json", expiry=True)]
    checks = json.loads((ROOT / "checks.json").read_text(encoding="utf-8-sig"))
    hashes = {item["File"]: item["Sha256"] for item in checks["Binaries"]}
    assert all(item["binary_hashes"] == hashes for item in results)
    print(json.dumps({"scope": "LAB_ONLY Windows DEV; records consistency, not independent OS attestation", "results": results}, indent=2))
