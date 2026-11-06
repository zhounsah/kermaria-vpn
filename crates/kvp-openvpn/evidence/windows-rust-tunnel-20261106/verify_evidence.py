"""Contrôle hors ligne des relevés natifs assainis ; ne lance aucun VPN.

La signature Ed25519 authentifie les grants sous l'ancre fixture livrée.
Elle n'atteste pas l'origine des relevés OS ni une autorité Kermaria produit.
"""
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8-sig"))


def clean(record):
    assert record["BaselineRestored"] is True
    assert record["OpenVpnRemaining"] == 0
    assert record["PrivateKeyRemaining"] is False
    assert record["IssuerKeyRemaining"] is False
    assert record["SecureBoot"] is True
    assert record["Before"] == record["After"]


def grants(record):
    admission = record["Admission"]
    anchor = Ed25519PublicKey.from_public_bytes(base64.b64decode(admission["Anchor"], validate=True))
    pair = {}
    for side in ("server", "wpf"):
        item = admission["Records"][side]
        document = base64.b64decode(item["Document"], validate=True)
        anchor.verify(base64.b64decode(item["Signature"], validate=True), document)
        grant = json.loads(document)
        assert grant["scope"] == "KVP_OPENVPN_WINDOWS_TUNNEL_LAB_V1"
        assert grant["organization"] == "LAB_ONLY" and grant["dns"] == []
        assert 0 < grant["expires"] - grant["issued"] <= 90
        assert grant["role"] == (1 if side == "server" else 2)
        preflight = next(p for p in record["Preflight"] if p["Side"] == side)
        assert grant["vm_id"] == preflight["VmId"]
        assert grant["guest"] == preflight["Guest"]["Computer"]
        assert grant["tap_guid"] == preflight["Guest"]["TapGuid"].strip("{}").lower()
        assert abs(preflight["ClockOffsetSeconds"]) <= 5
        pair[side] = grant
    assert pair["server"]["own_cert_sha256"] == pair["wpf"]["peer_cert_sha256"]
    assert pair["wpf"]["own_cert_sha256"] == pair["server"]["peer_cert_sha256"]
    assert pair["server"]["nonce"] != pair["wpf"]["nonce"]
    return pair


def traffic(record):
    for row in record["Native"]:
        own = 1 if row["Side"] == "server" else 2
        assert row["PingSource"] == f"10.253.125.{own}"
        assert row["PingTarget"] == f"10.253.125.{3-own}"
        assert row["PingExit"] == 0 and row["PingReplies"] == 3
        assert row["ControllerExited"] is False
        index = 14 if own == 1 else 10
        assert any(a["IPAddress"] == row["PingSource"] and a["PrefixLength"] == 30 for a in row["Addresses"])
        assert len(row["Routes"]) == 3
        assert {r["DestinationPrefix"] for r in row["Routes"]} == {"10.253.125.0/30", f"10.253.125.{own}/32", "10.253.125.3/32"}
        assert all(r["InterfaceIndex"] == index and r["NextHop"] == "0.0.0.0" for r in row["Routes"])
        assert row["Tap"][0]["ifIndex"] == index and row["Tap"][0]["Status"] == "Up"
        assert len(row["OpenVpn"]) == 1
    for teardown in record["Teardown"]:
        assert {"Tls13", "Aes256Gcm", "Initialization", "TapOpened", "Subnet"} <= set(teardown["RuntimeDiagnostics"])


def main():
    negative = load("native-badsig-01.json")
    for row in negative["Teardown"]:
        clean(row)
        assert row["ExitCode"] == 1
        assert row["Markers"] == ["LAB_ONLY rust_tunnel=failed error=PermissionDenied"]
    for name in ("native-positive-02.json", "native-positive-03.json"):
        record = load(name)
        assert all(row["PingReplies"] == 0 for row in record["Native"])
        for row in record["Teardown"]:
            clean(row)
    third = load("native-positive-03.json")
    fourth = load("native-positive-04.json")
    restored = load("residual-restored-04.json")
    clean(restored)
    assert restored["ExactAddressRemoved"] is True
    baseline = next(row["Before"] for row in third["Teardown"] if row["Side"] == "server")
    expected = next(row["Guest"]["BaselineSha256"] for row in fourth["Preflight"] if row["Side"] == "server")
    assert hashlib.sha256(baseline.encode()).hexdigest().upper() == expected
    assert restored["Before"] == baseline
    assert next(row for row in fourth["Teardown"] if row["Side"] == "server")["CleanupFailed"] is True
    clean(next(row for row in fourth["Teardown"] if row["Side"] == "wpf"))
    fifth = load("native-positive-05.json")
    traffic(fifth)
    for row in fifth["Teardown"]:
        clean(row)
        assert row["ExitCode"] == 1  # Trafic acquis, ancienne commande CRLF encore refusée.
    positive = load("native-positive-06.json")
    assert positive["Failure"] is None and positive["ProductConnected"] is False
    grants(positive)
    traffic(positive)
    for row in positive["Teardown"]:
        clean(row)
        assert row["ExitCode"] == 0
        assert row["ReplayExitCode"] == 1
        assert "LAB_ONLY rust_tunnel=failed error=AlreadyExists" in row["ReplayMarkers"]
    qualification = load("native-expiry-07.json")
    grants(qualification)
    traffic(qualification)
    for row in qualification["Teardown"]:
        clean(row)
        assert row["ExitCode"] == 1
        assert "LAB_ONLY rust_tunnel=failed error=TimedOut" in row["Markers"]
        assert "LAB_ONLY signed_lease_expired=true" not in row["Markers"]
    expiry = load("native-expiry-08.json")
    leases = grants(expiry)
    assert qualification["BinaryHashes"] == expiry["BinaryHashes"]
    assert all(g["expires"] - g["issued"] == 15 for g in leases.values())
    timing = load("expiry-runtime-timing-08.json")
    for row in timing:
        grant = leases[row["Side"]]
        assert -1 <= row["NativeStopEpoch"] - grant["expires"] <= 0
        assert 0 < row["NativeStopEpoch"] - row["StartEpoch"] < 15
        assert row["OpenVpnRemaining"] == 0
    for row in expiry["Teardown"]:
        clean(row)
        assert row["ExitCode"] == 1
        assert "LAB_ONLY rust_tunnel=failed error=TimedOut" in row["Markers"]
    summary = {"NativeWindowsRustTunnel": True, "BidirectionalIcmp": "3/3", "Tls": "1.3", "Cipher": "AES-256-GCM", "ConsumedGrantReplayRefused": True, "SignedShortLeaseNativeStopBoundObserved": True, "ExpiryExplicitRustMarkerObserved": False, "RustCombinedStateAndCryptoMarkerObserved": False, "LongerQualificationStopsAt30Seconds": True, "FinalBaselinesRestored": True, "ProductConnected": False, "NativeSnapshotsIndependentlyAttested": False}
    (ROOT / "verification.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
