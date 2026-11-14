"""Offline verification of measured certificate migration/TLS facts, never VPN admission."""
import hashlib
import json
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
E = ROOT / "docs/evidence/certs90-g0-g8-20261114"
SERVER = "2B8870B077DA114AD0CE7B6832B674085DB35CCA451DF61F400ACAB01DBFAF66"
CLIENT = "9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED"
OLD_CLIENT = "F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0"
CA = "FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319"


def read(name):
    return json.loads((E / name).read_text(encoding="utf-8-sig"))


def check(value, reason):
    if not value:
        raise AssertionError(reason)


ca_bytes = (E / "public-trust/ca.cer").read_bytes()
check(hashlib.sha256(ca_bytes).hexdigest().upper() == CA, "independent pinned CA")
ca = x509.load_der_x509_certificate(ca_bytes)
for role, pin in (("controller", SERVER), ("client", CLIENT)):
    proof = read(f"certificates/{role}-system-proof.json")
    raw = (E / f"certificates/{role}.cer").read_bytes()
    check(hashlib.sha256(raw).hexdigest().upper() == proof["sha256"] == pin, "new certificate identity")
    cert = x509.load_der_x509_certificate(raw)
    cert.verify_directly_issued_by(ca)
    check(proof["pass"] and proof["taskResult"] == 0 and proof["chainOnline"], "real SYSTEM certificate proof")
    check(proof["localSystemKeyUsable"] and proof["keyExportPolicy"] == "None", "non-exportable key used by SYSTEM")
    check(proof["validityDays"] == 90 and not proof["privateKeyExported"] and not proof["policySigned"], "90 days and no policy signer")
    crl = read(f"crl/{role}-crl-repair.json")
    check(crl["status"]["state"] == "ok" and crl["status"]["chainOnline"], "renewal-safe CRL selection")
    check(crl["beforeSha256"] != crl["afterSha256"] and not crl["caOrTemplatesChanged"], "only LAB CRL consumer repaired")

for row in read("certificates/csr-binding.json"):
    check(row["csrSignatureValid"] and row["samePublicKey"], "current and rollback CSRs match their issued public keys")

rotated = read("migration/enroll-new.json")
check(rotated["binding"]["certificate_sha256"].upper() == CLIENT, "approved managed identity rotated")
check(rotated["binding"]["enrollment"]["generation"] == 2, "monotone binding generation")
check(rotated["desired"] == rotated["applied"] == 10 and not rotated["authorityJournalReset"], "configuration and authority history preserved")
state = read("migration/verify-new-channel.json")
check(state["online"] and state["desired"] == state["applied"] == state["observation"]["appliedRevision"] == 10, "real WSS worker returned online")
check(state["serverPin"].upper() == SERVER and state["serverDnsName"] == "KVP-MCTRL-LAB.lab.home.bzh", "active named server identity")
check(not state["observation"]["sessions"], "no VPN session claimed")
web = read("web/verification.json")
check(not web["errors"] and web["currentRevisionConfirmed"] and not web["uiMock"] and web["localRelayListeners"] == 0, "real rendered current control state, relay closed")
client = read("native/client-final.json")
check(client["channel"]["client_certificate_sha256"].upper() == CLIENT, "active client identity")
check(client["channel"]["server_certificate_sha256"].upper() == SERVER, "active peer pin")
check(client["info"]["result"]["State"] == "Idle" and client["crl"]["state"] == "ok", "real client remains idle and trusted")
check(not any(row["IPAddress"] == "10.254.88.2" for row in client["addresses"]), "no tunnel IPv4 fabricated")
check(not any(row["DestinationPrefix"] == "0.0.0.0/0" for row in client["routes"]), "no default route")
deployed = read("migration/agent-tls-primary.json")
check(deployed["afterAgentDllSha256"] == client["agentHash"], "native installed TLS-primary binary")
check(deployed["profile"]["ClientSha256"] == CLIENT and deployed["profile"]["TransportRemotePort"] == 443, "local data profile explicitly prepared for TLS and new identity")
check(not deployed["policyIssued"] and not deployed["vpnQualified"], "profile configuration never grants VPN access")

management = read("native/management-probes.json")
check(management["runAs"] == "S-1-5-18", "real SYSTEM network probes")
cases = {row["case"].split()[0]: row for row in management["results"]}
for name, status, certificate in (("management", 400, CLIENT), ("management-old-client", 403, OLD_CLIENT)):
    row = cases[name]
    tls = next(event for event in row["events"] if event.get("stage") == "tls_observed")
    http = next(event for event in row["events"] if event.get("stage") == "management_http")
    check(tls["protocol"] == "Tls13" and tls["alpn"] == "http/1.1", "management TLS protocol")
    check(tls["presented"] == SERVER and tls["localCertificate"] == certificate, "actual peer and client certificates")
    check(tls["chainOk"] and tls["pinOk"] and tls["caOk"], "native validation is enforced")
    check(row["exitCode"] == 0 and http["httpStatus"] == status and http["matches"], "new identity admitted, old identity denied by enrollment")
wrong = cases["management-wrong-server-pin"]["events"][-1]
check(wrong["stage"] == "tls" and wrong["callback"] and wrong["chainOk"] and not wrong["pinOk"] and not wrong["tlsDone"], "wrong management server pin fails in TLS")
check(cases["management-no-client"]["exitCode"] == 1, "missing client does not succeed")

start = read("native/server-start.json")
listener = start["listener"]
check(listener["LocalAddress"] == "198.18.10.1" and listener["LocalPort"] == 443 and start["grants"] == 0, "real scoped diagnostic listener")
tls_cases = {row["case"].split()[0]: row for row in read("native/tls443-probes.json")["results"]}
positive = tls_cases["positive"]
tls = next(row for row in positive["events"] if row.get("stage") == "tls_observed")
check(positive["exitCode"] == 0 and tls["protocol"] == "Tls13" and tls["alpn"] == "kermaria/3", "real TCP443 TLS negotiation")
check(tls["chainOk"] and tls["pinOk"] and tls["caOk"] and tls["presented"] == SERVER and tls["localCertificate"] == CLIENT, "real 90-day mTLS identities")
for name in ("old-pin", "bad-alpn", "tls12", "no-client"):
    check(tls_cases[name]["exitCode"] == 1, "negative TLS case: " + name)
stop = read("native/server-stop.json")
errors = [json.loads(line) for line in stop["error"]]
check(any(row.get("reason") == "Unauthorized" for row in errors), "KVP3 admission denied by empty grants")
check(not stop["listeners"] and not stop["ownedFirewallRemaining"], "diagnostic and its firewall rule removed")
capture = read("native/capture-hash.json")
check(hashlib.sha256((E / "native/tls443.pcapng").read_bytes()).hexdigest().upper() == capture["sha256"], "unaltered packet capture")
check(read("native/capture-summary.json")["tcp443Packets"] > 0, "real TCP443 packets captured")

raw_policy = (E / "public-trust/policy.json").read_bytes()
public = (E / "public-trust/policy.pub").read_bytes()
check(public == (ROOT / "lab/evidence/rc1-rust-speed8-20261113/policies/policy.ed25519.pub").read_bytes(), "policy verification key matches retained reference")
Ed25519PublicKey.from_public_bytes(public).verify((E / "public-trust/policy.sig").read_bytes(), raw_policy)
policy = json.loads(raw_policy)
observed_at = datetime.fromisoformat(read("public-trust/collection.json")["collectedAtUtc"]).timestamp()
check(policy["revision"] == 2 and policy["expires_at"] < observed_at and OLD_CLIENT.lower() in policy["revoked_subjects"], "stored data policy remains expired and old identity revoked")
for name in ("base", "delta"):
    crl = x509.load_der_x509_crl((E / f"public-trust/{name}.crl").read_bytes())
    check(crl.is_signature_valid(ca.public_key()), "CRL signature: " + name)
    check(crl.last_update_utc.timestamp() <= observed_at < crl.next_update_utc.timestamp(), "current CRL validity: " + name)

vms = {row["name"]: row for row in read("vm-final-state.json")["machines"]}
for name in ("KVP-NATIVE-WIN-GW-20261110", "KVP-SPEED8-SERVER-20261110"):
    check(vms[name]["state"] == "Off", "unused VM stopped: " + name)
for name in ("KVP-MANAGED-CTRL-LAB", "KVP-SPEED8-CLIENT-20261110"):
    check(vms[name]["state"] == "Running", "TLS VM retained: " + name)
for row in vms.values():
    check(row["switches"] == ["KVP-SPEED8"] and row["checkpointCount"] >= 1, "isolated LAB and checkpoints preserved")
shutdown = read("vm-shutdown.json")["finalRetry"]
check(shutdown["attempt"]["force"] is False and shutdown["attempt"]["returnValue"] == 0 and shutdown["after"]["state"] == "Off", "gateway guest shutdown was graceful")

result = {
    "new90DayCertificatesActive": True,
    "unusedLabVmsStoppedGracefully": True,
    "G0": "PASS_NATIVE_CERTIFICATES_AND_MANAGEMENT_MIGRATION",
    "G1": "PARTIAL: real TLS13/mTLS/ALPN TCP443; diagnostic denies all grants; no admitted VPN",
    "G2": "BLOCKED_EXTERNAL: no current approved signed data policy",
    "G3": "PARTIAL: approved certificate rotation and real WSS revision10; data-plane engine not qualified",
    "G4": "PARTIAL: tests and management restart; native always-on VPN absent",
    "G5": "PASS_LOOPBACK_ONLY: native NDIS frozen",
    "G6": "PARTIAL: CONNECT helper and synthetic TLS test; profile activation/auth proxy/WSS data absent",
    "G7": "NOT_TESTED_NATIVE: distributed quorum/fencing and admitted VPN performance absent",
    "G8": "NOT_TESTED: packaging and separate gateways wait for native dependencies",
    "deltaRevocationPerTls443HandshakeQualified": False,
    "rollbackPreparedButNotExercised": True,
    "vpnNativeE2E": False,
    "overall": "PARTIAL",
}
(E / "verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(result, ensure_ascii=False, indent=2))
