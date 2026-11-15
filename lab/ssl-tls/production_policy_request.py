"""Public renewal intake only: no signing, authority journal, publication or VPN admission.

An expired authentic policy is evidence for review, never a live permission.
The historical refused reinstatement signer is deliberately not invoked/imported.
"""
import argparse
import copy
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
TRUST = ROOT / "docs/evidence/certs90-g0-g8-20261114/public-trust"
AUTHORITY_SHA256 = "20d68a6cf372cc6295d8f5a8fb687a8b9cc611603062861510add19c9c1eb149"
BASE_SHA256 = "79ff4e4b0895afc9f334487b47062898340b6f2a9d5220ad77c542c64a3e5444"


class ReviewError(ValueError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ReviewError("DUPLICATE_PUBLIC_FIELD")
        result[name] = value
    return result


def signed_public_document(raw, signature, public):
    if len(public) != 32 or digest(public) != AUTHORITY_SHA256:
        raise ReviewError("AUTHORITY_KEY_MISMATCH")
    if not 0 < len(raw) <= 1048576 or len(signature) != 64:
        raise ReviewError("PUBLIC_ARTIFACT_SIZE_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, raw)
    except InvalidSignature as error:
        raise ReviewError("DATA_POLICY_SIGNATURE_INVALID") from error
    try:
        document = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ReviewError("PUBLIC_JSON_INVALID") from error
    if not isinstance(document, dict):
        raise ReviewError("PUBLIC_POLICY_NOT_OBJECT")
    return document


def public_base(raw, signature, public):
    base = signed_public_document(raw, signature, public)
    if digest(raw) != BASE_SHA256 or base.get("revision") != 2 or base.get("lab_only") is not True:
        raise ReviewError("HISTORICAL_BASE_MISMATCH")
    return base


def prepare_request(raw, signature, public, now=None):
    now = now or datetime.now(timezone.utc)
    base = public_base(raw, signature, public)
    return {
        "schema": "kermaria-production-renewal-review-request-v1",
        "createdAtUtc": now.isoformat(),
        "status": "DRAFT_UNROUTED_MISSING_AUTHORITY_AND_TARGET_EVIDENCE",
        "isAuthorization": False, "isPolicy": False, "submitted": False,
        "target": {"server": "KERMARIA-SRV-25.home.bzh", "client": "RDC-07", "tlsDataTcpPort": 9443,
                   "transport": "TLS1.3_mTLS_KVP3", "managementPortMustDiffer": True},
        "authority": {"publicKeySha256": digest(public), "historicalEntrypoint": "kvp-port-change-approve-lab",
                      "historicalRefusedRecovery": "feat/rc1-signed-recovery-20261113:kvp-lab-expired-reinstate",
                      "authorizedRecipient": None, "approval": "NOT_OBTAINED", "refusalStillApplies": True,
                      "signerInvoked": False, "privateJournalOpened": False},
        "baseEvidence": {"revision": base["revision"], "sha256": digest(raw), "signatureVerified": True,
                         "expiredNow": now.timestamp() >= base["expires_at"], "labOnly": True,
                         "organization": base["organization_id"], "isCurrentPermission": False},
        "requestedRevision": 3,
        "revisionCondition": "Only if the legitimate authority confirms3 remains next; preserve its real journal and independent checkpoint",
        "decisionRequested": "REVIEW_RENEWAL_AND_PRODUCTION_SCOPE_WITHOUT_REINSTATING_REVOKED_IDENTITIES",
        "revokedSubjectsToPreserve": sorted(base["revoked_subjects"]),
        "existingAclSha256": digest(json.dumps(base["rules"], sort_keys=True, separators=(",", ":")).encode()),
        "serverMachinePublicCertificateSha256": None,
        "clientMachinePublicCertificateSha256": None,
        "approvedTyped9443ProfileSha256": None,
        "missingPrerequisites": ["exact authorized authority recipient and resolution of historical refusal",
                                 "current public authority checkpoint and authorized production scope transition",
                                 "public X509 identity evidence for actual SRV25/RDC07, not LAB VMs",
                                 "exact current profile9443 and organization/hub/bindings/ACL approval",
                                 "new exact signed policy bytes and provenance from legitimate authority"],
        "approvalQuestion": "Will the legitimate authority approve a fresh bounded monotone production data policy for the actual SRV25/RDC07 identities over TLS TCP9443, preserving all previous revocations and anti-replay history?",
        "dataAdmission": "BLOCKED_EXTERNAL", "publicationPerformed": False,
    }


def attach_reported_machine_facts(draft, facts, reference):
    """Attach public metadata, never turn NoCheck/HasPrivateKey into native proof."""
    if (facts.get("schema") != "kermaria-public-machine-observations-v1"
            or facts.get("source") != "USER_SUPPLIED_LIVE_READ_ONLY_FACTS"
            or facts.get("scope") != "PUBLIC_METADATA_ONLY_NOT_APPROVAL"
            or facts.get("newMachineAccessByCodex") is not False):
        raise ReviewError("PUBLIC_OBSERVATION_SCOPE_REQUIRED")
    machines = facts["machines"]
    for role, name, eku in (("server", "KERMARIA-SRV-25.home.bzh", "1.3.6.1.5.5.7.3.1"),
                            ("client", "RDC-07", "1.3.6.1.5.5.7.3.2")):
        machine = machines[role]
        certificate = machine["certificate"]
        if (machine["name"] != name or certificate["store"] != "LocalMachine/My"
                or certificate["issuerType"] != "ADCS" or certificate["curve"] != "P-256"
                or certificate["eku"] != eku or certificate["chainRevocationMode"] != "NoCheck"
                or not re.fullmatch(r"[A-Fa-f0-9]{40}", certificate["thumbprintSha1"])
                or not re.fullmatch(r"[A-Fa-f0-9]{64}", certificate["derSha256"])
                or any(certificate[field] != "OPEN" for field in ("revocationStatus", "serviceKeyAcl", "localSystemKeyUse", "nativeMtls"))):
            raise ReviewError("PUBLIC_MACHINE_CERTIFICATE_METADATA_INVALID")
        datetime.strptime(certificate["notAfterDate"], "%Y-%m-%d")
    ps = machines["server"]["powerShell"]
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", ps["version"]):
        raise ReviewError("POWERSHELL_PUBLIC_VERSION_INVALID")
    version = tuple(int(part) for part in ps["version"].split("."))
    if ps["availableReported"] is not True or version < (7, 2) or ps["minimumPrerequisiteMet"] is not True:
        raise ReviewError("POWERSHELL_MINIMUM_NOT_REPORTED_MET")
    server_cleanup = machines["server"]["cleanup"]
    client_cleanup = machines["client"]["cleanup"]
    if (server_cleanup["legacyMsi072State"] != "ABSENT" or server_cleanup["msiexecExitCode"] != 0
            or client_cleanup["oldMsiState"] != "ABSENT" or client_cleanup["remainingKermariaServices"] != 0
            or machines["server"]["tcp9443"]["listenerPresentReported"] is not False
            or machines["server"]["tcp9443"]["newEditionDeployed"] is not False):
        raise ReviewError("PUBLIC_CLEANUP_AND_LISTENER_REPORT_INCONSISTENT")
    result = copy.deepcopy(draft)
    result["status"] = "DRAFT_UNSUBMITTED_PUBLIC_MACHINE_IDENTITIES_RECORDED"
    result["serverMachinePublicCertificateSha256"] = machines["server"]["certificate"]["derSha256"].upper()
    result["clientMachinePublicCertificateSha256"] = machines["client"]["certificate"]["derSha256"].upper()
    result["publicMachineFactsReference"] = copy.deepcopy(reference)
    result["publicMachineObservations"] = copy.deepcopy(facts)
    result["environmentPrerequisites"] = {
        "serverPowerShell": {"status": "MET_USER_REPORTED_LIVE_READ_ONLY", "version": ps["version"], "minimum": "7.2"},
        "tcp9443": {"status": "NO_LISTENER_REPORTED", "reachability": "OPEN", "tlsOrTunnelQualified": False},
        "legacySoftware": {"serverMsi072": "ABSENT_REPORTED_MSIEXEC_EXIT0", "serverLegacyServicesRemoved": server_cleanup["legacyServicesRemoved"],
                           "clientOldMsi": "ABSENT_REPORTED", "clientRemainingKermariaServices": 0,
                           "nativeInstallationOrRollbackQualified": False},
    }
    result["verificationStates"] = {name: "OPEN" for name in (
        "authorityRecipient", "legitimateSignOff", "currentAuthorityCheckpoint", "verified9443Profile",
        "revocationStatus", "serviceKeyAcl", "localSystemKeyUse", "nativeMtls", "nativeTunnelIpTcpUdp",
        "publicDerBytesAndNamePins", "exactCertificateNotAfterUtc")}
    result["policyLifetimeReview"] = {"serverCertificateNotAfterDate": machines["server"]["certificate"]["notAfterDate"],
                                      "clientCertificateNotAfterDate": machines["client"]["certificate"]["notAfterDate"],
                                      "requestedPolicyExpiresAtUtc": None, "mustNotOutliveEitherCertificate": True,
                                      "exactCertificateNotAfterUtcVerified": False}
    result["missingPrerequisites"] = [
        "exact authorized authority recipient and resolution of historical refusal",
        "current independent authority checkpoint and legitimate production sign-off",
        "verified exact9443 profile and approved organization/hub/bindings/ACL",
        "public DER byte/name pin confirmation; current base/delta revocation verification",
        "service-key ACL and successful private-key use under LocalSystem without export",
        "new exact signed policy bytes and provenance from legitimate authority",
        "native TLS/mTLS9443 admitted tunnel with IP/TCP/UDP proof",
    ]
    return result


def review_received_candidate(raw, signature, public, base_raw, base_signature, now=None):
    """Read-only screening of a received authority artifact; never commits a journal.

    A successful screen is explicitly insufficient for installation/admission.
    Native issuer provenance, target bindings, profile and current independent
    authority checkpoint still require verification outside this helper.
    """
    now = now or datetime.now(timezone.utc)
    base = public_base(base_raw, base_signature, public)
    candidate = signed_public_document(raw, signature, public)
    try:
        if not candidate["issued_at"] <= now.timestamp() < candidate["expires_at"]:
            raise ReviewError("DATA_POLICY_EXPIRED_OR_NOT_YET_VALID")
        if candidate["organization_id"] != base["organization_id"]:
            raise ReviewError("ORGANIZATION_TRANSITION_REQUIRES_SEPARATE_AUTHORITY_REVIEW")
        if candidate["version"] != 2 or candidate["lab_only"] is not False:
            raise ReviewError("PRODUCTION_POLICY_SCOPE_REQUIRED")
        if type(candidate["revision"]) is not int or candidate["revision"] <= base["revision"]:
            raise ReviewError("DATA_POLICY_REVISION_REPLAY")
        if not set(base["revoked_subjects"]).issubset(set(candidate["revoked_subjects"])):
            raise ReviewError("HISTORICAL_REVOCATIONS_REMOVED")
    except (KeyError, TypeError) as error:
        raise ReviewError("PUBLIC_POLICY_FIELDS_INVALID") from error
    return {"status": "PUBLIC_SCREEN_ONLY_EXTERNAL_PROVENANCE_AND_JOURNAL_STILL_REQUIRED",
            "signatureVerified": True, "sha256": digest(raw), "revision": candidate["revision"],
            "isAuthorization": False, "admissionVerified": False, "journalOpened": False}


def read_public(path, maximum):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= maximum:
        raise ReviewError("REGULAR_BOUNDED_PUBLIC_FILE_REQUIRED")
    return path.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, help="Fresh public request JSON below project docs/evidence")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--signature", type=Path)
    parser.add_argument("--machine-facts", type=Path, help="Public reported observations JSON below docs/evidence; never approval")
    args = parser.parse_args()
    output = Path(args.out).resolve()
    evidence = (ROOT / "docs/evidence").resolve()
    if evidence not in output.parents or output.suffix != ".json" or not output.parent.is_dir():
        parser.error("Fresh JSON output below an existing project docs/evidence directory required")
    if bool(args.candidate) != bool(args.signature):
        parser.error("Both received public candidate and detached signature required")
    raw = read_public(TRUST / "policy.json", 1048576)
    signature = read_public(TRUST / "policy.sig", 64)
    public = read_public(TRUST / "policy.pub", 32)
    result = prepare_request(raw, signature, public)
    if args.machine_facts:
        facts_path = args.machine_facts.resolve()
        if evidence not in facts_path.parents or facts_path.suffix != ".json":
            parser.error("Public facts JSON below project docs/evidence required")
        facts_bytes = read_public(facts_path, 65536)
        result = attach_reported_machine_facts(result, json.loads(facts_bytes, object_pairs_hook=unique),
                                              {"path": facts_path.relative_to(ROOT).as_posix(), "sha256": digest(facts_bytes)})
    if args.candidate:
        if args.candidate.suffix != ".json" or args.signature.suffix != ".sig":
            parser.error("Public JSON policy and detached .sig only")
        result["receivedArtifactScreen"] = review_received_candidate(
            read_public(args.candidate, 1048576), read_public(args.signature, 64), public, raw, signature)
    with output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, ensure_ascii=False, indent=2)
        stream.write("\n")
    print("Public review request prepared; UNAPPROVED and UNSUBMITTED; data admission BLOCKED_EXTERNAL")


if __name__ == "__main__":
    main()
