"""Pure server migration plan validator. This module performs no I/O or SCM action.

Validation is not authorization: callers must independently run ProductionGuard
against the actual machine, package and receipt immediately before any action.
There is deliberately no execution entry point until clone bootstrap, durable
recovery, SCM ownership and package trust are designed and qualified.
"""
from dataclasses import dataclass
import re

SUCCESSORS = frozenset({"KermariaVpnServerEngine", "KermariaVpnServerManagement", "KermariaVpnServerCrl"})
LEGACY = frozenset({"KermariaVpnControlApiCandidate", "KermariaVpnControlApiProdStandby",
                    "KermariaVpnCrlCandidate", "KermariaVpnQuicL3Active", "KermariaVpnNativeGateway",
                    "KermariaVpnNativeGatewayCandidate", "KermariaVpnGatewayBeta"})
ROLES = {
    "KermariaVpnControlApiCandidate": "KermariaVpnServerManagement",
    "KermariaVpnControlApiProdStandby": "KermariaVpnServerManagement",
    "KermariaVpnCrlCandidate": "KermariaVpnServerCrl",
    **{name: "KermariaVpnServerEngine" for name in (
        "KermariaVpnQuicL3Active", "KermariaVpnNativeGateway",
        "KermariaVpnNativeGatewayCandidate", "KermariaVpnGatewayBeta")},
}
HEX = re.compile(r"[0-9a-fA-F]{64}\Z")


@dataclass(frozen=True)
class Legacy:
    name: str
    command_sha256: str
    successor: str
    original_state: str  # running or stopped; unknown is not recoverable
    start_mode: str  # SCM configuration recorded by inventory


@dataclass(frozen=True)
class Plan:
    target: str
    version: str
    package_sha256: str
    receipt_sha256: str
    legacy: tuple[Legacy, ...]
    successors_absent: tuple[str, ...]  # exact inventory result, not an ownership claim


@dataclass(frozen=True)
class Step:
    operation: str
    service: str
    condition: str


def _hash(value: str) -> bool:
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def validate_and_plan(plan: Plan) -> tuple[Step, ...]:
    """Return a declarative ordering, not permission, verified inventory or a script.

    Existing successor instances are refused: their ownership and previous SCM
    configuration cannot yet be recovered by this contract. Legacy instances are
    stopped only after new services exist, and are never deleted here.
    """
    if not isinstance(plan, Plan) or not isinstance(plan.target, str) or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", plan.target):
        raise ValueError("explicit target required")
    if not isinstance(plan.version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", plan.version):
        raise ValueError("version invalid")
    if not _hash(plan.package_sha256) or not _hash(plan.receipt_sha256):
        raise ValueError("package and receipt digests required")
    if not isinstance(plan.legacy, tuple) or not plan.legacy or not isinstance(plan.successors_absent, tuple):
        raise ValueError("exact nonempty inventory required")
    if any(not isinstance(row, Legacy) for row in plan.legacy):
        raise ValueError("invalid inventory")
    names = [row.name for row in plan.legacy]
    if any(name not in LEGACY for name in names) or len({name.casefold() for name in names}) != len(names):
        raise ValueError("unknown or duplicate legacy service")
    for row in plan.legacy:
        if not _hash(row.command_sha256) or row.successor != ROLES[row.name] or row.original_state not in {"running", "stopped"} or row.start_mode not in {"automatic", "manual", "disabled"}:
            raise ValueError("incomplete inventory, mapping or recovery state")
        if row.original_state == "running" and row.start_mode == "disabled":
            raise ValueError("inconsistent SCM state")
    required = {row.successor for row in plan.legacy}
    if len(set(plan.successors_absent)) != len(plan.successors_absent) or set(plan.successors_absent) != required:
        raise ValueError("successor absence must be inventoried exactly")
    result = [Step("verify_guard", "", "actual receipt, machine, package and evidence")]
    for name in sorted(required):
        result.append(Step("create_manual", name, "verified absence; trusted package and protected config"))
    for row in plan.legacy:
        if row.original_state == "running":
            result.append(Step("stop_legacy", row.name, "guard and exact inventory rechecked; dependencies verified"))
    for name in sorted(required):
        result.append(Step("start_successor", name, "only after relevant legacy stopped and guard rechecked"))
    result.append(Step("verify_health", "", "native application and traffic proof; not SCM running alone"))
    return tuple(result)


def rollback_plan(plan: Plan) -> tuple[Step, ...]:
    """Describe rollback of newly created services only, preserving all data.

    This is a target ordering, not crash recovery or authorization. Restart of
    old services requires a separately verified current compatible policy and
    anti-replay state; no old data, journal, key or configuration is restored.
    """
    validate_and_plan(plan)
    steps = [Step("verify_guard", "", "guard and ownership rechecked; otherwise stop for operator")]
    for name in sorted(set(plan.successors_absent), reverse=True):
        steps.append(Step("stop_new", name, "confirmed created by this transaction"))
        steps.append(Step("delete_new", name, "confirmed created by this transaction and stopped"))
    for row in reversed(plan.legacy):
        if row.original_state == "running":
            steps.append(Step("restart_legacy", row.name, "original command and SCM config unchanged; current state compatible; no journal restore"))
    return tuple(steps)
