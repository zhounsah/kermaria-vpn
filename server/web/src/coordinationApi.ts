import type { ConfigurationHaStatus } from "./configurationHaApi";

type RoleState = { clusterId: string; generation: number; localNode: string; peerNode: string; role: 1 | 2; epoch: number; holder: string; phase: 1 | 2 | 3 | 4; transfer: string };
type Role = { state: RoleState | null; localPermit: boolean | null; decision: { action: string; reason: string } };
type Supervision = { source: "zabbix-trigger"; status: "waiting" | "ok" | "problem" | "unavailable" | "stale"; observedAt: string | null; ageMs: number | null; advisoryOnly: true; assessment: "waiting" | "monitoring-unavailable" | "alert-with-fresh-heartbeat" | "alert-without-fresh-heartbeat" | "trigger-ok-with-fresh-heartbeat" | "trigger-ok-without-fresh-heartbeat" };
export type Coordination = { scope: "authority-coordination"; enabled: false; profile: "STRICT" } | {
  scope: "authority-coordination"; enabled: true; profile: "STRICT" | "ADAPTIVE" | "AVAILABILITY_FIRST";
  clusterId: string; generation: number; localNode: string; peerNode: string; preferredNode: string | null;
  autoResumeLocalAuthorities: boolean; acceptAvailabilityTradeoff: boolean; localProofListenerRunning: boolean;
  peer: { status: string; source: string; observedAt: string | null; ageMs: number | null; consecutiveSuccesses: number; consecutiveFailures: number };
  configuration: Role; ingressVip: Role; auditStatus: string;
  supervision?: Supervision | null;
  lastAutomaticResume: { operationId: string; role: 1 | 2; at: string; outcome: string; epoch: number } | null;
};
const obj = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === "object" && !Array.isArray(x);
const id = (x: unknown): x is string => typeof x === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(x);
const integer = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const positive = (x: unknown): x is number => integer(x) && x > 0;
const date = (x: unknown): x is string => typeof x === "string" && x.length <= 40 && Number.isFinite(Date.parse(x));
const uuid = (x: unknown): x is string => typeof x === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
const zero = "00000000-0000-0000-0000-000000000000";
const actions = ["wait", "manual", "retain", "try-reauthorize-local"];
const reasons = ["role-not-configured", "local-role-unverifiable", "local-proof-listener-unavailable", "uninitialized", "pending-fencing", "follower", "preferred-peer-in-ambiguity", "peer-proof-refused-or-elapsed", "role-not-held", "live-local-permit", "automatic-resume-disabled", "first-authenticated-heartbeat-exclusion-proof-still-required", "fresh-peer-reachable-exclusion-proof-still-required"];

function validSupervision(x: unknown): x is Supervision {
  if (!obj(x) || x.source !== "zabbix-trigger" || x.advisoryOnly !== true) return false;
  const assessments: Record<string, string[]> = {
    waiting: ["waiting"], unavailable: ["monitoring-unavailable"], stale: ["monitoring-unavailable"],
    problem: ["alert-with-fresh-heartbeat", "alert-without-fresh-heartbeat"],
    ok: ["trigger-ok-with-fresh-heartbeat", "trigger-ok-without-fresh-heartbeat"],
  };
  if (typeof x.status !== "string" || !Object.hasOwn(assessments, x.status) || !assessments[x.status].includes(x.assessment as string)) return false;
  return x.observedAt === null ? x.ageMs === null : date(x.observedAt) && integer(x.ageMs);
}

function validRole(x: unknown, role: 1 | 2, top: Record<string, unknown>): x is Role {
  if (!obj(x) || !obj(x.decision) || !actions.includes(x.decision.action as string) || !reasons.includes(x.decision.reason as string) || ![true, false, null].includes(x.localPermit as never)) return false;
  if (x.decision.action === "retain" && x.localPermit !== true) return false;
  if (x.state === null) return x.localPermit !== true && (x.localPermit !== null || ["role-not-configured", "local-role-unverifiable"].includes(x.decision.reason as string));
  const s = x.state;
  if (!obj(s) || s.clusterId !== top.clusterId || s.generation !== top.generation || s.localNode !== top.localNode || s.peerNode !== top.peerNode || s.role !== role || !positive(s.epoch) || !uuid(s.transfer) || (s.holder !== s.localNode && s.holder !== s.peerNode)) return false;
  const validPhase = s.phase === 1 ? s.epoch === 1 && s.transfer === zero : s.phase === 2 ? s.holder === s.localNode : s.phase === 3 ? s.holder === s.localNode && s.transfer !== zero : s.phase === 4 && s.holder === s.peerNode && s.transfer !== zero;
  return Boolean(validPhase && x.localPermit !== null && (x.localPermit !== true || top.localProofListenerRunning === true && s.phase === 2 && s.holder === s.localNode));
}
export function parseCoordination(x: unknown): Coordination {
  if (!obj(x) || x.scope !== "authority-coordination") throw new Error("invalid_coordination");
  if (x.enabled === false && x.profile === "STRICT") return { scope: "authority-coordination", enabled: false, profile: "STRICT" };
  if (x.enabled !== true || !["STRICT", "ADAPTIVE", "AVAILABILITY_FIRST"].includes(x.profile as string) || !id(x.clusterId) || !positive(x.generation) || !id(x.localNode) || !id(x.peerNode) || x.localNode.toLowerCase() === x.peerNode.toLowerCase() || !(x.preferredNode === null || x.preferredNode === x.localNode || x.preferredNode === x.peerNode) || (x.profile !== "STRICT" && x.preferredNode === null) || typeof x.autoResumeLocalAuthorities !== "boolean" || (x.profile === "STRICT" && x.autoResumeLocalAuthorities) || x.acceptAvailabilityTradeoff !== (x.profile === "AVAILABILITY_FIRST") || typeof x.localProofListenerRunning !== "boolean") throw new Error("invalid_coordination");
  const p = x.peer;
  if (!obj(p) || !["waiting", "stale", "indeterminate", "suspected", "reachable", "recovering"].includes(p.status as string) || p.source !== "authenticated-role-heartbeat" || !integer(p.consecutiveSuccesses) || p.consecutiveSuccesses > 16 || !integer(p.consecutiveFailures) || p.consecutiveFailures > 16 || (p.consecutiveSuccesses > 0 && p.consecutiveFailures > 0) || !(p.observedAt === null ? p.ageMs === null && p.status === "waiting" && p.consecutiveSuccesses === 0 && p.consecutiveFailures === 0 : date(p.observedAt) && integer(p.ageMs) && p.status !== "waiting")) throw new Error("invalid_coordination");
  if ((["reachable", "recovering"].includes(p.status as string) && p.consecutiveSuccesses === 0) ||
      (["suspected", "indeterminate"].includes(p.status as string) && p.consecutiveFailures === 0) ||
      (p.status === "stale" && p.consecutiveSuccesses === 0 && p.consecutiveFailures === 0))
    throw new Error("invalid_coordination");
  if (x.supervision !== undefined && x.supervision !== null && !validSupervision(x.supervision)) throw new Error("invalid_coordination");
  if (!validRole(x.configuration, 1, x) || !validRole(x.ingressVip, 2, x) || !["waiting", "recorded", "unavailable"].includes(x.auditStatus as string)) throw new Error("invalid_coordination");
  const a = x.lastAutomaticResume;
  if (a !== null && (!obj(a) || !uuid(a.operationId) || a.operationId === zero || (a.role !== 1 && a.role !== 2) || !date(a.at) || !positive(a.epoch) || !["reauthorized", "refused", "cancelled", "deferred-stale-observation", "audit-unavailable", "reauthorized-audit-unavailable", "refused-audit-unavailable", "cancelled-audit-unavailable", "deferred-stale-observation-audit-unavailable"].includes(a.outcome as string))) throw new Error("invalid_coordination");
  return x as Coordination;
}
export function coordinationConflict(value: Coordination, status: ConfigurationHaStatus | null): "" | "scope_mismatch" | "observation_mismatch" {
  if (!value.enabled || !status) return "";
  const s = status.state;
  const role = value.configuration;
  if (!s) return role.state ? "observation_mismatch" : "";
  if (value.clusterId !== s.clusterId || value.generation !== s.generation || value.localNode !== s.localNode || value.peerNode !== s.peerNode)
    return "scope_mismatch";
  if (role.localPermit === null) return "";
  const r = role.state;
  return !r || r.epoch !== s.epoch || r.phase !== s.phase || r.holder !== s.holder ||
    r.transfer !== s.transfer || role.localPermit !== status.localPermit ? "observation_mismatch" : "";
}
export async function fetchCoordination(token: string, signal?: AbortSignal): Promise<Coordination> {
  const response = await fetch("/api/v1/ha/coordination", { credentials: "same-origin", cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {}, signal });
  if (!response.ok) throw new Error(`http_${response.status}`);
  return parseCoordination(await response.json());
}
