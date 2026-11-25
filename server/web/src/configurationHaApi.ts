import { auditHeaders } from "./auditReason.ts";

export type ConfigurationHaState = {
  clusterId: string; generation: number; localNode: string; peerNode: string;
  role: 1; epoch: number; holder: string; phase: 1 | 2 | 3 | 4; transfer: string;
};
export type ConfigurationHaStatus = {
  scope: "configuration-history"; peerListenerRunning: boolean; journalInitialized: boolean;
  state: ConfigurationHaState | null; localPermit: boolean; forwardPeerMutations: boolean;
  replicateLocalHubAccounts: boolean; replicationIntervalMs: number | null; localRevision: number | null;
  periodicReplication: { status: "skipped" | "not-applicable" | "applied" | "current" | "refused";
    confirmedAt: string | null; revision: number | null } | null;
};
export type ConfigurationHaOperation = "initialize" | "acquire" | "release" | "finish-release" | "catch-up" | "confirm-replica" | "local-accounts-migration";
export type HaMigrationReview = { clusterId: string; generation: number; epoch: number; holder: string; peer: string;
  plan: { configurationRevision: number; configurationSha256: string; accountRevision: number; accountSha256: string } };
export type ConfigurationHaResult =
  | { operation: "initialize" | "acquire" | "release" | "finish-release"; operationId: string; state: ConfigurationHaState }
  | { operation: "catch-up"; operationId: string; revision: number; sha256: string; applied: boolean }
  | { operation: "confirm-replica"; operationId: string; epoch: number; revision: number; sha256: string; peerHistoryConfirmed: true }
  | { operation: "local-accounts-migration"; operationId: string; configurationRevision: number; accountRevision: number; alreadyCommitted: boolean; archiveRetained: true };

const route = "/api/v1/ha/configuration";
const zero = "00000000-0000-0000-0000-000000000000";
const obj = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === "object" && !Array.isArray(x);
const integer = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const positive = (x: unknown): x is number => integer(x) && x > 0;
const id = (x: unknown): x is string => typeof x === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(x);
const uuid = (x: unknown): x is string => typeof x === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x);
const sha = (x: unknown): x is string => typeof x === "string" && /^[0-9a-f]{64}$/.test(x);
const nullableInteger = (x: unknown): boolean => x === null || integer(x);

function validState(x: unknown): x is ConfigurationHaState {
  if (!obj(x) || !id(x.clusterId) || !positive(x.generation) || !id(x.localNode) || !id(x.peerNode) ||
      x.localNode.toLowerCase() === x.peerNode.toLowerCase() || x.role !== 1 || !positive(x.epoch) ||
      !uuid(x.transfer) || (x.holder !== x.localNode && x.holder !== x.peerNode)) return false;
  switch (x.phase) {
    case 1: return x.epoch === 1 && x.transfer === zero;
    case 2: return x.holder === x.localNode;
    case 3: return x.holder === x.localNode && x.transfer !== zero;
    case 4: return x.holder === x.peerNode && x.transfer !== zero;
    default: return false;
  }
}
function validStatus(x: unknown): x is ConfigurationHaStatus {
  if (!obj(x) || x.scope !== "configuration-history" || typeof x.peerListenerRunning !== "boolean" ||
      typeof x.journalInitialized !== "boolean" || typeof x.localPermit !== "boolean" ||
      typeof x.forwardPeerMutations !== "boolean" || typeof x.replicateLocalHubAccounts !== "boolean" ||
      !(x.replicationIntervalMs === null || positive(x.replicationIntervalMs) && x.replicationIntervalMs >= 250 && x.replicationIntervalMs <= 60000) || !nullableInteger(x.localRevision) ||
      !(x.state === null || validState(x.state)) || x.journalInitialized !== (x.state !== null)) return false;
  if (x.localPermit && (!x.peerListenerRunning || !obj(x.state) || x.state.phase !== 2 || x.state.holder !== x.state.localNode)) return false;
  if (x.periodicReplication === null) return true;
  const p = x.periodicReplication;
  return obj(p) && typeof p.status === "string" && ["skipped", "not-applicable", "applied", "current", "refused"].includes(p.status) &&
    (p.confirmedAt === null || (typeof p.confirmedAt === "string" && p.confirmedAt.length > 0 && Number.isFinite(Date.parse(p.confirmedAt)))) &&
    nullableInteger(p.revision) && ((p.status === "applied" || p.status === "current") ? p.confirmedAt !== null && p.revision !== null : p.confirmedAt === null && p.revision === null);
}
function validReview(x: unknown): x is HaMigrationReview {
  return obj(x) && id(x.clusterId) && positive(x.generation) && positive(x.epoch) && id(x.holder) && id(x.peer) &&
    x.holder.toLowerCase() !== x.peer.toLowerCase() && obj(x.plan) && integer(x.plan.configurationRevision) &&
    sha(x.plan.configurationSha256) && positive(x.plan.accountRevision) && sha(x.plan.accountSha256);
}
function requireStatus(status: unknown): asserts status is ConfigurationHaStatus {
  if (!validStatus(status)) throw new Error("invalid_configuration_ha_status");
}
async function request(token: string, path: string, init: RequestInit = {}): Promise<unknown> {
  const response = await fetch(path, { ...init, credentials: "same-origin", cache: "no-store",
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init.headers } });
  if (!response.ok) {
    const fault: unknown = await response.json().catch(() => null);
    const code = response.status !== 401 && response.status !== 403 && obj(fault) && typeof fault.error === "string" &&
      /^[a-z_]{1,80}$/.test(fault.error) ? fault.error : `http_${response.status}`;
    throw new Error(code);
  }
  return response.json();
}
export async function fetchConfigurationHa(token: string, signal?: AbortSignal): Promise<ConfigurationHaStatus> {
  const data = await request(token, route, { signal }); requireStatus(data); return data;
}
export async function fetchHaMigrationReview(token: string, signal?: AbortSignal): Promise<HaMigrationReview> {
  const data = await request(token, `${route}/local-accounts-migration`, { signal });
  if (!validReview(data)) throw new Error("invalid_ha_migration_review");
  return data;
}
export function configurationHaOperations(status: ConfigurationHaStatus): ConfigurationHaOperation[] {
  requireStatus(status);
  if (!status.peerListenerRunning) return [];
  const s = status.state;
  if (!s) return ["initialize"];
  const operations: ConfigurationHaOperation[] = [];
  if (!status.localPermit && (s.phase === 1 || s.phase === 2 || s.phase === 4)) operations.push("acquire");
  if (status.localPermit) operations.push("release", "confirm-replica");
  if (s.phase === 3 && s.transfer !== zero) operations.push("finish-release");
  if ((s.phase === 1 || s.phase === 4) && s.holder === s.peerNode) operations.push("catch-up");
  if (status.replicateLocalHubAccounts && !status.localPermit && (s.phase === 1 || s.phase === 2) && s.holder === s.localNode) operations.push("local-accounts-migration");
  return operations;
}
export function migrationReviewMatches(status: ConfigurationHaStatus, review: HaMigrationReview): boolean {
  if (!validStatus(status) || !validReview(review) || !configurationHaOperations(status).includes("local-accounts-migration")) return false;
  const s = status.state!;
  // After publication the holder is cold at the next revision. The server
  // checks the original review against the durable import before archiving.
  const revisionMatches = review.plan.configurationRevision === status.localRevision ||
    (s.phase === 2 && review.plan.configurationRevision + 1 === status.localRevision);
  return review.clusterId === s.clusterId && review.generation === s.generation && review.epoch === s.epoch &&
    review.holder === s.localNode && review.peer === s.peerNode &&
    revisionMatches;
}
export async function runConfigurationHaOperation(token: string, operation: ConfigurationHaOperation, status: ConfigurationHaStatus,
  reason: string, review?: HaMigrationReview, signal?: AbortSignal): Promise<ConfigurationHaResult> {
  if (!configurationHaOperations(status).includes(operation)) throw new Error("configuration_ha_operation_unavailable");
  if (typeof reason !== "string" || !reason.trim() || reason.length > 1024 || /[\x00-\x1f\x7f-\x9f]/.test(reason)) throw new Error("configuration_ha_audit_reason_required");
  let body: string | undefined;
  if (operation === "local-accounts-migration") {
    if (!review || !migrationReviewMatches(status, review)) throw new Error("ha_migration_review_mismatch");
    body = JSON.stringify({ clusterId: review.clusterId, generation: review.generation, epoch: review.epoch,
      holder: review.holder, peer: review.peer, plan: { configurationRevision: review.plan.configurationRevision,
        configurationSha256: review.plan.configurationSha256, accountRevision: review.plan.accountRevision, accountSha256: review.plan.accountSha256 } });
  }
  const path = operation === "finish-release" ? `${operation}/${status.state!.transfer}` : operation;
  const data = await request(token, `${route}/${path}`, { method: "POST", signal,
    headers: { ...auditHeaders(reason), ...(body !== undefined ? { "Content-Type": "application/json" } : {}) }, ...(body !== undefined ? { body } : {}) });
  if (!obj(data) || !uuid(data.operationId) || data.operationId === zero) throw new Error("invalid_configuration_ha_response");
  const operationId = data.operationId;
  if (operation === "initialize" || operation === "acquire" || operation === "release" || operation === "finish-release") {
    if (!validState(data.state) || data.state.phase !== (operation === "initialize" ? 1 : operation === "acquire" ? 2 : 4)) throw new Error("invalid_configuration_ha_response");
    const previous = status.state;
    const expectedEpoch = previous && previous.epoch + Number(operation !== "acquire" || previous.holder !== previous.localNode);
    if (previous && (data.state.clusterId !== previous.clusterId || data.state.generation !== previous.generation || data.state.epoch !== expectedEpoch ||
        data.state.localNode !== previous.localNode || data.state.peerNode !== previous.peerNode ||
        (operation === "finish-release" && data.state.transfer !== previous.transfer))) throw new Error("invalid_configuration_ha_response");
    return { operation, operationId, state: data.state };
  }
  if (operation === "catch-up" && integer(data.revision) && sha(data.sha256) && typeof data.applied === "boolean")
    return { operation, operationId, revision: data.revision, sha256: data.sha256, applied: data.applied };
  if (operation === "confirm-replica" && positive(data.epoch) && data.epoch === status.state?.epoch && integer(data.revision) && sha(data.sha256) && data.peerHistoryConfirmed === true)
    return { operation, operationId, epoch: data.epoch, revision: data.revision, sha256: data.sha256, peerHistoryConfirmed: true };
  if (operation === "local-accounts-migration" && review && integer(data.configurationRevision) && data.configurationRevision === review.plan.configurationRevision + 1 &&
      data.accountRevision === review.plan.accountRevision && typeof data.alreadyCommitted === "boolean" && data.archiveRetained === true)
    return { operation, operationId, configurationRevision: data.configurationRevision, accountRevision: data.accountRevision, alreadyCommitted: data.alreadyCommitted, archiveRetained: true };
  throw new Error("invalid_configuration_ha_response");
}
