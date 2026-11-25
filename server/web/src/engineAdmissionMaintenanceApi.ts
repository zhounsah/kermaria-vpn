import { auditHeaders } from "./auditReason.ts";

export type EngineAdmissionMaintenance = {
  version: 1; mode: "COMMERCIAL"; organization: string; scope: string;
  revision: number; admission: "open" | "draining"; activeSessions: number; pendingSessions: number;
};

// A failed PUT may have been applied, including when its response cannot be verified.
export class EngineAdmissionMaintenanceRefreshRequired extends Error {
  readonly requiresFreshGet = true;
  constructor(public readonly kind: "conflict" | "uncertain", public readonly status?: number) {
    super(`engine_admission_maintenance_${kind}_fresh_get_required`);
    this.name = "EngineAdmissionMaintenanceRefreshRequired";
  }
}

const route = "/api/v1/engine-setup/admission-maintenance";
const keys = ["version", "mode", "organization", "scope", "revision", "admission", "activeSessions", "pendingSessions"];
const object = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === "object" && !Array.isArray(x);
const uint = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const validState = (x: unknown): x is EngineAdmissionMaintenance => object(x) &&
  Object.keys(x).length === keys.length && keys.every(k => Object.hasOwn(x, k)) &&
  x.version === 1 && x.mode === "COMMERCIAL" && typeof x.organization === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(x.organization) &&
  typeof x.scope === "string" && /^[0-9a-f]{64}$/.test(x.scope) && uint(x.revision) &&
  (x.admission === "open" || x.admission === "draining") && uint(x.activeSessions) && uint(x.pendingSessions);
const validKey = (x: unknown): x is string => typeof x === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(x) && x !== "00000000-0000-0000-0000-000000000000";
const auth = (token: string): Record<string, string> => token ? { Authorization: `Bearer ${token}` } : {};

export async function fetchEngineAdmissionMaintenance(token: string, signal?: AbortSignal): Promise<EngineAdmissionMaintenance> {
  const response = await fetch(route, { credentials: "same-origin", cache: "no-store", headers: auth(token), signal });
  if (!response.ok) throw new Error(`http_${response.status}`);
  const data: unknown = await response.json();
  if (!validState(data)) throw new Error("invalid_engine_admission_maintenance_status");
  return data;
}

export async function updateEngineAdmissionMaintenance(token: string, reviewed: EngineAdmissionMaintenance,
  admission: "open" | "draining", key: string, reason: string, signal?: AbortSignal): Promise<EngineAdmissionMaintenance> {
  if (!validState(reviewed) || reviewed.revision === Number.MAX_SAFE_INTEGER ||
      (admission !== "open" && admission !== "draining") || admission === reviewed.admission || !validKey(key))
    throw new Error("invalid_engine_admission_maintenance_request");
  if (typeof reason !== "string" || !reason.trim() || reason.length > 1024 || /[\x00-\x1f\x7f-\x9f]/.test(reason))
    throw new Error("engine_admission_maintenance_audit_reason_required");
  // Snapshot the reviewed values before awaiting; callers may mutate their object.
  const { organization, scope, revision } = reviewed;
  const headers = { ...auth(token), "Content-Type": "application/json", ...auditHeaders(reason) };
  let response: Response;
  try {
    response = await fetch(route, { method: "PUT", credentials: "same-origin", cache: "no-store", signal, headers,
      body: JSON.stringify({ baseRevision: revision, admission, key, expectedScope: scope }) });
  } catch {
    throw new EngineAdmissionMaintenanceRefreshRequired("uncertain");
  }
  if (!response.ok) throw new EngineAdmissionMaintenanceRefreshRequired(response.status === 409 ? "conflict" : "uncertain", response.status);
  let data: unknown;
  try { data = await response.json(); } catch { throw new EngineAdmissionMaintenanceRefreshRequired("uncertain", response.status); }
  if (!validState(data) || data.organization !== organization || data.scope !== scope || data.revision !== revision + 1 || data.admission !== admission)
    throw new EngineAdmissionMaintenanceRefreshRequired("uncertain", response.status);
  return data;
}
