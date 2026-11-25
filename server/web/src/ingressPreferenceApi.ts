import { auditHeaders } from "./auditReason.ts";

export type IngressPreference = { scope: string; allowedBackendIds: string[]; revision: number; preferredBackendId: string | null };

export class IngressPreferenceReadError extends Error {
  constructor(public readonly code: string) { super(code); this.name = "IngressPreferenceReadError"; }
}

export class IngressPreferenceRefreshRequired extends Error {
  readonly requiresFreshGet = true;
  constructor(public readonly kind: "conflict" | "uncertain", public readonly status?: number) {
    super(`ingress_preference_${kind}_fresh_get_required`);
    this.name = "IngressPreferenceRefreshRequired";
  }
}

const route = "/api/v1/engine-setup/ingress/relay/preference";
const keys = ["scope", "allowedBackendIds", "revision", "preferredBackendId"];
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
// .NET char.IsWhiteSpace includes these UTF-16 code points, but not U+FEFF.
const whitespaceOnly = /^[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/;
const id = (v: unknown): v is string => typeof v === "string" && v.length <= 128 && !whitespaceOnly.test(v) && !/[\x00-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(v);
const validKey = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v) && v !== "00000000-0000-0000-0000-000000000000";
const auth = (token: string): Record<string, string> => token ? { Authorization: `Bearer ${token}` } : {};
function validState(v: unknown): v is IngressPreference {
  if (!object(v) || Object.keys(v).length !== keys.length || !keys.every(k => Object.hasOwn(v, k)) ||
      typeof v.scope !== "string" || !/^[0-9a-f]{64}$/.test(v.scope) ||
      !Array.isArray(v.allowedBackendIds) || v.allowedBackendIds.length < 1 || v.allowedBackendIds.length > 32 ||
      !v.allowedBackendIds.every(id) || new Set(v.allowedBackendIds).size !== v.allowedBackendIds.length ||
      typeof v.revision !== "number" || !Number.isSafeInteger(v.revision) || v.revision < 0) return false;
  return v.revision === 0 ? v.preferredBackendId === null : id(v.preferredBackendId) && v.allowedBackendIds.includes(v.preferredBackendId);
}

export async function fetchIngressPreference(token: string, signal?: AbortSignal): Promise<IngressPreference> {
  let response: Response;
  try { response = await fetch(route, { method: "GET", credentials: "same-origin", cache: "no-store", headers: auth(token), signal }); }
  catch { throw new IngressPreferenceReadError("network_error"); }
  if (!response.ok) {
    const fault: unknown = await response.json().catch(() => null);
    const code = response.status !== 401 && response.status !== 403 && object(fault) && typeof fault.error === "string" && /^[a-z_]{1,80}$/.test(fault.error) ? fault.error : `http_${response.status}`;
    throw new IngressPreferenceReadError(code);
  }
  let data: unknown;
  try { data = await response.json(); } catch { throw new IngressPreferenceReadError("invalid_ingress_preference_status"); }
  if (!validState(data)) throw new IngressPreferenceReadError("invalid_ingress_preference_status");
  return data;
}

export async function updateIngressPreference(token: string, reviewed: IngressPreference, target: string,
  key: string, reason: string, signal?: AbortSignal): Promise<IngressPreference> {
  if (!validState(reviewed) || reviewed.revision === Number.MAX_SAFE_INTEGER || !id(target) || !reviewed.allowedBackendIds.includes(target) || !validKey(key))
    throw new Error("invalid_ingress_preference_request");
  if (typeof reason !== "string" || !reason.trim() || reason.length > 1024 || /[\x00-\x1f\x7f-\x9f]/.test(reason))
    throw new Error("ingress_preference_audit_reason_required");
  const { scope, revision } = reviewed;
  const allowedBackendIds = [...reviewed.allowedBackendIds];
  const headers = { ...auth(token), "Content-Type": "application/json", ...auditHeaders(reason) };
  let response: Response;
  try {
    response = await fetch(route, { method: "PUT", credentials: "same-origin", cache: "no-store", signal, headers,
      body: JSON.stringify({ baseRevision: revision, preferredBackendId: target, key, expectedScope: scope }) });
  } catch { throw new IngressPreferenceRefreshRequired("uncertain"); }
  if (!response.ok) throw new IngressPreferenceRefreshRequired(response.status === 409 ? "conflict" : "uncertain", response.status);
  let data: unknown;
  try { data = await response.json(); } catch { throw new IngressPreferenceRefreshRequired("uncertain", response.status); }
  if (!validState(data) || data.scope !== scope || data.revision !== revision + 1 || data.preferredBackendId !== target ||
      data.allowedBackendIds.length !== allowedBackendIds.length || !data.allowedBackendIds.every((id, i) => id === allowedBackendIds[i]))
    throw new IngressPreferenceRefreshRequired("uncertain", response.status);
  return data;
}
