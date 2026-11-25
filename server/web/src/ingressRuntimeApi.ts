import type { IngressPreference } from "./ingressPreferenceApi";

export type IngressRuntimeBackend = { backendId: string; ready: boolean; activeRelays: number; observationAgeMs: number | null };
export type IngressRuntime = { schema: "kermaria-ingress-runtime-v1"; scope: string; configSha256: string; observedAtUtc: string; listenerBound: boolean; selectionReady: boolean; preferredBackendId: string | null; preferenceRevision: number | null; backends: IngressRuntimeBackend[] };
export type PreferenceComparison = "scope-mismatch" | "backends-mismatch" | "not-dynamic" | "matches" | "different";
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const exact = (v: Record<string, unknown>, keys: string[]) => Object.keys(v).length === keys.length && keys.every(k => Object.hasOwn(v, k));
const id = (v: unknown): v is string => typeof v === "string" && v.length <= 128 && !/^[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/.test(v) && !/[\x00-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(v);
const counter = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const digest = (v: unknown) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
// DateTimeOffset JSON uses +00:00; accept UTC Z as well, including up to seven fractional digits.
function utc(v: unknown): v is string {
  if (typeof v !== "string" || v.startsWith("0000") || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|\+00:00)$/.test(v)) return false;
  const milliseconds = Date.parse(v);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString().slice(0, 19) === v.slice(0, 19);
}
export function parseIngressRuntime(v: unknown): IngressRuntime {
  if (!object(v) || !exact(v, ["schema", "scope", "configSha256", "observedAtUtc", "listenerBound", "selectionReady", "preferredBackendId", "preferenceRevision", "backends"]) ||
      v.schema !== "kermaria-ingress-runtime-v1" || !digest(v.scope) || !digest(v.configSha256) || !utc(v.observedAtUtc) ||
      typeof v.listenerBound !== "boolean" || typeof v.selectionReady !== "boolean" || !Array.isArray(v.backends) || v.backends.length < 1 || v.backends.length > 32) throw new Error("invalid_ingress_runtime");
  const ids = new Set<string>(); let total = 0; let anyReady = false;
  for (const b of v.backends) {
    if (!object(b) || !exact(b, ["backendId", "ready", "activeRelays", "observationAgeMs"]) || !id(b.backendId) || ids.has(b.backendId) ||
        typeof b.ready !== "boolean" || !counter(b.activeRelays) || b.activeRelays > 10000 ||
        !(b.observationAgeMs === null || counter(b.observationAgeMs)) || (b.ready && b.observationAgeMs === null)) throw new Error("invalid_ingress_runtime");
    ids.add(b.backendId); total += b.activeRelays; anyReady ||= b.ready;
  }
  if (total > 10000 || !(v.preferredBackendId === null || (id(v.preferredBackendId) && ids.has(v.preferredBackendId))) ||
      !(v.preferenceRevision === null || (counter(v.preferenceRevision) && v.preferenceRevision > 0)) ||
      (v.preferredBackendId === null && v.preferenceRevision !== null) ||
      (v.selectionReady && (!v.listenerBound || v.preferredBackendId === null || !anyReady))) throw new Error("invalid_ingress_runtime");
  return v as IngressRuntime;
}
export function compareIngressPreference(runtime: IngressRuntime, preference: IngressPreference): PreferenceComparison {
  if (runtime.scope !== preference.scope) return "scope-mismatch";
  if (runtime.backends.length !== preference.allowedBackendIds.length || !runtime.backends.every((b, i) => b.backendId === preference.allowedBackendIds[i])) return "backends-mismatch";
  if (runtime.preferenceRevision === null || preference.revision === 0) return "not-dynamic";
  return runtime.preferenceRevision === preference.revision && runtime.preferredBackendId === preference.preferredBackendId ? "matches" : "different";
}
export async function fetchIngressRuntime(token: string, signal?: AbortSignal): Promise<IngressRuntime> {
  const response = await fetch("/api/v1/engine-setup/ingress/relay/runtime", { method: "GET", credentials: "same-origin", cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {}, signal });
  if (!response.ok) throw new Error(`http_${response.status}`);
  if (!response.body) throw new Error("invalid_ingress_runtime");
  const reader = response.body.getReader(); const chunks: Uint8Array[] = []; let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read(); if (done) break;
      size += value.byteLength; if (size > 65536) { await reader.cancel(); throw new Error("invalid_ingress_runtime"); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(size); let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return parseIngressRuntime(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
}
