import { isDeploymentMode, type DeploymentMode } from "./deploymentMode.ts";
// Lecture seule : une capture récente peut contenir des observations anciennes.
export type ProviderRun = {
  providerId: string; hubId: string; portId: number; generation: string;
  policyRevision: number; policySha256: string; correlationId: string;
  phase: "preparing" | "held" | "stopping" | "stopped" | "quarantine";
  observedAt: number; stopReason: string | null; backendPid: number | null; activation: "unavailable";
};
export type ProviderRuntime = {
  version: 1; mode: DeploymentMode; organization: string; source: "engine";
  scope: "provider_held_lifecycle"; activation: "unavailable"; fallback: false;
  capturedAt: number; runs: ProviderRun[];
};
const id = (v: unknown) => typeof v === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(v);
const hex = (v: unknown, length: number) => typeof v === "string" && new RegExp(`^[0-9a-f]{${length}}$`).test(v);
const positive = (v: unknown, max = Number.MAX_SAFE_INTEGER): v is number => Number.isSafeInteger(v) && (v as number) > 0 && (v as number) <= max;
const fields = (v: unknown, expected: string[]) => !!v && typeof v === "object" && !Array.isArray(v) &&
  Object.keys(v).sort().join(",") === [...expected].sort().join(",");
export function runtimeIsFresh(value: ProviderRuntime, now = Date.now()): boolean {
  const seconds = Math.floor(now / 1000);
  return positive(value.capturedAt) && value.capturedAt <= seconds && seconds - value.capturedAt < 5;
}
export function parseProviderRuntime(value: unknown, organization: string, now = Date.now()): ProviderRuntime {
  const v = value as ProviderRuntime;
  if (!id(organization) || !fields(v, ["version", "mode", "organization", "source", "scope", "activation", "fallback", "capturedAt", "runs"]) ||
      v.version !== 1 || !isDeploymentMode(v.mode) || v.organization !== organization || v.source !== "engine" ||
      v.scope !== "provider_held_lifecycle" || v.activation !== "unavailable" || v.fallback !== false || !runtimeIsFresh(v, now) ||
      !Array.isArray(v.runs) || v.runs.length > 256 || v.runs.some(r =>
        !fields(r, ["providerId", "hubId", "portId", "generation", "policyRevision", "policySha256", "correlationId", "phase", "observedAt", "stopReason", "backendPid", "activation"]) ||
        !id(r.providerId) || !id(r.hubId) || !positive(r.portId, 4294967295) || !hex(r.generation, 32) || r.generation === "0".repeat(32) ||
        !positive(r.policyRevision) || !hex(r.policySha256, 64) || !hex(r.correlationId, 32) || r.activation !== "unavailable" ||
        !positive(r.observedAt) || r.observedAt > v.capturedAt || !["preparing", "held", "stopping", "stopped", "quarantine"].includes(r.phase) ||
        (r.backendPid !== null && !positive(r.backendPid, 4294967295)) ||
        (r.stopReason !== null && !["requested", "lease_expired", "authority_lost", "backend_failed", "cleanup_unconfirmed", "interrupted"].includes(r.stopReason)) ||
        (r.phase === "held" && (r.backendPid === null || r.stopReason !== null)) ||
        (["stopped", "quarantine"].includes(r.phase) && (r.backendPid !== null || r.stopReason === null))) ||
      new Set(v.runs.map(r => r.providerId)).size !== v.runs.length) throw new Error("unexpected");
  return v;
}
export async function readProviderRuntime(organization: string, signal?: AbortSignal): Promise<ProviderRuntime> {
  const response = await fetch("/api/v1/engine/provider-runtime", { cache: "no-store", signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(4000)]) : AbortSignal.timeout(4000) });
  if (!response.ok) throw new Error(response.status === 401 ? "unauthorized" : response.status === 403 ? "forbidden" : response.status === 503 ? "runtime_503" : "unexpected");
  if (!response.headers.get("Cache-Control")?.split(",").some(v => v.trim().toLowerCase() === "no-store")) throw new Error("unexpected");
  const text = await response.text();
  if (new TextEncoder().encode(text).length > 131072) throw new Error("unexpected");
  return parseProviderRuntime(JSON.parse(text), organization);
}
