export type Hub = { id: string; name: string; organization: string; state: string };
export type Audit = { At: string; Actor: string; Action: string; Target: string; Result: string };
type HubList = { organization: string; hubs: Hub[] };
type AuditList = { entries: string[] };
export type EngineSnapshot = { version: 2; mode: "LAB_ONLY"; organization: string; engineState: "available"; hubs: { id: string; ports: { id: number; state: string }[]; counters: { received: string; receivedBytes: string; forwarded: string; forwardedBytes: string; dropped: string; rateLimited: string; macFlaps: string } }[]; sessions: { hubId: string; portId: number; state: string }[] };
export type Capabilities = { mode: "LAB_ONLY"; organization: string; role: "admin" | "auditor"; permissions: string[]; engineReadConfigured: boolean; engineControlConfigured: boolean };
export function canUse(capabilities: Capabilities | undefined, permission: string, engineControl = false): boolean {
  return !!capabilities && capabilities.permissions.includes(permission) && (!engineControl || capabilities.engineControlConfigured);
}
export async function loadDashboard(token: string): Promise<{ organization: string; hubs: Hub[]; audit: Audit[]; engine: EngineSnapshot | null; capabilities: Capabilities }> {
  const headers = { Authorization: "Bearer " + token };
  const responses = await Promise.all(["/api/v1/health", "/api/v1/hubs", "/api/v1/audit", "/api/v1/capabilities"].map(url => fetch(url, { headers, cache: "no-store" })));
  if (responses.some(r => !r.ok)) throw new Error(responses.some(r => r.status === 401) ? "unauthorized" : "unavailable");
  const [health, hubs, audit, capabilities] = await Promise.all(responses.map(r => r.json())) as [{ mode: string; engineState: string }, HubList, AuditList, Capabilities];
  if (!capabilities || capabilities.mode !== "LAB_ONLY" || capabilities.organization !== hubs.organization || !["admin", "auditor"].includes(capabilities.role) || !Array.isArray(capabilities.permissions) || !capabilities.permissions.every(p => typeof p === "string") || typeof capabilities.engineReadConfigured !== "boolean" || typeof capabilities.engineControlConfigured !== "boolean") throw new Error("unexpected");
  if (health.mode !== "LAB_ONLY" || !["available", "unavailable"].includes(health.engineState)) throw new Error("unexpected");
  let engine: EngineSnapshot | null = null;
  if (health.engineState === "available") {
    const response = await fetch("/api/v1/engine/status", { headers, cache: "no-store" });
    if (response.ok) {
      const value = await response.json() as EngineSnapshot;
      if (value.version !== 2 || value.mode !== "LAB_ONLY" || value.engineState !== "available" || value.organization !== hubs.organization || !Array.isArray(value.hubs) || !Array.isArray(value.sessions)) throw new Error("unexpected");
      const validCounter = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v) && BigInt(v) <= 18446744073709551615n;
      if (!value.hubs.every(h => h && h.counters && Object.values(h.counters).length === 7 && [h.counters.received, h.counters.receivedBytes, h.counters.forwarded, h.counters.forwardedBytes, h.counters.dropped, h.counters.rateLimited, h.counters.macFlaps].every(validCounter))) throw new Error("unexpected");
      engine = value;
    } else if (response.status !== 503) throw new Error("unavailable");
  }
  return { organization: hubs.organization, hubs: hubs.hubs, audit: audit.entries.map(entry => JSON.parse(entry) as Audit).reverse(), engine, capabilities };
}
export async function createHub(token: string, id: string, name: string, reason: string): Promise<void> {
  const response = await fetch("/api/v1/hubs", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID(), "X-Action-Reason": reason }, body: JSON.stringify({ id, name }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
}

export async function createEngineHub(token: string, id: string, name: string, reason: string, key: string): Promise<void> {
  const response = await fetch("/api/v1/engine/hubs", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify({ id, name }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; id?: string; result?: string};
  if (result.mode !== "LAB_ONLY" || result.id !== id || !["created", "replayed"].includes(result.result ?? "")) throw new Error("unexpected");
}

export async function deleteEngineHub(token: string, id: string, reason: string, key: string): Promise<void> {
  const response = await fetch("/api/v1/engine/hubs/delete", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify({ id, name: id }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; id?: string; result?: string};
  if (result.mode !== "LAB_ONLY" || result.id !== id || !["deleted", "replayed"].includes(result.result ?? "")) throw new Error("unexpected");
}

export type SessionTarget = { hubId: string; portId: number; generation: string };
export async function sessionTargets(token: string, organization: string): Promise<SessionTarget[]> {
  const response = await fetch("/api/v1/engine/session-targets", { headers: { Authorization: "Bearer " + token }, cache: "no-store" });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : "unavailable");
  const result = await response.json() as {mode?: string; organization?: string; sessions?: SessionTarget[]};
  if (result.mode !== "LAB_ONLY" || result.organization !== organization || !Array.isArray(result.sessions) || result.sessions.some(s => !s || !/^[A-Za-z0-9_-]{1,64}$/.test(s.hubId) || !Number.isInteger(s.portId) || s.portId <= 0 || s.portId > 4294967295 || !/^[0-9a-f]{32}$/.test(s.generation))) throw new Error("unexpected");
  return result.sessions;
}
export async function disconnectSession(token: string, target: SessionTarget, reason: string, key: string): Promise<void> {
  const response = await fetch("/api/v1/engine/sessions/disconnect", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify(target) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; id?: string; result?: string};
  if (result.mode !== "LAB_ONLY" || result.id !== target.hubId || !["disconnected", "replayed"].includes(result.result ?? "")) throw new Error("unexpected");
}
