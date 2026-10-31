export type Hub = { id: string; name: string; organization: string; state: string };
export type Audit = { At: string; Actor: string; Action: string; Target: string; Result: string };
type HubList = { organization: string; hubs: Hub[] };
type AuditList = { entries: string[] };
export type EngineSnapshot = { version: 1; mode: "LAB_ONLY"; organization: string; engineState: "available"; hubs: { id: string; ports: { id: number; state: string }[] }[]; sessions: { hubId: string; portId: number; state: string }[] };
export async function loadDashboard(token: string): Promise<{ organization: string; hubs: Hub[]; audit: Audit[]; engine: EngineSnapshot | null }> {
  const headers = { Authorization: "Bearer " + token };
  const responses = await Promise.all(["/api/v1/health", "/api/v1/hubs", "/api/v1/audit"].map(url => fetch(url, { headers, cache: "no-store" })));
  if (responses.some(r => !r.ok)) throw new Error(responses.some(r => r.status === 401) ? "unauthorized" : "unavailable");
  const [health, hubs, audit] = await Promise.all(responses.map(r => r.json())) as [{ mode: string; engineState: string }, HubList, AuditList];
  if (health.mode !== "LAB_ONLY" || !["available", "unavailable"].includes(health.engineState)) throw new Error("unexpected");
  let engine: EngineSnapshot | null = null;
  if (health.engineState === "available") {
    const response = await fetch("/api/v1/engine/status", { headers, cache: "no-store" });
    if (response.ok) {
      const value = await response.json() as EngineSnapshot;
      if (value.version !== 1 || value.mode !== "LAB_ONLY" || value.engineState !== "available" || value.organization !== hubs.organization || !Array.isArray(value.hubs) || !Array.isArray(value.sessions)) throw new Error("unexpected");
      engine = value;
    } else if (response.status !== 503) throw new Error("unavailable");
  }
  return { organization: hubs.organization, hubs: hubs.hubs, audit: audit.entries.map(entry => JSON.parse(entry) as Audit).reverse(), engine };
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
