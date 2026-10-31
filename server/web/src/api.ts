export type Hub = { id: string; name: string; organization: string; state: string };
export type Audit = { At: string; Actor: string; Action: string; Target: string; Result: string };
type HubList = { organization: string; hubs: Hub[] };
type AuditList = { entries: string[] };
export async function loadDashboard(token: string): Promise<{ organization: string; hubs: Hub[]; audit: Audit[] }> {
  const headers = { Authorization: "Bearer " + token };
  const responses = await Promise.all(["/api/v1/health", "/api/v1/hubs", "/api/v1/audit"].map(url => fetch(url, { headers, cache: "no-store" })));
  if (responses.some(r => !r.ok)) throw new Error(responses.some(r => r.status === 401) ? "unauthorized" : "unavailable");
  const [health, hubs, audit] = await Promise.all(responses.map(r => r.json())) as [{ mode: string; engineState: string }, HubList, AuditList];
  if (health.mode !== "LAB_ONLY" || health.engineState !== "unavailable") throw new Error("unexpected");
  return { organization: hubs.organization, hubs: hubs.hubs, audit: audit.entries.map(entry => JSON.parse(entry) as Audit).reverse() };
}
export async function createHub(token: string, id: string, name: string, reason: string): Promise<void> {
  const response = await fetch("/api/v1/hubs", { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID(), "X-Action-Reason": reason }, body: JSON.stringify({ id, name }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
}
