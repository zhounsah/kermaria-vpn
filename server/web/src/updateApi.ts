import { isDeploymentMode } from "./deploymentMode.ts";
export function isMsiVersion(value: string): boolean {
  if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(value)) return false;
  const [major, minor, build] = value.split(".").map(Number);
  return major <= 255 && minor <= 255 && build <= 65535;
}

export function isUpdateObservation(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const observation = value as { status?: unknown; count?: unknown; lastReceivedAt?: unknown; source?: unknown };
  if (observation.status === "unavailable") return true;
  return observation.status === "available" && observation.source === "machine_reports" &&
    typeof observation.count === "number" && Number.isSafeInteger(observation.count) && observation.count >= 0 &&
    (observation.count === 0 ? observation.lastReceivedAt === null :
      typeof observation.lastReceivedAt === "string" && Number.isFinite(Date.parse(observation.lastReceivedAt)));
}

export type AutomaticPolicy = { enabled: boolean; catalogRevision: number; version: string; clients: string[]; expiresAt: string };
export type AutomaticPolicyState = { kind: "unavailable" | "absent" } | { kind: "recorded"; policy: AutomaticPolicy };

export function readAutomaticPolicy(value: unknown): AutomaticPolicyState {
  if (value === undefined) return { kind: "unavailable" };
  if (value === null) return { kind: "absent" };
  if (typeof value !== "object" || Array.isArray(value)) return { kind: "unavailable" };
  const p = value as Partial<AutomaticPolicy>;
  if (typeof p.enabled !== "boolean" || !Number.isSafeInteger(p.catalogRevision) || typeof p.version !== "string" ||
      !Array.isArray(p.clients) || typeof p.expiresAt !== "string" || !Number.isFinite(Date.parse(p.expiresAt))) return { kind: "unavailable" };
  if (!p.enabled) return p.catalogRevision === 0 && p.version === "" && p.clients.length === 0 && Date.parse(p.expiresAt) === Date.parse("0001-01-01T00:00:00Z")
    ? { kind: "recorded", policy: p as AutomaticPolicy } : { kind: "unavailable" };
  if ((p.catalogRevision ?? 0) <= 0 || !isMsiVersion(p.version) || p.clients.length < 1 || p.clients.length > 1024 ||
      p.clients.some(id => typeof id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(id)) || new Set(p.clients).size !== p.clients.length)
    return { kind: "unavailable" };
  return { kind: "recorded", policy: p as AutomaticPolicy };
}

export class UpdateRequestError extends Error {
  readonly status: number;
  constructor(status: number) { super("refused"); this.status = status; }
}

export type UpdateStatus = { automaticPolicy?: unknown; catalogRevision: number | null; catalogStatus?: string; packages: { version: string; sha256: string; status: "quarantined" | "publication_recorded" | "revoked"; authenticodeApproval: "recorded_historical" | "unavailable"; publication: "recorded_historical" | "unavailable" }[]; rollouts: { rolloutId: string; version: string; status: "planned" | "closed"; targetVerification: string; groupId?: string | null; groupRevision?: number | null }[]; clientResults: { status: string } };


export class UpdateRequests {
  private keys = new Map<string, string>();
  private readonly csrf: string;
  private readonly organization: string;
  constructor(csrf: string, organization: string) { this.csrf = csrf; this.organization = organization; }
  private keyFor(operation: string) { let key = this.keys.get(operation); if (!key) { key = crypto.randomUUID(); this.keys.set(operation, key); } return key; }
  private async post(url: string, body: BodyInit, type: string, reason: string, key: string) {
    const response = await fetch(url, { method: "POST", headers: { "X-KVPN-CSRF": this.csrf, "Content-Type": type, "X-Action-Reason": reason, "Idempotency-Key": key }, body, cache: "no-store" });
    if (response.status !== 200 && response.status !== 201 && response.status !== 204) throw new UpdateRequestError(response.status);
    if (response.status === 204) return null;
    const text = await response.text();
    return text ? JSON.parse(text) : null;
  }
  async enrollmentMutation(action: "request" | "approve" | "revoke", requestId: string, input: { clientId: string; csrDerBase64: string } | { certificateDerBase64: string } | null, reason: string) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId) || reason.trim() !== reason || reason.length < 3 || reason.length > 200 || /[\x00-\x1f\x7f]/.test(reason)) throw new Error("invalid");
    let body: string;
    if (action === "request" && input && "clientId" in input && /^[A-Za-z0-9_-]{1,64}$/.test(input.clientId) && validDerBase64(input.csrDerBase64)) body = JSON.stringify({clientId: input.clientId, requestId, csrDerBase64: input.csrDerBase64});
    else if (action === "approve" && input && "certificateDerBase64" in input && validDerBase64(input.certificateDerBase64)) body = JSON.stringify({certificateDerBase64: input.certificateDerBase64});
    else if (action === "revoke" && input === null) body = "{}";
    else throw new Error("invalid");
    const url = action === "request" ? "/api/v1/updates/enrollments/requests" : `/api/v1/updates/enrollments/${encodeURIComponent(requestId)}/${action}`;
    await this.post(url, body, "application/json", reason, this.keyFor("updater-enrollment:" + JSON.stringify([this.organization, action, requestId, body, reason])));
  }
  async publishPolicy(policy: File, reason: string) {
    if (policy.size > 256 * 1024) throw new Error("invalid");
    const text = await policy.text();
    const envelope = JSON.parse(text) as { payload?: string; signature?: string };
    if (!envelope || typeof envelope.payload !== "string" || typeof envelope.signature !== "string") throw new Error("invalid");
    const result = await this.post("/api/v1/updates/machine-policy", text, "application/json", reason,
      this.keyFor("machine-policy:" + JSON.stringify([this.organization, text, reason])));
    if (!isDeploymentMode(result.mode) || result.organization !== this.organization || result.status !== "stored") throw new Error("unexpected");
  }
  async publishGroups(policy: File, reason: string) {
    if (policy.size > 256 * 1024) throw new Error("invalid");
    const body = await policy.text();
    const envelope = JSON.parse(body) as { payload?: string; signature?: string };
    if (!envelope || typeof envelope.payload !== "string" || typeof envelope.signature !== "string") throw new Error("invalid");
    const result = await this.post("/api/v1/updates/group-policy", body, "application/json", reason,
      this.keyFor("group-policy:" + JSON.stringify([this.organization, body, reason])));
    if (!isDeploymentMode(result.mode) || result.organization !== this.organization || result.status !== "stored") throw new Error("unexpected");
  }
  async scheduleGroup(revision: number, version: string, groupId: string, groupRevision: number, notBefore: string, batchSize: number, intervalMinutes: number, reason: string) {
    if (!Number.isSafeInteger(revision) || revision < 1 || !Number.isSafeInteger(groupRevision) || groupRevision < 1 ||
      !isMsiVersion(version) || !/^[A-Za-z0-9_-]{1,64}$/.test(groupId)) throw new Error("invalid");
    const body = JSON.stringify({ catalogRevision: revision, version, groupId, groupRevision, notBefore, batchSize, intervalMinutes });
    const result = await this.post("/api/v1/updates/group-rollouts", body, "application/json", reason,
      this.keyFor("group-rollout:" + JSON.stringify([this.organization, body, reason])));
    if (result.catalogRevision !== revision || result.groupId !== groupId || result.groupRevision !== groupRevision || result.status !== "planned") throw new Error("unexpected");
  }
  async closeGroupRollout(rolloutId: string, reason: string) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(rolloutId) ||
      reason.trim() !== reason || reason.length < 3 || reason.length > 200 || /[\x00-\x1f\x7f]/.test(reason)) throw new Error("invalid");
    const result = await this.post(`/api/v1/updates/group-rollouts/${encodeURIComponent(rolloutId)}/close`, "{}", "application/json", reason,
      this.keyFor("group-rollout.close:" + JSON.stringify([this.organization, rolloutId, reason])));
    if (result.rolloutId?.toLowerCase() !== rolloutId.toLowerCase() || result.status !== "closed") throw new Error("unexpected");
  }
  async publish(catalog: File, msi: File, version: string, reason: string) {
    if (catalog.size > 256 * 1024 || !isMsiVersion(version)) throw new Error("invalid");
    const text = await catalog.text();
    const envelope = JSON.parse(text) as { payload?: string; signature?: string };
    if (!envelope || typeof envelope.payload !== "string" || typeof envelope.signature !== "string") throw new Error("invalid");
    const raw = Uint8Array.from(atob(envelope.payload), c => c.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as { revision?: number };
    if (!Number.isSafeInteger(payload.revision) || (payload.revision ?? 0) <= 0) throw new Error("invalid");
    const prefix = JSON.stringify([this.organization, text, msi.name, msi.size, msi.lastModified, version, reason]);
    const catalogResult = await this.post("/api/v1/updates/catalogs", text, "application/json", reason, this.keyFor("catalog:" + JSON.stringify([this.organization, text, reason])));
    if (catalogResult.organization !== this.organization || catalogResult.revision !== payload.revision || catalogResult.status !== "stored") throw new Error("unexpected");
    const packageResult = await this.post(`/api/v1/updates/packages/${encodeURIComponent(version)}?catalogRevision=${payload.revision}`, msi, "application/octet-stream", reason, this.keyFor("package:" + prefix));
    if (packageResult.version !== version || packageResult.catalogRevision !== payload.revision || packageResult.status !== "quarantined") throw new Error("unexpected");
  }
  async publishDecision(revision: number | null, version: string, reason: string) {
    if (!revision || !isMsiVersion(version)) throw new Error("unavailable");
    const body = JSON.stringify({ catalogRevision: revision });
    const result = await this.post(`/api/v1/updates/packages/${encodeURIComponent(version)}/publish`, body, "application/json", reason,
      this.keyFor("publication:" + JSON.stringify([this.organization, revision, version, reason])));
    if (result.version !== version || result.catalogRevision !== revision || result.status !== "publication_recorded" || result.packageStatus !== "quarantined" || result.delivery !== "not_asserted") throw new Error("unexpected");
  }
  async approve(revision: number | null, version: string, reason: string) {
    if (!revision || !isMsiVersion(version)) throw new Error("unavailable");
    const body = JSON.stringify({ catalogRevision: revision });
    const result = await this.post(`/api/v1/updates/packages/${encodeURIComponent(version)}/approval`, body, "application/json", reason,
      this.keyFor("approval:" + JSON.stringify([this.organization, revision, version, reason])));
    if (result.version !== version || result.catalogRevision !== revision || result.status !== "approval_recorded_historical" || result.packageStatus !== "quarantined") throw new Error("unexpected");
  }
  async automaticPolicy(policy: AutomaticPolicy, reason: string) {
    const read = readAutomaticPolicy(policy);
    if (read.kind !== "recorded" || reason.trim() !== reason || reason.length < 3 || reason.length > 200 || /[\x00-\x1f\x7f]/.test(reason)) throw new Error("invalid");
    if (policy.enabled) {
      const expires = Date.parse(policy.expiresAt), now = Date.now();
      if (expires <= now || expires > now + 30 * 24 * 60 * 60 * 1000) throw new Error("invalid");
    }
    const body = JSON.stringify(policy);
    const operation = "automatic-policy:" + JSON.stringify([this.organization, body, reason]);
    const result = await this.post("/api/v1/updates/automatic-policy", body, "application/json", reason, this.keyFor(operation));
    if (!isDeploymentMode(result.mode) || result.status !== "stored" || result.enabled !== policy.enabled) throw new Error("unexpected");
    for (const key of this.keys.keys()) if (key.startsWith("automatic-policy:")) this.keys.delete(key);
  }
  async schedule(revision: number | null, version: string, clients: string[], notBefore: string, batchSize: number, intervalMinutes: number, reason: string) {
    if (!revision || !isMsiVersion(version)) throw new Error("unavailable");
    const body = JSON.stringify({ catalogRevision: revision, version, clients, notBefore, batchSize, intervalMinutes });
    const result = await this.post("/api/v1/updates/rollouts", body, "application/json", reason, this.keyFor("rollout:" + body + ":" + reason));
    if (result.catalogRevision !== revision || result.status !== "planned" || result.targetVerification !== "unavailable") throw new Error("unexpected");
  }
}

export type UpdaterEnrollment = { clientId: string; requestId: string; status: "pending" | "approved" | "revoked" };
export function validDerBase64(value: string): boolean {
  if (!value || value.length > 350000 || value.length % 4 !== 0 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
  try { return btoa(atob(value)) === value; } catch { return false; }
}
export async function listUpdaterEnrollments(organization: string): Promise<UpdaterEnrollment[]> {
  const response = await fetch("/api/v1/updates/enrollments", {cache: "no-store"});
  if (!response.ok) throw new UpdateRequestError(response.status);
  const value: unknown = await response.json();
  if (!value || typeof value !== "object" || !("mode" in value) || !isDeploymentMode(value.mode) || !("organization" in value) || value.organization !== organization || !("enrollments" in value) || !Array.isArray(value.enrollments) || value.enrollments.length > 10000) throw new Error("unexpected");
  const entries = value.enrollments as UpdaterEnrollment[];
  if (entries.some(e => !e || typeof e.clientId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(e.clientId) || typeof e.requestId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(e.requestId) || !["pending", "approved", "revoked"].includes(e.status)) || new Set(entries.map(e => e.requestId)).size !== entries.length) throw new Error("unexpected");
  return entries.map(({clientId, requestId, status}) => ({clientId, requestId, status}));
}

// Seule une identitÃ© updater approuvÃ©e et unique peut Ãªtre prÃ©sentÃ©e comme cible.
export function eligibleUpdaterClients(entries: UpdaterEnrollment[]): string[] {
  const counts = new Map<string, number>();
  for (const entry of entries) if (entry.status === "approved") counts.set(entry.clientId, (counts.get(entry.clientId) ?? 0) + 1);
  return [...counts].filter(([, count]) => count === 1).map(([id]) => id);
}
