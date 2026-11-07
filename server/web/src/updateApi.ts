export function isMsiVersion(value: string): boolean {
  if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(value)) return false;
  const [major, minor, build] = value.split(".").map(Number);
  return major <= 255 && minor <= 255 && build <= 65535;
}

export type UpdateStatus = { catalogRevision: number | null; catalogStatus?: string; packages: { version: string; sha256: string; status: "quarantined" | "revoked"; authenticodeApproval: "recorded_historical" | "unavailable"; publication: "recorded_historical" | "unavailable" }[]; rollouts: { rolloutId: string; version: string; status: string; targetVerification: string }[]; clientResults: { status: string } };


export class UpdateRequests {
  private keys = new Map<string, string>();
  private readonly csrf: string;
  private readonly organization: string;
  constructor(csrf: string, organization: string) { this.csrf = csrf; this.organization = organization; }
  private keyFor(operation: string) { let key = this.keys.get(operation); if (!key) { key = crypto.randomUUID(); this.keys.set(operation, key); } return key; }
  private async post(url: string, body: BodyInit, type: string, reason: string, key: string) {
    const response = await fetch(url, { method: "POST", headers: { "X-KVPN-CSRF": this.csrf, "Content-Type": type, "X-Action-Reason": reason, "Idempotency-Key": key }, body, cache: "no-store" });
    if (response.status !== 200 && response.status !== 201) throw new Error("refused");
    return response.json();
  }
  async publishPolicy(policy: File, reason: string) {
    if (policy.size > 256 * 1024) throw new Error("invalid");
    const text = await policy.text();
    const envelope = JSON.parse(text) as { payload?: string; signature?: string };
    if (!envelope || typeof envelope.payload !== "string" || typeof envelope.signature !== "string") throw new Error("invalid");
    const result = await this.post("/api/v1/updates/machine-policy", text, "application/json", reason,
      this.keyFor("machine-policy:" + JSON.stringify([this.organization, text, reason])));
    if (result.mode !== "LAB_ONLY" || result.organization !== this.organization || result.status !== "stored") throw new Error("unexpected");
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
  async schedule(revision: number | null, version: string, clients: string[], notBefore: string, batchSize: number, intervalMinutes: number, reason: string) {
    if (!revision || !isMsiVersion(version)) throw new Error("unavailable");
    const body = JSON.stringify({ catalogRevision: revision, version, clients, notBefore, batchSize, intervalMinutes });
    const result = await this.post("/api/v1/updates/rollouts", body, "application/json", reason, this.keyFor("rollout:" + body + ":" + reason));
    if (result.catalogRevision !== revision || result.status !== "planned" || result.targetVerification !== "unavailable") throw new Error("unexpected");
  }
}
