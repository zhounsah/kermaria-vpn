export type Hub = { id: string; name: string; organization: string; state: string };
export type Audit = { At: string; Actor: string; Action: string; Target: string; Result: string };
type HubList = { organization: string; hubs: Hub[] };
type AuditList = { entries: string[] };
export type EngineSnapshot = { version: 2; mode: "LAB_ONLY"; organization: string; engineState: "available"; hubs: { id: string; ports: { id: number; state: string }[]; counters: { received: string; receivedBytes: string; forwarded: string; forwardedBytes: string; dropped: string; rateLimited: string; macFlaps: string } }[]; sessions: { hubId: string; portId: number; state: string }[] };
export type ProviderInventory = { version: 1; mode: "LAB_ONLY"; organization: string; source: "engine"; fallback: false; quicObservedSessions: number; providers: { id: string; state: "unsupported" | "unavailable"; l2: boolean; l3: boolean }[] };
export type ProviderPlanRequest = { providerId: string; protocol: string; layer: string; routes: string[]; dnsSuffixes: string[] };
export type ConnectContext = { csrf: string; organization: string; capabilities: Capabilities; inventory: ProviderInventory | null };
export type ConnectFields = { providerId: string; protocol: string; layer: string; routes: string[]; dnsSuffixes: string[]; reason: string };

/** Le contrôle client ne remplace ni l'autorisation serveur ni la politique signée. */
export function providerConnectInput(context: ConnectContext, fields: ConnectFields): { input: ProviderPlanRequest; reason: string } {
  const { csrf, organization, capabilities, inventory } = context;
  if (!csrf || !/^[A-Za-z0-9_-]{1,64}$/.test(organization) || capabilities?.mode !== "LAB_ONLY" || capabilities.organization !== organization || capabilities.role !== "admin" || !canUse(capabilities, "engine.provider.connect") || !validProviderInventory(inventory, organization)) throw new Error("forbidden");
  const provider = inventory.providers.find(p => p.id === fields.protocol);
  if (!provider || provider.state === "unsupported" || !["L2", "L3"].includes(fields.layer) || (fields.layer === "L2" && (fields.protocol !== "quic" || !provider.l2)) || (fields.layer === "L3" && !provider.l3)) throw new Error("invalid_provider");
  const validItems = (items: string[], max: number) => Array.isArray(items) && items.length <= 64 && items.every(item => typeof item === "string" && item.trim().length > 0 && item.length <= max && !/[\x00-\x1f\x7f]/.test(item));
  const reason = fields.reason.trim();
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(fields.providerId) || reason.length < 3 || reason.length > 200 || /[\x00-\x1f\x7f]/.test(reason) || !validItems(fields.routes, 64) || !validItems(fields.dnsSuffixes, 253)) throw new Error("invalid_request");
  return { input: { providerId: fields.providerId, protocol: provider.id, layer: fields.layer, routes: fields.routes, dnsSuffixes: fields.dnsSuffixes }, reason };
}

/** Une même intention conserve sa clé, y compris après une réponse indisponible. */
export class ProviderConnectAttempt {
  private previous: { csrf: string; signature: string; key: string } | null = null;
  private busy = false;

  async submit(context: ConnectContext, fields: ConnectFields): Promise<"unavailable"> {
    if (this.busy) throw new Error("busy");
    const { input, reason } = providerConnectInput(context, fields);
    const signature = JSON.stringify([context.organization, input, reason]);
    if (!this.previous || this.previous.csrf !== context.csrf || this.previous.signature !== signature) {
      this.previous = { csrf: context.csrf, signature, key: crypto.randomUUID() };
    }
    this.busy = true;
    try { return await requestProviderConnect(context.csrf, context.organization, input, reason, this.previous.key); }
    finally { this.busy = false; }
  }
}
export function validProviderInventory(value: ProviderInventory | null, organization: string): value is ProviderInventory {
  if (!value || value.version !== 1 || value.mode !== "LAB_ONLY" || value.organization !== organization || value.source !== "engine" || value.fallback !== false || !Number.isInteger(value.quicObservedSessions) || value.quicObservedSessions < 0 || value.quicObservedSessions > 256 || !Array.isArray(value.providers) || value.providers.length !== 5) return false;
  const byId = new Map(value.providers.map(p => [p?.id, p]));
  const quic = byId.get("quic");
  return byId.size === 5 && !!quic && quic.state === "unavailable" && quic.l2 === true && quic.l3 === true && ["ikev2", "openvpn", "sstp", "wireguard"].every(id => { const p = byId.get(id); return !!p && p.state === "unsupported" && p.l2 === false && p.l3 === false; });
}
export async function requestProviderPlan(csrf: string, organization: string, input: ProviderPlanRequest, reason: string, key: string): Promise<"unavailable"> {
  return providerRequest("plan", csrf, organization, input, reason, key);
}
export async function requestProviderConnect(csrf: string, organization: string, input: ProviderPlanRequest, reason: string, key: string): Promise<"unavailable"> {
  return providerRequest("connect", csrf, organization, input, reason, key);
}
async function providerRequest(action: "plan" | "connect", csrf: string, organization: string, input: ProviderPlanRequest, reason: string, key: string): Promise<"unavailable"> {
  const response = await fetch(`/api/v1/engine/providers/${action}`, { method:"POST", headers:{ "X-KVPN-CSRF":csrf, "Content-Type":"application/json", "Idempotency-Key":key, "X-Action-Reason":reason }, body:JSON.stringify(input), cache:"no-store" });
  if (response.status !== 503) throw new Error(response.status === 401 ? "unauthorized" : response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unexpected");
  let value: { mode?:string; organization?:string; result?:string; reason?:string; fallback?:boolean };
  try { value = await response.json(); } catch { throw new Error("unavailable"); }
  if (!value || value.mode !== "LAB_ONLY" || value.organization !== organization || value.result !== "unavailable" || value.reason !== (action === "plan" ? "planner_or_verified_inputs_unavailable" : "provider_activation_unavailable") || value.fallback !== false) throw new Error("unexpected");
  return "unavailable";
}
export type Capabilities = { mode: "LAB_ONLY"; organization: string; role: "admin" | "auditor"; permissions: string[]; engineReadConfigured: boolean; engineControlConfigured: boolean };
async function sessionResponse(response: Response): Promise<string> {
  if (!response.ok) throw new Error(response.status === 401 ? "unauthorized" : "unavailable");
  const value = await response.json() as {mode?:string; csrf?:string; expiresAt?:string};
  if (value.mode !== "LAB_ONLY" || !/^[A-Za-z0-9_-]{43}$/.test(value.csrf ?? "") || !Number.isFinite(Date.parse(value.expiresAt ?? ""))) throw new Error("unexpected");
  return value.csrf!;
}
export async function loginAdmin(secret: string): Promise<string> {
  return sessionResponse(await fetch("/api/v1/admin-session/login", {method:"POST", headers:{Authorization:"Bearer " + secret, "X-KVPN-Login":"1"}, cache:"no-store"}));
}
export async function restoreAdminSession(): Promise<string> {
  return sessionResponse(await fetch("/api/v1/admin-session", {cache:"no-store"}));
}
export async function logoutAdmin(csrf: string): Promise<void> {
  const response = await fetch("/api/v1/admin-session/logout", {method:"POST", headers:{"X-KVPN-CSRF":csrf}, cache:"no-store"});
  if (!response.ok && response.status !== 401) throw new Error("unavailable");
}
export function canUse(capabilities: Capabilities | undefined, permission: string, engineControl = false): boolean {
  return !!capabilities && capabilities.permissions.includes(permission) && (!engineControl || capabilities.engineControlConfigured);
}
export async function loadDashboard(_token: string): Promise<{ organization: string; hubs: Hub[]; audit: Audit[]; engine: EngineSnapshot | null; providers: ProviderInventory | null; capabilities: Capabilities }> {
  const headers = {};
  const responses = await Promise.all(["/api/v1/health", "/api/v1/hubs", "/api/v1/audit", "/api/v1/capabilities"].map(url => fetch(url, { headers, cache: "no-store" })));
  if (responses.some(r => !r.ok)) throw new Error(responses.some(r => r.status === 401) ? "unauthorized" : "unavailable");
  const [health, hubs, audit, capabilities] = await Promise.all(responses.map(r => r.json())) as [{ mode: string; engineState: string }, HubList, AuditList, Capabilities];
  if (!capabilities || capabilities.mode !== "LAB_ONLY" || capabilities.organization !== hubs.organization || !["admin", "auditor"].includes(capabilities.role) || !Array.isArray(capabilities.permissions) || !capabilities.permissions.every(p => typeof p === "string") || typeof capabilities.engineReadConfigured !== "boolean" || typeof capabilities.engineControlConfigured !== "boolean") throw new Error("unexpected");
  if (health.mode !== "LAB_ONLY" || !["available", "unavailable"].includes(health.engineState)) throw new Error("unexpected");
  let engine: EngineSnapshot | null = null;
  let providers: ProviderInventory | null = null;
  if (health.engineState === "available") {
    const [response, inventoryResponse] = await Promise.all(["/api/v1/engine/status", "/api/v1/engine/providers"].map(url => fetch(url, { headers, cache: "no-store" })));
    if (inventoryResponse.ok) {
      const inventory = await inventoryResponse.json() as ProviderInventory;
      if (!validProviderInventory(inventory, hubs.organization)) throw new Error("unexpected");
      providers = inventory;
    } else if (inventoryResponse.status !== 503) throw new Error(inventoryResponse.status === 401 ? "unauthorized" : "unavailable");
    if (response.ok) {
      const value = await response.json() as EngineSnapshot;
      if (value.version !== 2 || value.mode !== "LAB_ONLY" || value.engineState !== "available" || value.organization !== hubs.organization || !Array.isArray(value.hubs) || !Array.isArray(value.sessions)) throw new Error("unexpected");
      const validCounter = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v) && BigInt(v) <= 18446744073709551615n;
      if (!value.hubs.every(h => h && h.counters && Object.values(h.counters).length === 7 && [h.counters.received, h.counters.receivedBytes, h.counters.forwarded, h.counters.forwardedBytes, h.counters.dropped, h.counters.rateLimited, h.counters.macFlaps].every(validCounter))) throw new Error("unexpected");
      // Fail closed before rendering: sessions must refer to a unique connected port
      // in the same snapshot. The server independently validates this contract.
      const ids = new Set<string>();
      const connected = new Set<string>();
      const validId = (id: unknown) => typeof id === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(id);
      const validPort = (id: unknown) => Number.isInteger(id) && (id as number) > 0 && (id as number) <= 4294967295;
      if (value.hubs.length > 256 || value.sessions.length > 256) throw new Error("unexpected");
      for (const hub of value.hubs) {
        if (!validId(hub.id) || ids.has(hub.id) || !Array.isArray(hub.ports) || hub.ports.length > 256) throw new Error("unexpected");
        ids.add(hub.id);
        const ports = new Set<number>();
        for (const port of hub.ports) {
          if (!port || !validPort(port.id) || ports.has(port.id) || !["connected", "disconnected", "unknown"].includes(port.state)) throw new Error("unexpected");
          ports.add(port.id);
          if (port.state === "connected") connected.add(`${hub.id}/${port.id}`);
        }
      }
      const seen = new Set<string>();
      for (const session of value.sessions) {
        if (!session || !validId(session.hubId) || !validPort(session.portId) || session.state !== "connected") throw new Error("unexpected");
        const key = `${session.hubId}/${session.portId}`;
        if (!connected.has(key) || seen.has(key)) throw new Error("unexpected");
        seen.add(key);
      }
      if (connected.size !== seen.size) throw new Error("unexpected");
      engine = value;
    } else if (response.status !== 503) throw new Error("unavailable");
  }
  return { organization: hubs.organization, hubs: hubs.hubs, audit: audit.entries.map(entry => JSON.parse(entry) as Audit).reverse(), engine, providers, capabilities };
}
export async function createHub(token: string, id: string, name: string, reason: string): Promise<void> {
  const response = await fetch("/api/v1/hubs", { method: "POST", headers: { "X-KVPN-CSRF": token, "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID(), "X-Action-Reason": reason }, body: JSON.stringify({ id, name }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
}

export async function createEngineHub(token: string, id: string, name: string, reason: string, key: string): Promise<void> {
  const response = await fetch("/api/v1/engine/hubs", { method: "POST", headers: { "X-KVPN-CSRF": token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify({ id, name }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; id?: string; result?: string};
  if (result.mode !== "LAB_ONLY" || result.id !== id || !["created", "replayed"].includes(result.result ?? "")) throw new Error("unexpected");
}

export async function deleteEngineHub(token: string, id: string, reason: string, key: string): Promise<void> {
  const response = await fetch("/api/v1/engine/hubs/delete", { method: "POST", headers: { "X-KVPN-CSRF": token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify({ id, name: id }) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; id?: string; result?: string};
  if (result.mode !== "LAB_ONLY" || result.id !== id || !["deleted", "replayed"].includes(result.result ?? "")) throw new Error("unexpected");
}

export type SessionTarget = { hubId: string; portId: number; generation: string };
export type EffectiveSession = SessionTarget & { state: "connected"; certificateThumbprint: string | null };
export type EffectiveSessionList = { revision: string; sessions: EffectiveSession[] };
export type EffectiveL3Summary = { revision: string; policySha256: string; routes: { prefix: string; nextHop: string }[]; dns: { suffix: string; servers: string[] }[] };
export async function listEffectiveSessions(organization: string): Promise<EffectiveSessionList> {
  const response = await fetch("/api/v1/engine/effective-sessions", { cache: "no-store" });
  if (!response.ok) throw new Error(response.status === 401 ? "unauthorized" : response.status === 403 ? "forbidden" : "unavailable");
  const value = await response.json() as EffectiveSessionList & { mode?: string; organization?: string };
  if (value.mode !== "LAB_ONLY" || value.organization !== organization || !/^[1-9][0-9]{0,19}$/.test(value.revision) ||
      !Array.isArray(value.sessions) || value.sessions.length > 256 || value.sessions.some(s => !s ||
        !/^[A-Za-z0-9_-]{1,64}$/.test(s.hubId) || !Number.isInteger(s.portId) || s.portId < 1 || s.portId > 4294967295 ||
        !/^[0-9a-f]{32}$/.test(s.generation) || s.state !== "connected" ||
        !/^[0-9a-f]{64}$/.test(s.certificateThumbprint ?? "")) ||
      new Set(value.sessions.map(s => `${s.hubId}/${s.portId}`)).size !== value.sessions.length) throw new Error("unexpected");
  return { revision: value.revision, sessions: value.sessions };
}
export async function readEffectiveL3(organization: string, revision: string, session: EffectiveSession): Promise<EffectiveL3Summary | null> {
  if (!session.certificateThumbprint) return null;
  const query = new URLSearchParams({ hubId: session.hubId, portId: String(session.portId), certificateSha256: session.certificateThumbprint,
    revision, generation: session.generation });
  const response = await fetch(`/api/v1/engine/effective-l3?${query}`, { cache: "no-store" });
  if (response.status === 403) return null;
  if (!response.ok) throw new Error(response.status === 401 ? "unauthorized" : "unavailable");
  const value = await response.json() as { mode?: string; organization?: string; hubId?: string; portId?: number;
    certificateSha256?: string; revision?: string; generation?: string; policySha256?: string;
    routes?: { prefix: string; next_hop: string }[]; dns?: { suffix: string; servers: string[] }[] };
  const ipv4 = (address: string) => /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(address) && address.split(".").every(part => Number(part) <= 255);
  if (value.mode !== "LAB_ONLY" || value.organization !== organization || value.hubId !== session.hubId ||
      value.portId !== session.portId || value.certificateSha256 !== session.certificateThumbprint ||
      value.revision !== revision || value.generation !== session.generation || !/^[0-9a-f]{64}$/.test(value.policySha256 ?? "") ||
      !Array.isArray(value.routes) || value.routes.length > 64 || !Array.isArray(value.dns) || value.dns.length > 32 ||
      value.routes.some(r => !r || !/^\S+\/(?:[1-9]|[12][0-9]|3[0-2])$/.test(r.prefix) || !ipv4(r.prefix.split("/")[0]) || !ipv4(r.next_hop)) ||
      value.dns.some(d => !d || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(d.suffix) || !Array.isArray(d.servers) || d.servers.length < 1 || d.servers.length > 4 || d.servers.some(s => !ipv4(s)))) throw new Error("unexpected");
  return { revision, policySha256: value.policySha256!, routes: value.routes.map(r => ({ prefix: r.prefix, nextHop: r.next_hop })), dns: value.dns };
}
export async function sessionTargets(_token: string, organization: string): Promise<SessionTarget[]> {
  const response = await fetch("/api/v1/engine/session-targets", { cache: "no-store" });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : "unavailable");
  const result = await response.json() as {mode?: string; organization?: string; sessions?: SessionTarget[]};
  if (result.mode !== "LAB_ONLY" || result.organization !== organization || !Array.isArray(result.sessions) || result.sessions.some(s => !s || !/^[A-Za-z0-9_-]{1,64}$/.test(s.hubId) || !Number.isInteger(s.portId) || s.portId <= 0 || s.portId > 4294967295 || !/^[0-9a-f]{32}$/.test(s.generation))) throw new Error("unexpected");
  return result.sessions;
}
export async function disconnectSession(token: string, target: SessionTarget, reason: string, key: string): Promise<void> {
  const response = await fetch("/api/v1/engine/sessions/disconnect", { method: "POST", headers: { "X-KVPN-CSRF": token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify(target) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; id?: string; result?: string};
  if (result.mode !== "LAB_ONLY" || result.id !== target.hubId || !["disconnected", "replayed"].includes(result.result ?? "")) throw new Error("unexpected");
}

export type Enrollment = { hubId: string; portId: number; vlanId: number; clientId: string; mac: string; certificateThumbprint: string; certificateDerBase64: string; acl: {fromPort: number; toPort: number}[] };
export function parseEnrollmentAcl(value: string, isolatedFirstPort: boolean): {fromPort: number; toPort: number}[] {
  if (isolatedFirstPort) { if (value.trim()) throw new Error("invalid_acl"); return []; }
  if (!value.trim()) throw new Error("invalid_acl");
  return value.split(",").map(rule => {
    const parts = rule.trim().split(":");
    if (parts.length !== 2 || parts.some(p => !/^[1-9][0-9]*$/.test(p) || Number(p) > 4294967295)) throw new Error("invalid_acl");
    return {fromPort:Number(parts[0]), toPort:Number(parts[1])};
  });
}
export type EnrollmentList = { engineState: "available" | "unavailable"; enrollments: {clientId: string; hubId: string; portId: number; lastConfirmedState: "requested" | "signed" | "applied"; revision: number; updatedAt: string; portSession: "connected" | "not_observed" | "unavailable"; clientSession: "connected" | "not_observed" | "unavailable"}[] };
export async function listEnrollments(_token: string, organization: string): Promise<EnrollmentList> {
  const response = await fetch("/api/v1/enrollments", {cache:"no-store"});
  if (!response.ok) throw new Error(response.status === 401 ? "unauthorized" : "unavailable");
  const value = await response.json() as EnrollmentList & {mode?: string; organization?: string};
  if (value.mode !== "LAB_ONLY" || value.organization !== organization || !["available", "unavailable"].includes(value.engineState) || !Array.isArray(value.enrollments) || value.enrollments.some(e => !e || !/^[A-Za-z0-9_-]{1,64}$/.test(e.clientId) || !/^[A-Za-z0-9_-]{1,64}$/.test(e.hubId) || !Number.isInteger(e.portId) || e.portId < 1 || e.portId > 4294967295 || !["requested", "signed", "applied"].includes(e.lastConfirmedState) || !Number.isSafeInteger(e.revision) || e.revision < 0 || (e.lastConfirmedState !== "requested" && e.revision < 1) || !Number.isFinite(Date.parse(e.updatedAt)) || !["connected", "not_observed", "unavailable"].includes(e.portSession) || !["connected", "not_observed", "unavailable"].includes(e.clientSession) || (e.clientSession === "connected" && e.portSession !== "connected") || (value.engineState === "unavailable" && e.clientSession !== "unavailable") || (value.engineState === "unavailable") !== (e.portSession === "unavailable"))) throw new Error("unexpected");
  return {engineState:value.engineState, enrollments:value.enrollments};
}
export async function enrollClient(token: string, organization: string, input: Enrollment, reason: string, key: string, confirm = false): Promise<{state: string; revision: number}> {
  const response = await fetch(confirm ? "/api/v1/enrollments/confirm" : "/api/v1/enrollments", { method: "POST", headers: { "X-KVPN-CSRF": token, "Content-Type": "application/json", "Idempotency-Key": key, "X-Action-Reason": reason }, body: JSON.stringify(input) });
  if (!response.ok) throw new Error(response.status === 403 ? "forbidden" : response.status === 409 ? "conflict" : "unavailable");
  const result = await response.json() as {mode?: string; organization?: string; clientId?: string; state?: string; revision?: number};
  if (result.mode !== "LAB_ONLY" || result.organization !== organization || result.clientId !== input.clientId || !["requested", "signed", "applied"].includes(result.state ?? "") || !Number.isSafeInteger(result.revision) || (result.revision ?? -1) < 0 || (result.state !== "requested" && (result.revision ?? 0) < 1) || (response.status === 202 && result.state === "applied") || (!confirm && input.acl.length === 0 && result.state !== "requested") || (confirm && (response.status !== 200 || result.state !== "applied"))) throw new Error("unexpected");
  return { state: result.state!, revision: result.revision! };
}

export async function validatePublicCa(token: string, certificateDerBase64: string): Promise<string> {
  const response = await fetch("/api/v1/enrollments/validate-ca", {method:"POST", headers:{"X-KVPN-CSRF":token, "Content-Type":"application/json"}, body:JSON.stringify({certificateDerBase64})});
  if (!response.ok) throw new Error("invalid_manifest");
  const value = await response.json() as {mode?:string; sha256?:string};
  if (value.mode !== "LAB_ONLY" || !/^[0-9A-F]{64}$/.test(value.sha256 ?? "")) throw new Error("invalid_manifest");
  return value.sha256!;
}
export type ManifestOptions = {profileId:string; displayName:string; sid:string; localIp:string; remoteIp:string; remotePort:string; luid:string; instanceId:string; serverName:string; ca:string; l3Required?:boolean};
export function publicManifest(organization:string, input:Enrollment, revision:number, o:ManifestOptions, rootHash:string) {
  const invalid = () => { throw new Error("invalid_manifest"); };
  const address = (v:string) => { const a=v.split("."); return a.length === 4 && a.every(x => /^(0|[1-9][0-9]{0,2})$/.test(x) && Number(x)<=255) ? a.map(Number) : null; };
  const local=address(o.localIp), remote=address(o.remoteIp);
  const bench=(a:number[]) => a[0]===198 && (a[1]===18 || a[1]===19);
  if (!local || !remote || !((local[0]===127 && remote[0]===127) || (bench(local) && bench(remote)))) invalid();
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(o.profileId) || !o.displayName.trim() || o.displayName.length>80 ||
      !/^S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}$/.test(o.sid) || o.sid.split("-").slice(4).some(n => Number(n) > 4294967295) ||
      !/^[1-9][0-9]{0,4}$/.test(o.remotePort) || Number(o.remotePort)>65535 ||
      !/^[1-9][0-9]{0,19}$/.test(o.luid) || BigInt(o.luid)>18446744073709551615n ||
      !/^[0-9a-fA-F]{32}$/.test(o.instanceId) || !/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(o.serverName) ||
      !Number.isSafeInteger(revision) || revision<1 || !/^[0-9A-F]{64}$/.test(rootHash)) invalid();
  return {Version:2, Revision:revision, Organization:organization, Profiles:[{Id:o.profileId, DisplayName:o.displayName.trim(), AuthorizedSids:[o.sid], Settings:{LOCAL_IP:o.localIp, REMOTE_IP:o.remoteIp, REMOTE_PORT:o.remotePort, LUID:o.luid, INSTANCE_ID:o.instanceId.toUpperCase(), MAC:input.mac.replaceAll(":", "").toUpperCase(), ORGANIZATION:organization, HUB:input.hubId, PORT:String(input.portId), VLAN:String(input.vlanId), SERVER_NAME:o.serverName, ROOT_SHA256:rootHash, CLIENT_SHA256:input.certificateThumbprint.toUpperCase()}, CertificateDerBase64:input.certificateDerBase64, CaDerBase64:o.ca, ...(o.l3Required ? {L3Required:true} : {})}]};
}
