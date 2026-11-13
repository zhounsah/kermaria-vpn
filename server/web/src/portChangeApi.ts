export type Rule = { fromPort: number; toPort: number };
export type Change = { operation: "revoke_certificate" } | { operation: "edit"; mac: string; acl: Rule[] };
export type Input = { hubId: string; portId: number; certificateThumbprint: string; baseRevision: number; baseSha256: string; change: Change };
export type Intent = Input & { organization: string; idempotencyKey: string; reasonHash: string };
export type Port = { hubId: string; portId: number; mac: string; certificateThumbprint: string; revoked: boolean; acl: Rule[] };
export type Base = { revision: number; policySha256: string; ports: Port[] };
const root = "/api/v1/engine/port-changes";
const hex = /^[0-9a-f]{64}$/;
const id = /^[A-Za-z0-9_-]{1,64}$/;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const port = (n: unknown): n is number => Number.isInteger(n) && Number(n) > 0 && Number(n) <= 4294967295;
const bytes = (a: unknown): a is number[] => Array.isArray(a) && a.every(x => Number.isInteger(x) && x >= 0 && x <= 255);
const hash = async (data: Uint8Array): Promise<string> => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(data)))).map(x => x.toString(16).padStart(2,"0")).join("");
function decode(s: unknown): Uint8Array { if (typeof s !== "string" || s.length > 400000) throw new Error("Réponse de politique invalide."); try { return Uint8Array.from(atob(s), x => x.charCodeAt(0)); } catch { throw new Error("Document public invalide."); } }
async function request(url: string, options?: RequestInit): Promise<any> {
  const r = await fetch(url, { ...options, credentials: "same-origin", cache: "no-store" });
  if (!r.ok) throw new Error(r.status === 409 ? "Conflit : la politique, l’intention ou la session a changé. Actualisez et vérifiez avant de reprendre." : r.status === 403 ? "Action non autorisée." : r.status === 404 ? "Intention introuvable." : `Service indisponible ou refusé (HTTP ${r.status}).`);
  return r.json();
}
export async function readBase(organization: string): Promise<Base> {
  const v = await request(`${root}/base`);
  if (v?.mode !== "LAB_ONLY" || v.organization !== organization || !Number.isSafeInteger(v.revision) || v.revision < 1 || !hex.test(v.policySha256)) throw new Error("Base de politique incohérente.");
  const doc = decode(v.policyDocumentBase64), signature = decode(v.policySignatureBase64);
  if (signature.length !== 64 || await hash(doc) !== v.policySha256) throw new Error("Empreinte de politique incohérente.");
  let policy: any;
  try { policy = JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(doc)); } catch { throw new Error("Politique illisible."); }
  if (policy.organization_id !== organization || policy.lab_only !== true || policy.revision !== v.revision || !Array.isArray(policy.bindings) || !Array.isArray(policy.rules) || !Array.isArray(policy.revoked_subjects) || policy.bindings.length > 4096 || policy.rules.length > 65536) throw new Error("Politique hors périmètre ou incohérente.");
  const seen = new Set<string>();
  const ports: Port[] = await Promise.all(policy.bindings.map(async (b: any) => {
    if (b?.organization_id !== organization || !id.test(b.hub_id) || !port(b.port_id) || !bytes(b.source_mac) || b.source_mac.length !== 6 || !bytes(b.certificate_der) || !b.certificate_der.length || b.certificate_der.length > 8192) throw new Error("Liaison de port invalide.");
    const key = `${b.hub_id}/${b.port_id}`; if (seen.has(key)) throw new Error("Port ambigu dans la politique."); seen.add(key);
    const mac = b.source_mac.map((x: number) => x.toString(16).padStart(2,"0")).join(":");
    const certificateThumbprint = await hash(Uint8Array.from(b.certificate_der));
    const acl: Rule[] = policy.rules.filter((r: any) => r.organization_id === organization && r.hub_id === b.hub_id && (r.from_port === b.port_id || r.to_port === b.port_id)).map((r: any) => ({fromPort:r.from_port,toPort:r.to_port}));
    if (acl.length > 256 || acl.some(r => !port(r.fromPort) || !port(r.toPort) || r.fromPort === r.toPort) || new Set(acl.map(r => `${r.fromPort}/${r.toPort}`)).size !== acl.length) throw new Error("ACL incohérente.");
    return { hubId:b.hub_id, portId:b.port_id, mac, certificateThumbprint, revoked:policy.revoked_subjects.includes(certificateThumbprint), acl };
  }));
  return {revision:v.revision,policySha256:v.policySha256,ports};
}
export function parseAcl(value: string, target: number): Rule[] {
  if (!value.trim()) return [];
  const rules = value.split(/[,\n]/).map(part => { const m = part.trim().match(/^(\d+):(?:\s*)(\d+)$/); if (!m) throw new Error("ACL : utilisez source:destination, séparées par des virgules ou lignes."); return {fromPort:Number(m[1]),toPort:Number(m[2])}; });
  if (rules.length > 256 || rules.some(r => !port(r.fromPort) || !port(r.toPort) || r.fromPort === r.toPort || (r.fromPort !== target && r.toPort !== target)) || new Set(rules.map(r => `${r.fromPort}/${r.toPort}`)).size !== rules.length) throw new Error("ACL invalide, répétée ou sans lien avec ce port.");
  return rules;
}
export function validateInput(input: Input, reason: string, key: string) {
  if (!id.test(input.hubId) || !port(input.portId) || !hex.test(input.certificateThumbprint) || !hex.test(input.baseSha256) || !Number.isSafeInteger(input.baseRevision) || input.baseRevision < 1 || !uuid.test(key) || key === "00000000-0000-0000-0000-000000000000" || reason.trim().length < 3 || reason.trim().length > 200 || /[\x00-\x1f\x7f]/.test(reason.trim())) throw new Error("Demande, clé ou motif invalide.");
  if (input.change.operation === "edit") { if (!/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(input.change.mac) || input.change.mac === "00:00:00:00:00:00" || (parseInt(input.change.mac.slice(0,2),16) & 1)) throw new Error("Adresse MAC unicast invalide."); parseAcl(input.change.acl.map(r => `${r.fromPort}:${r.toPort}`).join(","), input.portId); }
  else if (input.change.operation !== "revoke_certificate") throw new Error("Opération invalide.");
}
export async function getPending(organization: string, key: string, reason: string): Promise<Intent> {
  if (!uuid.test(key)) throw new Error("Clé d’idempotence invalide.");
  const v = await request(`${root}/pending/${encodeURIComponent(key)}`) as Intent;
  if (v?.organization !== organization || v.idempotencyKey !== key || !hex.test(v.reasonHash) || await hash(new TextEncoder().encode(reason.trim())) !== v.reasonHash) throw new Error("Intention ou motif incohérent.");
  validateInput(v,reason,key);
  return v;
}
export async function writeChange(csrf: string, organization: string, input: Input, reason: string, key: string, confirm: boolean): Promise<{revision:number; policySha256?:string}> {
  if (!csrf) throw new Error("Session expirée."); validateInput(input,reason,key);
  const response = await request(root + (confirm ? "/confirm" : ""), {method:"POST",headers:{"Content-Type":"application/json","X-KVPN-CSRF":csrf,"Idempotency-Key":key,"X-Action-Reason":reason.trim()},body:JSON.stringify(input)});
  if (response.mode !== "LAB_ONLY" || response.organization !== organization || response.idempotencyKey !== key || response.state !== (confirm ? "applied" : "requested") || !Number.isSafeInteger(response.revision) || (confirm ? response.revision <= input.baseRevision || !hex.test(response.policySha256) : response.revision !== input.baseRevision)) throw new Error("Réponse du moteur incohérente.");
  return response;
}
