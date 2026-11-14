type ListenerMode = "LAB_ONLY" | "ACTIVE_CANDIDATE";

type Counter = number | string;
export type Listener = { id: string; instance_id: string; type: string; bind: string; port: number; state: string; last_error: string | null; active_sessions: Counter; frames_sent: Counter; frames_received: Counter; bytes_sent: Counter; bytes_received: Counter };
export type ListenerAttempt = { revision: Counter; listener: ListenerConfigEntry; state: "starting" | "failed" | "cancelled"; phase: "bind" | "audit" | "drain" | "persist"; last_error: string | null };
export type ListenerStatus = { version: 1; mode: ListenerMode; organization_id: string; revision: Counter; listeners: Listener[]; configuration: ListenerConfig; last_attempts?: ListenerAttempt[]; audit_error?: string | null };
export type ListenerConfigEntry = { id: string; enabled: boolean; type: string; bind: string; port: number; certificate_ref: string };
export type ListenerConfig = { schema_version: 1; revision: Counter; listeners: ListenerConfigEntry[] };
// A draft only: it cannot be saved until the administrator supplies the missing fields.
export function newListenerDraft(): ListenerConfigEntry {
  return { id: "", enabled: false, type: "tls_tcp", bind: "", port: 443, certificate_ref: "" };
}
const base = "/api/v1/engine/listeners";
const integer = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const counter = (v: unknown): v is Counter => integer(v) || (typeof v === "string" && /^(0|[1-9][0-9]*)$/.test(v) && BigInt(v) <= 18446744073709551615n);
export const isListenerInstanceId = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const port = (v: unknown): v is number => integer(v) && v > 0 && v <= 65535;
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const keys = (v: Record<string, unknown>, expected: string[]) => Object.keys(v).length === expected.length && expected.every(k => Object.hasOwn(v, k));
const validError = (v: unknown): v is string | null => v === null || typeof v === "string" && Array.from(v).length <= 512 && !/[\x00-\x1f\x7f-\x9f]/.test(v);
const validEntry = (v: unknown, mode: ListenerMode): v is ListenerConfigEntry => object(v) && keys(v, ["id", "enabled", "type", "bind", "port", "certificate_ref"]) && typeof v.id === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(v.id) && typeof v.enabled === "boolean" && ["quic_udp", "tls_tcp", "wss_data"].includes(String(v.type)) && isAllowedListenerIp(v.bind, mode) && port(v.port) && v.certificate_ref === "configured";
const unique = (items: { id: string }[]) => new Set(items.map(v => v.id)).size === items.length;

// Correspond aux règles Rust de chaque mode, en notation canonique.
export function isAllowedListenerIp(value: unknown, mode: ListenerMode = "LAB_ONLY"): value is string {
  if (value === "::1") return mode === "LAB_ONLY";
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$/.test(value)) return false;
  const octets = value.split(".").map(Number);
  if (!octets.every(v => v <= 255)) return false;
  const [a, b, c, d] = octets;
  const lab = a === 198 && (b === 18 || b === 19);
  if (mode === "LAB_ONLY") return a === 127 || lab;
  return mode === "ACTIVE_CANDIDATE" && !(a === 0 && b === 0 && c === 0 && d === 0) && a !== 127 && !(a >= 224 && a <= 239) && !(a === 255 && b === 255 && c === 255 && d === 255) && !(a === 169 && b === 254) && !lab;
}
export function parseListenerStatus(value: unknown, organization: string): ListenerStatus {
  if (!object(value) || value.version !== 1 || !(value.mode === "LAB_ONLY" || value.mode === "ACTIVE_CANDIDATE") || value.organization_id !== organization || !counter(value.revision) || !Array.isArray(value.listeners) || value.listeners.length > 160) throw new Error("Réponse d’état moteur invalide.");
  const items = value.listeners;
  if (!items.every(v => object(v) && typeof v.id === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(v.id) && typeof v.instance_id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v.instance_id) && ["quic_udp", "tls_tcp", "wss_data"].includes(String(v.type)) && isAllowedListenerIp(v.bind, value.mode as ListenerMode) && port(v.port) && ["starting", "listening", "failed", "draining", "disabled", "stopped"].includes(String(v.state)) && validError(v.last_error) && [v.active_sessions, v.frames_sent, v.frames_received, v.bytes_sent, v.bytes_received].every(counter))) throw new Error("Réponse d’état moteur invalide.");
  if (new Set((items as Listener[]).map(item => item.instance_id)).size !== items.length) throw new Error("Identifiants d’instance listener dupliqués dans l’état moteur.");
  if (Object.hasOwn(value, "audit_error") && !validError(value.audit_error)) throw new Error("Erreur de journal moteur invalide.");
  if (Object.hasOwn(value, "last_attempts") && (!Array.isArray(value.last_attempts) || value.last_attempts.length > 32 || !value.last_attempts.every(a => object(a) && keys(a, ["revision", "listener", "state", "phase", "last_error"]) && counter(a.revision) && BigInt(a.revision) > 0n && validEntry(a.listener, value.mode as ListenerMode) && ["starting", "failed", "cancelled"].includes(String(a.state)) && ["bind", "audit", "drain", "persist"].includes(String(a.phase)) && validError(a.last_error)))) throw new Error("Tentatives moteur invalides.");
  const config = parseListenerConfig(value.configuration, value.mode as ListenerMode);
  if (BigInt(value.revision) !== BigInt(config.revision)) throw new Error("Révisions de l’état et de la configuration incohérentes.");
  return value as ListenerStatus;
}
export function parseListenerConfig(value: unknown, mode: ListenerMode = "LAB_ONLY"): ListenerConfig {
  if (!object(value) || !keys(value, ["schema_version", "revision", "listeners"]) || value.schema_version !== 1) throw new Error("Structure de configuration invalide.");
  if (!counter(value.revision) || BigInt(value.revision) < 1n) throw new Error("Révision invalide ou trop grande pour une modification sûre dans ce navigateur.");
  if (!Array.isArray(value.listeners) || value.listeners.length < 1 || value.listeners.length > 32 || !value.listeners.some(v => object(v) && v.enabled === true)) throw new Error("La configuration doit contenir entre 1 et 32 listeners, dont au moins un actif.");
  if (!value.listeners.every(v => validEntry(v, mode)) || !unique(value.listeners as ListenerConfigEntry[]) || new Set((value.listeners as ListenerConfigEntry[]).map(v => JSON.stringify([v.type === "quic_udp" ? "udp" : "tcp", v.bind, v.port]))).size !== value.listeners.length) throw new Error("Réponse de configuration invalide.");
  return value as ListenerConfig;
}
export function sameListenerEntries(a: ListenerConfig, b: ListenerConfig): boolean {
  return a.listeners.length === b.listeners.length && a.listeners.every((item, i) => {
    const other = b.listeners[i];
    return item.id === other.id && item.enabled === other.enabled && item.type === other.type && item.bind === other.bind && item.port === other.port && item.certificate_ref === other.certificate_ref;
  });
}
async function read(url: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetch(url, { credentials: "same-origin", cache: "no-store", signal });
  if (response.status === 501) throw new Error("Gestionnaire de listeners non configuré dans le moteur.");
  if (!response.ok) throw new Error(`Lecture indisponible (HTTP ${response.status}).`);
  const text = await response.text();
  // JSON.parse ordinarily rounds u64 values; the reviver source preserves their exact digits.
  return parseExactJson(text);
}
function parseExactJson(text: string): unknown {
  const parse = JSON.parse as (text: string, reviver: (key: string, value: unknown, context?: { source?: string }) => unknown) => unknown;
  return parse(text, (_key, value, context) => {
    if (typeof value !== "number" || Number.isSafeInteger(value)) return value;
    if (!context?.source || !/^(0|[1-9][0-9]*)$/.test(context.source)) throw new Error("Entier non représentable sans perte.");
    return context.source;
  });
}
export class ListenerRequests {
  private previous: { signature: string; key: string } | null = null;
  private verifiedMode: ListenerMode | null = null;
  private auditUncertain = false;
  private readonly csrf: string;
  private readonly organization: string;
  // Champs explicites plutot que proprietes de parametre : node --test ne
  // retire que les annotations de type et refuse cette forme, ce qui rendait
  // ce module intestable hors Vite.
  constructor(csrf: string, organization: string) { this.csrf = csrf; this.organization = organization; }
  async status(signal?: AbortSignal) {
    try { const status = parseListenerStatus(await read(base, signal), this.organization); this.verifiedMode = status.mode; this.auditUncertain = typeof status.audit_error === "string"; return status; }
    catch (error) { this.verifiedMode = null; throw error; }
  }
  async save(config: ListenerConfig, reason: string) {
    if (!this.verifiedMode) throw new Error("Relisez l’état moteur avant l’enregistrement.");
    if (this.auditUncertain) throw new Error("Journal moteur incertain : configuration en lecture seule.");
    const mode = this.verifiedMode;
    parseListenerConfig(config, mode);
    if (typeof config.revision !== "number" || config.revision >= Number.MAX_SAFE_INTEGER) throw new Error("Révision trop grande pour un enregistrement sûr dans ce navigateur.");
    if (!this.csrf || reason !== reason.trim() || reason.length < 3 || reason.length > 200 || /[\x00-\x1f\x7f-\x9f]/.test(reason)) throw new Error("Le motif doit contenir entre 3 et 200 caractères valides.");
    const body = JSON.stringify({ configuration: config, reason });
    const signature = JSON.stringify([this.organization, body, reason]);
    if (!this.previous || this.previous.signature !== signature) this.previous = { signature, key: crypto.randomUUID() };
    let response: Response;
    try {
      response = await fetch(`${base}/config`, { method: "PUT", credentials: "same-origin", cache: "no-store", headers: { "Content-Type": "application/json", "X-KVPN-CSRF": this.csrf, "Idempotency-Key": this.previous.key }, body });
    } catch {
      throw new Error("La réponse à la demande envoyée est indisponible : son application est incertaine. Vérifiez l’état ; pour réessayer, conservez les mêmes champs et le même motif.");
    }
    if (!response.ok) {
      let code: unknown; let detail: unknown;
      try { const result = await response.json() as { error?: unknown; detail?: unknown }; code = result.error; detail = result.detail; } catch { /* réponse sans détail */ }
      if (response.status === 409) {
        if (code === "revision_conflict") throw new Error("Conflit de révision : la configuration a changé. Votre proposition est conservée ; rechargez-la avant de poursuivre.");
        if (code === "engine_rejected") throw new Error(`Le moteur a refusé la configuration${typeof detail === "string" ? ` : ${detail}` : "."} Votre proposition est conservée.`);
        if (code === "idempotency_conflict") throw new Error("Conflit d’idempotence : cette clé est associée à un autre contenu. Votre proposition est conservée.");
        throw new Error("Conflit HTTP 409 : cause non précisée par l’API. Votre proposition est conservée.");
      }
      if (response.status === 429 && code === "idempotency_capacity") throw new Error("Capacité d’idempotence atteinte (10 000 intentions). Votre proposition est conservée ; une intervention sur la gestion du journal est nécessaire avant de nouvelles intentions.");
      if (response.status === 503) {
        const details: Record<string, string> = {
          audit_unavailable: "Audit indisponible.", status_unavailable: "État moteur indisponible.",
          unconfirmed: "Enregistrement non confirmé.", audit_uncertain: "Journal moteur incertain : configuration en lecture seule.", engine_unavailable: "Moteur indisponible."
        };
        const detail = typeof code === "string" ? details[code] : undefined;
        throw new Error(`${detail ?? "Service indisponible (HTTP 503)."} L’application peut être incertaine ; vérifiez l’état. Pour réessayer, conservez les mêmes champs et le même motif.`);
      }
      throw new Error(`Enregistrement refusé ou indisponible (HTTP ${response.status}). Votre proposition est conservée.`);
    }
    let result: ListenerStatus;
    try {
      // Validate both the observed status and its configuration before confirming.
      const text = await response.text();
      result = parseListenerStatus(parseExactJson(text), this.organization);
      if (result.mode !== mode || typeof result.audit_error === "string") throw new Error();
      if (BigInt(result.revision) !== BigInt(config.revision) + 1n || !sameListenerEntries(result.configuration, config)) throw new Error();
    } catch { throw new Error("Enregistrement non confirmé : son application est incertaine. Vérifiez l’état ; pour réessayer, conservez les mêmes champs et le même motif."); }
    this.previous = null;
    return result;
  }
}
