import { auditHeaders } from "./auditReason.ts";

export type IkeVersion = "ikev1" | "ikev2";
export type Cipher = "aes128" | "aes256";
export type Integrity = "sha1" | "sha256" | "sha384";
export type Group = "modp2048" | "modp3072" | "ecp256" | "ecp384";
export type ManualProfile = {
  mode: "manual";
  ike_cipher: Cipher; ike_integrity: Integrity; ike_group: Group; ike_lifetime_seconds: number;
  esp_cipher: Cipher; esp_integrity: Integrity; esp_pfs_group: Group | null; esp_lifetime_seconds: number;
};
export type TunnelConfiguration = {
  tunnel_id: string;
  local_address: string;
  wan_interface: string;
  remote_endpoint: string;
  local_ike_port?: number;
  local_natt_port?: number;
  local_identity: string | null;
  remote_identity: string | null;
  request_id_base: number;
  ike_version: IkeVersion;
  authentication: { type: "pre_shared_key"; credential: string } | { type: "certificate"; certificate: string; remote_ca: string };
  network: { mode: "policy_based" } | { mode: "route_based"; interface_id: number; tunnel_address: string | null; manual_routes: boolean };
  local_subnets: string[];
  remote_subnets: string[];
  profile: { mode: "auto" } | ManualProfile;
  mtu: number | null;
  mss: number | null;
};
export type TunnelDraft = { label: string; configuration: TunnelConfiguration; configurationSha256: string; hasPreSharedKey: boolean };
export type TunnelSnapshot = { revision: number; tunnels: TunnelDraft[] };
export type IpsecGrant = { tunnelId: string; configurationSha256: string };
export type IpsecPolicyEdit = { tunnelId: string; grant: IpsecGrant | null; draftRevision?: number };

export const tunnelIdIsValid = (id: unknown): id is string => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(id);
const digestIsValid = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

export class SiteToSiteError extends Error {
  constructor(readonly status: number, readonly code = "") { super(`HTTP ${status}`); }
}

async function requestSiteToSite(token: string, query: URLSearchParams, init: RequestInit = {}): Promise<TunnelSnapshot> {
  const response = await fetch(`/api/v1/site-to-site?${query}`, {
    ...init, cache: "no-store", credentials: "same-origin",
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...init.headers },
  });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new SiteToSiteError(response.status, typeof error?.error === "string" ? error.error : "");
  }
  const snapshot = await response.json() as TunnelSnapshot;
  if (!snapshot || !Number.isSafeInteger(snapshot.revision) || snapshot.revision < 0 || !Array.isArray(snapshot.tunnels) ||
      snapshot.tunnels.some(draft => !draft || typeof draft.label !== "string" || !tunnelIdIsValid(draft.configuration?.tunnel_id) || !digestIsValid(draft.configurationSha256))) {
    throw new Error("invalid_site_to_site_response");
  }
  return snapshot;
}

export type RuntimeState = "inactive" | "negotiating" | "established" | "partial" | "unavailable";
export type RuntimeTunnel = {
  tunnelId: string; configurationSha256?: string | null; state: RuntimeState;
  uptimeSeconds?: number | null; bytesIn?: string | null; bytesOut?: string | null;
};
export type RuntimeSnapshot = { available: boolean; error?: string; ownerNode?: string | null; engineState?: "stopped" | "running"; tunnels: RuntimeTunnel[] };

export function canDeactivateTunnel(runtime: RuntimeSnapshot | null | undefined, tunnel: RuntimeTunnel | undefined): boolean {
  return !!runtime?.available && !!tunnel?.configurationSha256 &&
    (["negotiating", "established", "partial"].includes(tunnel.state) ||
      (runtime.engineState === "stopped" && tunnel.state === "unavailable"));
}

export async function readTunnelRuntime(token: string, organizationId: string, signal?: AbortSignal): Promise<RuntimeSnapshot> {
  const query = new URLSearchParams({ organizationId });
  const response = await fetch(`/api/v1/site-to-site/runtime?${query}`, {
    signal, cache: "no-store", credentials: "same-origin", headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!response.ok) throw new SiteToSiteError(response.status);
  const data: unknown = await response.json();
  if (!data || typeof data !== "object") throw new Error("invalid_site_to_site_runtime");
  const snapshot = data as RuntimeSnapshot;
  const optionalString = (value: unknown) => value == null || typeof value === "string";
  const counter = (value: unknown) => value == null || (typeof value === "string" && /^\d+$/.test(value));
  const states: RuntimeState[] = ["inactive", "negotiating", "established", "partial", "unavailable"];
  if (typeof snapshot.available !== "boolean" || (snapshot.error !== undefined && typeof snapshot.error !== "string") ||
      !optionalString(snapshot.ownerNode) || !Array.isArray(snapshot.tunnels) ||
      snapshot.tunnels.some(tunnel => !tunnel || !tunnelIdIsValid(tunnel.tunnelId) ||
        (tunnel.configurationSha256 != null && !digestIsValid(tunnel.configurationSha256)) ||
        !states.includes(tunnel.state) || (tunnel.uptimeSeconds != null && (!Number.isSafeInteger(tunnel.uptimeSeconds) || tunnel.uptimeSeconds < 0)) ||
        !counter(tunnel.bytesIn) || !counter(tunnel.bytesOut)) ||
      new Set(snapshot.tunnels.map(tunnel => tunnel.tunnelId)).size !== snapshot.tunnels.length) {
    throw new Error("invalid_site_to_site_runtime");
  }
  return snapshot;
}

export async function changeTunnelRuntime(token: string, organizationId: string, tunnelId: string, configurationSha256: string, action: "activate" | "deactivate", reason: string): Promise<void> {
  if (!tunnelIdIsValid(tunnelId) || !digestIsValid(configurationSha256)) throw new Error("invalid_site_to_site_runtime_command");
  const response = await fetch(`/api/v1/site-to-site/runtime/${encodeURIComponent(tunnelId)}/${action}`, {
    method: "POST", cache: "no-store", credentials: "same-origin",
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), "Content-Type": "application/json", ...auditHeaders(reason) },
    body: JSON.stringify({ organizationId, configurationSha256 }),
  });
  if (!response.ok) {
    const fault = await response.json().catch(() => null);
    throw new SiteToSiteError(response.status, typeof fault?.error === "string" ? fault.error : "");
  }
  const result: unknown = await response.json();
  if (!result || typeof result !== "object" || (result as { accepted?: unknown }).accepted !== true) throw new Error("invalid_site_to_site_runtime_command_response");
}

export function readTunnelDrafts(token: string, organizationId: string, signal?: AbortSignal) {
  return requestSiteToSite(token, new URLSearchParams({ organizationId }), { signal });
}

export function saveTunnelDraft(token: string, organizationId: string, revision: number, label: string, configuration: TunnelConfiguration, reason: string, expectedTunnelSha256: string | null, preSharedKey?: string) {
  return requestSiteToSite(token, new URLSearchParams(), {
    method: "PUT", headers: { "Content-Type": "application/json", ...auditHeaders(reason) },
    body: JSON.stringify({ organizationId, revision, label, configuration, expectedTunnelSha256, ...(preSharedKey === undefined ? {} : { preSharedKey }) }),
  });
}

export async function downloadTunnelDraft(token: string, organizationId: string, draft: TunnelDraft) {
  const tunnelId = draft.configuration.tunnel_id;
  const query = new URLSearchParams({ organizationId, tunnelId, configurationSha256: draft.configurationSha256 });
  const response = await fetch(`/api/v1/site-to-site/document?${query}`, {
    cache: "no-store", credentials: "same-origin", headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!response.ok) throw new SiteToSiteError(response.status);
  const document = await response.blob();
  const actual = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", await document.arrayBuffer())), value => value.toString(16).padStart(2, "0")).join("");
  if (actual !== draft.configurationSha256) throw new Error("ipsec_configuration_hash_mismatch");
  const url = URL.createObjectURL(document);
  const link = window.document.createElement("a");
  link.href = url; link.download = `${tunnelId}.json`; link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function deleteTunnelDraft(token: string, organizationId: string, revision: number, tunnelId: string, reason: string) {
  return requestSiteToSite(token, new URLSearchParams({ organizationId, tunnelId, revision: String(revision) }), {
    method: "DELETE", headers: auditHeaders(reason),
  });
}

export function editIpsecGrant(current: IpsecGrant[] | undefined, edit: IpsecPolicyEdit): IpsecGrant[] {
  if (!tunnelIdIsValid(edit.tunnelId) || (edit.grant && (edit.grant.tunnelId !== edit.tunnelId || !digestIsValid(edit.grant.configurationSha256)))) {
    throw new Error("invalid_ipsec_grant");
  }
  const grants = current ?? [];
  const previous = grants.find(grant => grant.tunnelId === edit.tunnelId);
  if (edit.grant ? previous?.configurationSha256 === edit.grant.configurationSha256 : !previous) throw new Error("unchanged_ipsec_grant");
  const next = grants.filter(grant => grant.tunnelId !== edit.tunnelId);
  if (edit.grant) next.push(edit.grant);
  return next;
}
