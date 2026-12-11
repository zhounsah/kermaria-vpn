import { isObject, type LocalMode } from "./localHubAccountApi.ts";
import { validBridgeUnicastQuota } from "./bridgeOptions.ts";

export type ManagedAttachment = { kind: "local" | "ad" | "ad_group" | "certificate"; identityId: string; groupSid?: string | null; groupDisplayName?: string | null; certificateDerBase64?: string | null; vlanId: number; sourceMac: string; allowedModes: LocalMode[]; neighborAddress?: string | null; joinedEthernet?: boolean; automaticMembership?: boolean; automaticBridgeMembership?: boolean; maxUnicastFramesPerSecond?: number | null };
export type AttachmentSnapshot = { revision: string; attachments: ManagedAttachment[]; groupMemberCounts?: Record<string, number> };
export type ManagedAttachmentApplication = { state: "applied" | "pending" | "not_configured" | "error"; reason: string; automaticBridgeAuthorizationRequired?: boolean };
export function readAttachmentApplication(value: unknown, organizationId: string, hubId: string, revision: string): ManagedAttachmentApplication {
  if (!isObject(value) || value.organizationId !== organizationId || value.hubId !== hubId || value.desiredRevision !== revision ||
      (value.state !== "applied" && value.state !== "pending" && value.state !== "not_configured" && value.state !== "error") ||
      typeof value.reason !== "string" || value.state === "applied" && value.reason !== "engine_attachments_match" ||
      value.automaticBridgeAuthorizationRequired !== undefined && typeof value.automaticBridgeAuthorizationRequired !== "boolean")
    throw new Error("invalid_attachment_application");
  return { state: value.state, reason: value.reason, automaticBridgeAuthorizationRequired: value.automaticBridgeAuthorizationRequired };
}
const fields = new Set(["kind", "identityId", "groupSid", "groupDisplayName", "certificateDerBase64", "vlanId", "sourceMac", "allowedModes", "neighborAddress", "joinedEthernet", "automaticMembership", "automaticBridgeMembership", "maxUnicastFramesPerSecond"]);
const sid = /^S-1-(?:\d+-)*\d+$/;
const mac = /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
function ipv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255) && Number(parts[0]) > 0 && Number(parts[0]) < 224 && value !== "255.255.255.255";
}
function validAttachmentFields(x: unknown, allowUnassignedMac: boolean): x is ManagedAttachment {
  if (!isObject(x) || Object.keys(x).some(k => !fields.has(k)) || !["local", "ad", "ad_group", "certificate"].includes(String(x.kind)) ||
      typeof x.identityId !== "string" || !x.identityId.trim() || x.identityId.length > 256 ||
      !Number.isInteger(x.vlanId) || Number(x.vlanId) < 1 || Number(x.vlanId) > 4094 ||
      !Array.isArray(x.allowedModes) || x.allowedModes.length < 1 || x.allowedModes.length > 2 || new Set(x.allowedModes).size !== x.allowedModes.length || x.allowedModes.some(m => m !== "l2" && m !== "l3") ||
      (x.joinedEthernet !== undefined && typeof x.joinedEthernet !== "boolean")) return false;
  if (x.maxUnicastFramesPerSecond != null && ((x.kind !== "local" && x.kind !== "ad") ||
      x.allowedModes.length !== 1 || x.allowedModes[0] !== "l2" ||
      !validBridgeUnicastQuota(x.maxUnicastFramesPerSecond))) return false;
  if (x.kind === "ad_group") return sid.test(x.identityId) && x.sourceMac === "" && x.allowedModes.length === 1 &&
    x.allowedModes[0] === "l2" && x.groupSid == null && x.certificateDerBase64 == null && x.neighborAddress == null &&
    (x.automaticMembership === undefined || typeof x.automaticMembership === "boolean") &&
    (x.automaticBridgeMembership === undefined || x.automaticBridgeMembership === false ||
      x.automaticBridgeMembership === true && x.automaticMembership === true && x.joinedEthernet === true) &&
    (x.groupDisplayName == null || typeof x.groupDisplayName === "string" && x.groupDisplayName.trim().length > 0 && x.groupDisplayName.length <= 1024);
  if (x.groupDisplayName != null || x.automaticMembership !== undefined && x.automaticMembership !== false ||
      x.automaticBridgeMembership !== undefined && x.automaticBridgeMembership !== false) return false;
  if (typeof x.sourceMac !== "string" || (!(allowUnassignedMac && x.sourceMac === "") &&
      (!mac.test(x.sourceMac) || (parseInt(x.sourceMac.slice(0, 2), 16) & 1) !== 0 || /^00(?::00){5}$/i.test(x.sourceMac)))) return false;
  if (x.kind === "ad" ? !sid.test(x.identityId) || x.groupSid != null && (typeof x.groupSid !== "string" || !sid.test(x.groupSid)) : x.groupSid != null) return false;
  if (x.kind === "certificate" ? typeof x.certificateDerBase64 !== "string" || x.certificateDerBase64.length < 4 || x.certificateDerBase64.length > 10924 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(x.certificateDerBase64) : x.certificateDerBase64 != null) return false;
  return x.allowedModes.includes("l3") ? typeof x.neighborAddress === "string" && ipv4(x.neighborAddress) : x.neighborAddress == null || x.neighborAddress === "";
}
export function validAttachment(x: unknown): x is ManagedAttachment { return validAttachmentFields(x, false); }
export function validAttachmentDraft(x: unknown): x is ManagedAttachment { return validAttachmentFields(x, true); }
export function readAttachmentSnapshot(value: unknown): AttachmentSnapshot {
  if (!isObject(value) || typeof value.revision !== "string" || !value.revision || !Array.isArray(value.attachments) || value.attachments.length > 1024 || !value.attachments.every(validAttachment)) throw new Error("invalid_snapshot");
  const groups = new Set(value.attachments.filter(row => row.kind === "ad_group").map(row => row.identityId));
  const counts = value.groupMemberCounts;
  if (counts === undefined && groups.size === 0) return { revision: value.revision, attachments: value.attachments };
  if (!isObject(counts) || Object.keys(counts).length !== groups.size || Object.entries(counts).some(([id, count]) =>
      !groups.has(id) || typeof count !== "number" || !Number.isSafeInteger(count) || count < 0 || count > 128)) throw new Error("invalid_snapshot");
  return { revision: value.revision, attachments: value.attachments, groupMemberCounts: counts as Record<string, number> };
}
export function sameAttachments(a: ManagedAttachment[], b: ManagedAttachment[]): boolean {
  const key = (row: ManagedAttachment) => JSON.stringify([row.kind, row.identityId, row.groupSid ?? null, row.groupDisplayName ?? null, row.certificateDerBase64 ?? null, row.vlanId, row.sourceMac.toLowerCase(), [...row.allowedModes].sort(), row.neighborAddress || null, row.joinedEthernet === true, row.automaticMembership === true, row.automaticBridgeMembership === true, row.maxUnicastFramesPerSecond ?? null]);
  if (a.length !== b.length) return false;
  const actual = b.map(key).sort();
  return a.map(key).sort().every((value, index) => value === actual[index]);
}

export function sameSavedAttachments(requested: ManagedAttachment[], saved: ManagedAttachment[], previous: ManagedAttachment[]): boolean {
  const key = (row: ManagedAttachment) => JSON.stringify([row.kind, row.identityId, row.certificateDerBase64 ?? null]);
  const current = new Map(saved.map(row => [key(row), row]));
  const earlier = new Map(previous.map(row => [key(row), row.sourceMac]));
  const expected = requested.map(row => {
    if (row.kind === "ad_group") return { ...row, groupDisplayName: current.get(key(row))?.groupDisplayName };
    if (row.sourceMac) return row;
    const id = key(row);
    const assigned = current.get(id)?.sourceMac;
    const address = earlier.get(id) ?? (assigned && /^[0-9a-f][26ae]:/i.test(assigned) ? assigned : "");
    return { ...row, sourceMac: address ?? "" };
  });
  return sameAttachments(expected, saved);
}
export const attachmentPath = (organizationId: string, hubId: string) => `/api/v1/policy-authoring/managed-attachments/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}`;
