import { isObject } from "./localHubAccountApi.ts";

export type AdUser = { subjectId: string; principal: string; displayName: string; enabled: boolean };
export type AdGroup = { groupSid: string; displayName: string };
export type DirectoryGroupMember = { subjectId: string; principal: string; displayName: string; sourceMac: string };
function adSid(value: unknown): value is string {
  if (typeof value !== "string" || !/^S-1-5-21-(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*)){3}$/.test(value)) return false;
  return value.slice(9).split("-").every(part => Number(part) <= 0xffffffff);
}
const name = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0 && v.length <= 1024;
export function readDirectoryGroupMembers(value: unknown, scope: { organizationId: string; hubId: string; groupSid: string; revision: string }): DirectoryGroupMember[] {
  if (!isObject(value) || value.organizationId !== scope.organizationId || value.hubId !== scope.hubId ||
      value.groupSid !== scope.groupSid || value.revision !== scope.revision || !Array.isArray(value.members) || value.members.length > 128 ||
      !value.members.every(member => isObject(member) && adSid(member.subjectId) && name(member.principal) && name(member.displayName) &&
        typeof member.sourceMac === "string" && /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(member.sourceMac) &&
        (parseInt(member.sourceMac.slice(0, 2), 16) & 1) === 0 && !/^00(?::00){5}$/.test(member.sourceMac)) ||
      new Set(value.members.map(member => member.subjectId)).size !== value.members.length) throw new Error("invalid_directory_group_members");
  return value.members as DirectoryGroupMember[];
}
export function parseAdResults(value: unknown, organizationId: string, kind: "users"): AdUser[];
export function parseAdResults(value: unknown, organizationId: string, kind: "groups"): AdGroup[];
export function parseAdResults(value: unknown, organizationId: string, kind: "users" | "groups"): AdUser[] | AdGroup[] {
  if (!isObject(value) || value.available !== true || value.source !== "active_directory" || value.organizationId !== organizationId || value.authorizationCreated !== false) throw new Error("invalid_directory_response");
  const rows = value[kind];
  if (!Array.isArray(rows) || rows.length > 1000) throw new Error("invalid_directory_response");
  if (kind === "users") {
    if (!rows.every(row => isObject(row) && adSid(row.subjectId) && name(row.principal) && typeof row.displayName === "string" && row.displayName.length <= 1024 && typeof row.enabled === "boolean") || new Set(rows.map(row => row.subjectId)).size !== rows.length) throw new Error("invalid_directory_response");
    return rows as AdUser[];
  }
  if (!rows.every(row => isObject(row) && adSid(row.groupSid) && name(row.displayName)) || new Set(rows.map(row => row.groupSid)).size !== rows.length) throw new Error("invalid_directory_response");
  return rows as AdGroup[];
}
