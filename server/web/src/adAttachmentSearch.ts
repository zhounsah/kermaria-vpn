import { isObject } from "./localHubAccountApi.ts";

export type AdUser = { subjectId: string; principal: string; displayName: string; enabled: boolean };
export type AdGroup = { groupSid: string; displayName: string };
function adSid(value: unknown): value is string {
  if (typeof value !== "string" || !/^S-1-5-21-(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*)){3}$/.test(value)) return false;
  return value.slice(9).split("-").every(part => Number(part) <= 0xffffffff);
}
const name = (v: unknown): v is string => typeof v === "string" && v.trim().length > 0 && v.length <= 1024;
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
