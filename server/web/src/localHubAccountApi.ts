export type LocalHubScope = { organizationId: string; hubId: string; revision: string };
export type LocalMode = "l2" | "l3";
export type LocalRules = { allowModes: string[]; denyModes: string[] };
export type LocalGroup = LocalRules & { id: string; name: string };
export type LocalAccount = LocalRules & {
  username: string;
  fullName?: string | null;
  description?: string | null;
  authenticationType?: "radius" | "certificate_password" | "signed_certificate" | null;
  radiusUsername?: string | null;
  clientCertificateSha256?: string | null;
  signedCertificate?: { authoritySha256: string; commonName: string } | null;
  enabled: boolean;
  groupIds: string[];
  subjectId: string;
  effective: { mode: LocalMode; allowed: boolean; sources: string[] }[];
};
export type LocalHubSnapshot = { revision: string; groups: LocalGroup[]; accounts: LocalAccount[] };
export type LocalNetworkSelection = { revision: string; vlanId: number | null; defaultGroupId: string | null;
  applyNewAccounts: boolean; createSegment: boolean; canApplyNewAccounts: boolean };

export const localHubAccountsPath = (organizationId: string, hubId: string) =>
  `/api/v1/local-hub-accounts/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}`;
export const localNetworkPath = (organizationId: string, hubId: string) =>
  `/api/v1/policy-authoring/local-network/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}`;

export const isObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === "string");
const rules = (value: Record<string, unknown>) => strings(value.allowModes) && strings(value.denyModes);
const optionalText = (value: unknown, limit: number) => value == null || (typeof value === "string" && value.length > 0 && value.length <= limit);

export function validLocalHubSnapshot(value: unknown): value is LocalHubSnapshot {
  return isObject(value) && typeof value.revision === "string" && Array.isArray(value.groups) && Array.isArray(value.accounts)
    && value.groups.every((group: unknown) => isObject(group) && typeof group.id === "string" && typeof group.name === "string" && rules(group))
    && value.accounts.every((account: unknown) => isObject(account) && typeof account.username === "string"
      && optionalText(account.fullName, 128) && optionalText(account.description, 512)
      && (account.authenticationType == null || account.authenticationType === "radius" ||
        account.authenticationType === "certificate_password" || account.authenticationType === "signed_certificate")
      && (account.authenticationType === "radius" ? optionalText(account.radiusUsername, 253) : account.radiusUsername == null)
      && (account.authenticationType === "certificate_password"
        ? typeof account.clientCertificateSha256 === "string" && /^[a-f0-9]{64}$/.test(account.clientCertificateSha256)
        : account.clientCertificateSha256 == null)
      && (account.authenticationType === "signed_certificate"
        ? isObject(account.signedCertificate) && typeof account.signedCertificate.authoritySha256 === "string" &&
          /^[a-f0-9]{64}$/.test(account.signedCertificate.authoritySha256) && typeof account.signedCertificate.commonName === "string" &&
          account.signedCertificate.commonName.length > 0 && account.signedCertificate.commonName.length <= 128
        : account.signedCertificate == null)
      && typeof account.enabled === "boolean" && strings(account.groupIds) && rules(account) && typeof account.subjectId === "string"
      && Array.isArray(account.effective) && account.effective.every((entry: unknown) => isObject(entry)
        && (entry.mode === "l2" || entry.mode === "l3") && typeof entry.allowed === "boolean" && strings(entry.sources)));
}

export async function readLocalHubAccounts(path: string, token: string, signal?: AbortSignal): Promise<LocalHubSnapshot> {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", signal,
    headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const data: unknown = await response.json();
  if (!validLocalHubSnapshot(data)) throw new Error("Invalid local account response");
  return data;
}

export function readLocalNetworkSelection(value: unknown): LocalNetworkSelection {
  if (!isObject(value) || typeof value.revision !== "string" || !/^\d+$/.test(value.revision) ||
    value.vlanId !== null && (typeof value.vlanId !== "number" || !Number.isInteger(value.vlanId) ||
      value.vlanId < 1 || value.vlanId > 4094)) throw new Error("invalid_local_network");
  const group = value.defaultGroupId ?? null;
  const apply = value.applyNewAccounts ?? false;
  const create = value.createSegment ?? false;
  if (group !== null && (typeof group !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(group)) ||
    typeof apply !== "boolean" || typeof create !== "boolean" || (apply || create) && value.vlanId === null)
    throw new Error("invalid_local_network");
  return { revision: value.revision, vlanId: value.vlanId, defaultGroupId: group, applyNewAccounts: apply, createSegment: create,
    canApplyNewAccounts: apply && value.canApplyNewAccounts === true };
}

export async function readLocalNetwork(path: string, token: string, signal?: AbortSignal): Promise<LocalNetworkSelection> {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", signal,
    headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return readLocalNetworkSelection(await response.json());
}

export type PolicyDifference = { subjectId: string; username: string | null; mode: "l2" | "l3"; change: "add" | "remove" };
export type PolicyApplication = { desiredRevision: string; state: "applied" | "pending"; observationState?: "not_configured" | "error" | "observed"; reason: string; policyRevision: string | null; policySha256: string | null; differences: PolicyDifference[] };
const decimal = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v);
export function validApplication(v: unknown): v is PolicyApplication {
  if (!isObject(v) || !decimal(v.desiredRevision) || !Array.isArray(v.differences) || v.differences.length > 768 ||
      !v.differences.every((d: unknown) => isObject(d) && typeof d.subjectId === "string" && /^local:[0-9a-f]{32}$/.test(d.subjectId) &&
        (d.username === null || typeof d.username === "string") && (d.mode === "l2" || d.mode === "l3") && (d.change === "add" || d.change === "remove")))
    return false;
  if (v.reason === "engine_policy_unavailable")
    return v.state === "pending" && v.policyRevision === null && v.policySha256 === null && v.differences.length === 0 &&
      (v.observationState === undefined || v.observationState === "not_configured" || v.observationState === "error");
  return (v.observationState === undefined || v.observationState === "observed") && decimal(v.policyRevision) && v.policyRevision !== "0" &&
    typeof v.policySha256 === "string" && /^[0-9a-f]{64}$/.test(v.policySha256) &&
    (v.state === "applied" && v.reason === "engine_rights_match" && v.differences.length === 0 ||
      v.state === "pending" && v.reason === "signed_rights_differ" && v.differences.length > 0);
}
