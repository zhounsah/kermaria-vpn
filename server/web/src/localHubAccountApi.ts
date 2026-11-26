export type LocalHubScope = { organizationId: string; hubId: string; revision: string };
export type LocalMode = "l2" | "l3";
export type LocalRules = { allowModes: string[]; denyModes: string[] };
export type LocalGroup = LocalRules & { id: string; name: string };
export type LocalAccount = LocalRules & {
  username: string;
  enabled: boolean;
  groupIds: string[];
  subjectId: string;
  effective: { mode: LocalMode; allowed: boolean; sources: string[] }[];
};
export type LocalHubSnapshot = { revision: string; groups: LocalGroup[]; accounts: LocalAccount[] };
export type LocalNetworkSelection = { revision: string; vlanId: number | null; defaultGroupId: string | null; applyNewAccounts: boolean; canApplyNewAccounts: boolean };

export const localHubAccountsPath = (organizationId: string, hubId: string) =>
  `/api/v1/local-hub-accounts/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}`;
export const localNetworkPath = (organizationId: string, hubId: string) =>
  `/api/v1/policy-authoring/local-network/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}`;

export const isObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const strings = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === "string");
const rules = (value: Record<string, unknown>) => strings(value.allowModes) && strings(value.denyModes);

export function validLocalHubSnapshot(value: unknown): value is LocalHubSnapshot {
  return isObject(value) && typeof value.revision === "string" && Array.isArray(value.groups) && Array.isArray(value.accounts)
    && value.groups.every((group: unknown) => isObject(group) && typeof group.id === "string" && typeof group.name === "string" && rules(group))
    && value.accounts.every((account: unknown) => isObject(account) && typeof account.username === "string"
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
  if (group !== null && (typeof group !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(group)) ||
    typeof apply !== "boolean" || apply && (group === null || value.vlanId === null)) throw new Error("invalid_local_network");
  return { revision: value.revision, vlanId: value.vlanId, defaultGroupId: group, applyNewAccounts: apply,
    canApplyNewAccounts: apply && value.canApplyNewAccounts === true };
}

export async function readLocalNetwork(path: string, token: string, signal?: AbortSignal): Promise<LocalNetworkSelection> {
  const response = await fetch(path, { credentials: "same-origin", cache: "no-store", signal,
    headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return readLocalNetworkSelection(await response.json());
}
