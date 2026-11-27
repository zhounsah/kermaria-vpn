import { isObject } from "./localHubAccountApi.ts";

export type BridgeOptions = { organizationId: string; hubId: string; accountRevision: string; policyRevision: string;
  policySha256: string; segments: { vlanId: number; clients: { portId: number; kind: string; name: string }[] }[];
  interfaces: { interfaceId: string; name: string; state: string }[] };
export type BridgeTrunk = { allowedVlans: number[]; nativeVlan: number | null };
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const port = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0 && value <= 0xffffffff;
const guid = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value) && value !== "00000000-0000-0000-0000-000000000000";

export function parseBridgeOptions(value: unknown, organizationId: string, hubId: string): BridgeOptions {
  if (!isObject(value) || value.organizationId !== organizationId || value.hubId !== hubId ||
      typeof value.accountRevision !== "string" || !/^(0|[1-9][0-9]*)$/.test(value.accountRevision) ||
      typeof value.policyRevision !== "string" || !/^[1-9][0-9]*$/.test(value.policyRevision) ||
      !Number.isSafeInteger(Number(value.policyRevision)) || !digest(value.policySha256) ||
      !Array.isArray(value.segments) || value.segments.length > 256 || !Array.isArray(value.interfaces) || value.interfaces.length > 1024)
    throw new Error("invalid_bridge_options");
  const vlans = new Set<number>();
  const ports = new Set<number>();
  for (const segment of value.segments) {
    if (!isObject(segment) || !port(segment.vlanId) || segment.vlanId > 4094 || vlans.has(segment.vlanId) ||
        !Array.isArray(segment.clients) || segment.clients.length < 1 || segment.clients.length > 256) throw new Error("invalid_bridge_options");
    vlans.add(segment.vlanId);
    for (const client of segment.clients) {
      if (!isObject(client) || !port(client.portId) || ports.has(client.portId) ||
          !["account", "certificate"].includes(String(client.kind)) || typeof client.name !== "string" || !client.name || client.name.length > 256)
        throw new Error("invalid_bridge_options");
      ports.add(client.portId);
    }
  }
  const adapters = new Set<string>();
  for (const adapter of value.interfaces) {
    if (!isObject(adapter) || !guid(adapter.interfaceId) || adapters.has(adapter.interfaceId) ||
        typeof adapter.name !== "string" || !adapter.name || adapter.name.length > 256 || typeof adapter.state !== "string")
      throw new Error("invalid_bridge_options");
    adapters.add(adapter.interfaceId);
  }
  return value as BridgeOptions;
}

export function bridgeObserved(policy: unknown, ports: unknown, target: { organizationId: string; hubId: string; interfaceId: string;
  vlanId: number; trunk?: BridgeTrunk; revision: number; policySha256: string }): boolean {
  if (!isObject(policy) || policy.organizationId !== target.organizationId || policy.observationAvailable !== true ||
      policy.applicationState !== "applied" || policy.policyRevision !== String(target.revision) || policy.policySha256 !== target.policySha256) return false;
  if (!isObject(ports) || ports.available !== true || ports.source !== "engine_status" || !Array.isArray(ports.organizations)) return false;
  const rows = ports.organizations.filter((row: unknown) => isObject(row) && row.organizationId === target.organizationId && row.state === "observed");
  if (rows.length !== 1 || !isObject(rows[0].data) || !Array.isArray(rows[0].data.bridges)) return false;
  return rows[0].data.bridges.some((bridge: unknown) => isObject(bridge) && bridge.hubId === target.hubId &&
    bridge.interfaceId === target.interfaceId && bridge.vlanId === target.vlanId && bridge.state === "open" &&
    (target.trunk === undefined ? bridge.trunk == null : isObject(bridge.trunk) && Array.isArray(bridge.trunk.allowedVlans) &&
      bridge.trunk.nativeVlan === target.trunk.nativeVlan && bridge.trunk.allowedVlans.length === target.trunk.allowedVlans.length &&
      new Set(bridge.trunk.allowedVlans).size === target.trunk.allowedVlans.length &&
      bridge.trunk.allowedVlans.every(vlan => target.trunk!.allowedVlans.includes(vlan))) &&
    isObject(bridge.counters) && bridge.counters.policyRevision === String(target.revision));
}
