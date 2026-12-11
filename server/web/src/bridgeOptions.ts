import { isObject } from "./localHubAccountApi.ts";

type BridgeSegment = { vlanId: number; clients: { portId: number; kind: string; name: string }[] };
type Adapter = { interfaceId: string; name: string; state: string };
export type ExistingBridge = { vlanId: number; portId: number; interfaceId: string; trunk: BridgeTrunk | null;
  maxUnicastFramesPerSecond?: number | null;
  currentInterface: Adapter | null; segments: BridgeSegment[] };
export type BridgeOptions = { organizationId: string; hubId: string; accountRevision: string; policyRevision: string;
  policySha256: string; segments: BridgeSegment[]; interfaces: Adapter[]; existingBridges: ExistingBridge[] };
export type BridgeTrunk = { allowedVlans: number[]; nativeVlan: number | null };
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const port = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0 && value <= 0xffffffff;
export const validBridgeUnicastQuota = (value: unknown): value is number => port(value) && value <= 65536;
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
  function validateSegment(segment: unknown, allowEmpty: boolean) {
    if (!isObject(segment) || !port(segment.vlanId) || segment.vlanId > 4094 || vlans.has(segment.vlanId) ||
        !Array.isArray(segment.clients) || (!allowEmpty && segment.clients.length === 0) || segment.clients.length > 256) throw new Error("invalid_bridge_options");
    vlans.add(segment.vlanId);
    for (const client of segment.clients) {
      if (!isObject(client) || !port(client.portId) || ports.has(client.portId) ||
          !["account", "certificate"].includes(String(client.kind)) || typeof client.name !== "string" || !client.name || client.name.length > 256)
        throw new Error("invalid_bridge_options");
      ports.add(client.portId);
    }
  }
  for (const segment of value.segments) validateSegment(segment, false);
  const adapters = new Set<string>();
  const adapterValid = (value: unknown): value is Adapter => isObject(value) && guid(value.interfaceId) &&
    typeof value.name === "string" && value.name.length > 0 && value.name.length <= 256 && typeof value.state === "string";
  for (const adapter of value.interfaces) {
    if (!adapterValid(adapter) || adapters.has(adapter.interfaceId)) throw new Error("invalid_bridge_options");
    adapters.add(adapter.interfaceId);
  }
  const existing = value.existingBridges ?? [];
  if (!Array.isArray(existing) || existing.length > 16) throw new Error("invalid_bridge_options");
  for (const item of existing) {
    if (!isObject(item) || !port(item.vlanId) || item.vlanId > 4094 || !port(item.portId) || ports.has(item.portId) ||
        !guid(item.interfaceId) || adapters.has(item.interfaceId) ||
        item.maxUnicastFramesPerSecond != null && !validBridgeUnicastQuota(item.maxUnicastFramesPerSecond) ||
        item.currentInterface != null && (!adapterValid(item.currentInterface) || item.currentInterface.interfaceId !== item.interfaceId) ||
        !Array.isArray(item.segments) || item.segments.length === 0 || item.segments.length > 256) throw new Error("invalid_bridge_options");
    ports.add(item.portId);
    adapters.add(item.interfaceId);
    for (const segment of item.segments) validateSegment(segment, true);
    const covered = item.segments.map(segment => segment.vlanId);
    const trunk = item.trunk;
    if (!covered.includes(item.vlanId) || (trunk == null ? covered.length !== 1 :
      !isObject(trunk) || !Array.isArray(trunk.allowedVlans) || trunk.allowedVlans.length !== covered.length ||
      new Set(trunk.allowedVlans).size !== covered.length || !trunk.allowedVlans.every(vlan => covered.includes(vlan)) ||
      trunk.nativeVlan !== null && !covered.includes(trunk.nativeVlan))) throw new Error("invalid_bridge_options");
  }
  if (vlans.size > 256) throw new Error("invalid_bridge_options");
  return { ...value, existingBridges: existing } as BridgeOptions;
}

export function bridgeObserved(policy: unknown, ports: unknown, target: { organizationId: string; hubId: string; interfaceId: string;
  vlanId: number; trunk?: BridgeTrunk; portId?: number; removed?: boolean; revision: number; policySha256: string }): boolean {
  if (!isObject(policy) || policy.organizationId !== target.organizationId || policy.observationAvailable !== true ||
      policy.applicationState !== "applied" || policy.policyRevision !== String(target.revision) || policy.policySha256 !== target.policySha256) return false;
  if (!isObject(ports) || ports.available !== true || ports.source !== "engine_status" || !Array.isArray(ports.organizations)) return false;
  const rows = ports.organizations.filter((row: unknown) => isObject(row) && row.organizationId === target.organizationId && row.state === "observed");
  if (rows.length !== 1 || !isObject(rows[0].data) || !Array.isArray(rows[0].data.bridges)) return false;
  const bridges: unknown[] = rows[0].data.bridges;
  if (target.removed) return target.portId !== undefined && bridges.every(bridge => isObject(bridge) &&
    typeof bridge.hubId === "string" && port(bridge.portId) && guid(bridge.interfaceId) &&
    (bridge.interfaceId !== target.interfaceId && (bridge.hubId !== target.hubId || bridge.portId !== target.portId)));
  return bridges.some((bridge: unknown) => isObject(bridge) && bridge.hubId === target.hubId &&
    bridge.interfaceId === target.interfaceId && bridge.vlanId === target.vlanId && bridge.state === "open" &&
    (target.portId === undefined || bridge.portId === target.portId) &&
    (target.trunk === undefined ? bridge.trunk == null : isObject(bridge.trunk) && Array.isArray(bridge.trunk.allowedVlans) &&
      bridge.trunk.nativeVlan === target.trunk.nativeVlan && bridge.trunk.allowedVlans.length === target.trunk.allowedVlans.length &&
      new Set(bridge.trunk.allowedVlans).size === target.trunk.allowedVlans.length &&
      bridge.trunk.allowedVlans.every(vlan => target.trunk!.allowedVlans.includes(vlan))) &&
    isObject(bridge.counters) && bridge.counters.policyRevision === String(target.revision));
}
