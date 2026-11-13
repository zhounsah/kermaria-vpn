export type HubProtocolRow = {
  id: string;
  authorizedProtocols: string[];
  runtimeVerified: false;
};

export type HubProtocolInventory = {
  version: 1;
  mode: "LAB_ONLY" | "ACTIVE_CANDIDATE";
  organization: string;
  source: "verified_signed_policy";
  policyRevision: string;
  policySha256: string;
  hubs: HubProtocolRow[];
};

// Defensive parsing: an administrative protocol view must not grant client
// permissions, invent a running provider, or merge another organization's hubs.
export function parseHubProtocols(input: unknown, organization: string): HubProtocolInventory {
  const obj = (value: unknown): value is Record<string, unknown> =>
    !!value && typeof value === "object" && !Array.isArray(value);
  const keys = (value: Record<string, unknown>, expected: string[]) =>
    Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key));
  const id = (value: unknown): value is string =>
    typeof value === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(value);
  const allowed = new Set(["kermaria", "wireguard", "ikev2", "openvpn", "sstp"]);
  if (!obj(input) ||
      !keys(input, ["version", "mode", "organization", "source", "policyRevision", "policySha256", "hubs"]) ||
      input.version !== 1 || !["LAB_ONLY", "ACTIVE_CANDIDATE"].includes(String(input.mode)) ||
      input.organization !== organization || !id(organization) ||
      input.source !== "verified_signed_policy" ||
      typeof input.policyRevision !== "string" ||
      !/^[1-9][0-9]{0,19}$/.test(input.policyRevision) ||
      BigInt(input.policyRevision) > 18446744073709551615n ||
      typeof input.policySha256 !== "string" || !/^[a-f0-9]{64}$/.test(input.policySha256) ||
      !Array.isArray(input.hubs) || input.hubs.length > 256) {
    throw new Error("État signé des protocoles de hubs indisponible.");
  }
  const seen = new Set<string>();
  for (const hub of input.hubs) {
    if (!obj(hub) || !keys(hub, ["id", "authorizedProtocols", "runtimeVerified"]) ||
        !id(hub.id) || seen.has(hub.id) || hub.runtimeVerified !== false ||
        !Array.isArray(hub.authorizedProtocols) || hub.authorizedProtocols.length > 5 ||
        hub.authorizedProtocols.some(p => typeof p !== "string" || !allowed.has(p)) ||
        new Set(hub.authorizedProtocols).size !== hub.authorizedProtocols.length) {
      throw new Error("Réponse de hub non authentifiée ou incohérente.");
    }
    seen.add(hub.id);
  }
  return input as HubProtocolInventory;
}

export async function loadHubProtocols(organization: string): Promise<HubProtocolInventory> {
  const response = await fetch("/api/v1/engine/hub-protocols", {
    credentials: "same-origin",
    cache: "no-store"
  });
  if (!response.ok) throw new Error("Lecture du moteur Rust indisponible.");
  const text = await response.text();
  if (text.length > 16384) throw new Error("Réponse du moteur trop grande.");
  return parseHubProtocols(JSON.parse(text), organization);
}