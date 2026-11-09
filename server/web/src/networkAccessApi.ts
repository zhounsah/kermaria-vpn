export type Network = { id: string; name: string; vlanId: number; prefixIPv4: string };
export type Profile = { id: string; name: string; allNetworks: boolean; networkIds: string[] };
export type Assignment = { clientId: string; certificateSha256: string; profileId: string };
export type NetworkAccessConfiguration = { revision: number; networks: Network[]; profiles: Profile[]; assignments: Assignment[] };
export type NetworkAccessSnapshot = NetworkAccessConfiguration & { status: "unavailable_unconfigured" | "configured_not_applied" };

const url = "/api/v1/network-access/configuration";
const id = (s: unknown): s is string => typeof s === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(s);
const name = (s: unknown): s is string => typeof s === "string" && s.length <= 128 && s.trim() === s && s.length > 0 && !/[\u0000-\u001f\u007f-\u009f]/.test(s);
const unique = (v: string[]) => new Set(v).size === v.length;

function range(value: unknown): [number, number] | null {
  if (typeof value !== "string") return null;
  const match = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(value);
  if (!match) return null;
  const parts = match.slice(1, 5).map(Number), bits = Number(match[5]);
  if (parts.some((x, i) => x > 255 || String(x) !== match[i + 1]) || bits < 8 || bits > 32 || String(bits) !== match[5]) return null;
  const start = (((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3]);
  const size = 2 ** (32 - bits), end = start + size - 1;
  if (start % size !== 0) return null;
  const privateRanges = [[0x0a000000, 0x0affffff], [0xac100000, 0xac1fffff], [0xc0a80000, 0xc0a8ffff]];
  return privateRanges.some(([a, b]) => start >= a && end <= b) ? [start, end] : null;
}

export function validateNetworkAccess(c: NetworkAccessConfiguration): string | null {
  if (!c || !Number.isSafeInteger(c.revision) || c.revision < 0 || !Array.isArray(c.networks) || !Array.isArray(c.profiles) || !Array.isArray(c.assignments) || c.networks.length > 1024 || c.profiles.length > 1024 || c.assignments.length > 4096) return "Configuration invalide.";
  if (c.networks.some(n => !n || !id(n.id) || !name(n.name) || !Number.isInteger(n.vlanId) || n.vlanId < 1 || n.vlanId > 4094 || !range(n.prefixIPv4)) || !unique(c.networks.map(n => n.id)) || !unique(c.networks.map(n => String(n.vlanId)))) return "Réseaux invalides : vérifiez identifiants, noms, VLAN et préfixes IPv4 privés canoniques.";
  const ranges = c.networks.map(n => range(n.prefixIPv4)!).sort((a, b) => a[0] - b[0]);
  if (ranges.some((r, i) => i > 0 && r[0] <= ranges[i - 1][1])) return "Les préfixes réseau ne doivent pas se chevaucher.";
  const networks = new Set(c.networks.map(n => n.id));
  if (c.profiles.some(p => !p || !id(p.id) || !name(p.name) || typeof p.allNetworks !== "boolean" || !Array.isArray(p.networkIds) || p.networkIds.some(n => !networks.has(n)) || !unique(p.networkIds) || (p.allNetworks && p.networkIds.length > 0)) || !unique(c.profiles.map(p => p.id))) return "Profils invalides : vérifiez les identifiants et les réseaux sélectionnés.";
  const profiles = new Set(c.profiles.map(p => p.id));
  if (c.assignments.some(a => !a || !id(a.clientId) || typeof a.certificateSha256 !== "string" || !/^[a-fA-F0-9]{64}$/.test(a.certificateSha256) || !profiles.has(a.profileId)) || !unique(c.assignments.map(a => a.clientId)) || !unique(c.assignments.map(a => a.certificateSha256.toLowerCase()))) return "Affectations invalides : vérifiez client, certificat SHA-256, profil et doublons.";
  return null;
}

function snapshot(value: unknown): NetworkAccessSnapshot {
  const v = value as NetworkAccessSnapshot;
  if (!v || !["unavailable_unconfigured", "configured_not_applied"].includes(v.status) || validateNetworkAccess(v)) throw new Error("Réponse réseau invalide.");
  return v;
}

export class NetworkAccessRequests {
  private previous: { signature: string; key: string } | null = null;
  private readonly csrf: string;
  constructor(csrf: string) { this.csrf = csrf; }
  invalidate() { this.previous = null; }
  async read(): Promise<NetworkAccessSnapshot> {
    const response = await fetch(url, { credentials: "same-origin", cache: "no-store" });
    if (!response.ok) throw new Error(`Configuration réseau indisponible (HTTP ${response.status}).`);
    return snapshot(await response.json());
  }
  async save(configuration: NetworkAccessConfiguration, reason: string): Promise<NetworkAccessSnapshot> {
    const error = validateNetworkAccess(configuration);
    if (error) throw new Error(error);
    if (!this.csrf || reason !== reason.trim() || reason.length < 3 || reason.length > 200 || /[\u0000-\u001f\u007f-\u009f]/.test(reason)) throw new Error("Un motif valide de 3 à 200 caractères est obligatoire.");
    const body = JSON.stringify({ revision: configuration.revision, networks: configuration.networks, profiles: configuration.profiles, assignments: configuration.assignments });
    const signature = JSON.stringify([body, reason]);
    if (!this.previous || this.previous.signature !== signature) this.previous = { signature, key: crypto.randomUUID() };
    const response = await fetch(url, { method: "PUT", credentials: "same-origin", cache: "no-store", headers: { "Content-Type": "application/json", "X-KVPN-CSRF": this.csrf, "X-Action-Reason": reason, "Idempotency-Key": this.previous.key }, body });
    if (!response.ok) throw new Error(response.status === 409 ? "Conflit de révision ou de rejeu : rechargez la configuration avant de poursuivre." : `Enregistrement refusé ou indisponible (HTTP ${response.status}).`);
    const result = snapshot(await response.json());
    if (result.status !== "configured_not_applied" || result.revision !== configuration.revision + 1) throw new Error("Réponse d’enregistrement invalide.");
    this.invalidate();
    return result;
  }
}
