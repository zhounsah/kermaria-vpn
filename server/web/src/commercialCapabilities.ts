export const commercialFeatureIds = ["updates", "ha", "diagnostics", "protocols", "clients", "ports", "network", "bridges", "radius"] as const;
export type CommercialFeatureId = typeof commercialFeatureIds[number];
export type CommercialFeature = { id: CommercialFeatureId; implementation: "available" | "unavailable"; runtime: "configured" | "unconfigured" | "unavailable"; qualification: "unverified"; reason?: string };

// Reject malformed responses instead of turning unknown data into a capability.
export function parseCommercialCapabilities(value: unknown): CommercialFeature[] {
  if (!value || typeof value !== "object") throw new Error("invalid capabilities");
  const record = value as { schema?: unknown; features?: unknown };
  if (record.schema !== 1 || !Array.isArray(record.features) || record.features.length > 64) throw new Error("invalid capabilities");
  const seen = new Set<string>();
  const result: CommercialFeature[] = [];
  for (const item of record.features) {
    if (!item || typeof item !== "object") throw new Error("invalid feature");
    const feature = item as Record<string, unknown>;
    if (typeof feature.id !== "string" || !/^[a-z][a-z0-9_-]{0,63}$/.test(feature.id) || seen.has(feature.id) ||
        !["available", "unavailable"].includes(feature.implementation as string) ||
        !["configured", "unconfigured", "unavailable"].includes(feature.runtime as string) || feature.qualification !== "unverified" ||
        (feature.reason !== undefined && (typeof feature.reason !== "string" || feature.reason.length > 1024))) throw new Error("invalid feature");
    seen.add(feature.id);
    if ((commercialFeatureIds as readonly string[]).includes(feature.id)) result.push(feature as CommercialFeature);
  }
  return result;
}

export async function readCommercialCapabilities(token: string, signal?: AbortSignal): Promise<CommercialFeature[]> {
  const response = await fetch("/api/v1/administration/capabilities", { cache: "no-store", credentials: "same-origin", headers: token ? { Authorization: `Bearer ${token}` } : {}, signal });
  if (!response.ok) throw new Error("capabilities unavailable");
  return parseCommercialCapabilities(await response.json());
}
