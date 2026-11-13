/**
 * Public, declarative WPF request. It is not signed, not an identity proof,
 * and must never directly authorize a Windows adapter or update a policy.
 */
export type AdapterRequest = {
  version: 1;
  schema: "kermaria-adapter-request-v1";
  mode: "LAB_ONLY";
  organizationId: string;
  machineId: string;
  requestId: string;
  kind: "l2" | "l3";
  name: string;
  createdAt: string;
  expiresAt: string;
  attestation: "untrusted_request_only";
};
export type AdapterScope = {
  organizationId: string;
  machineId: string;
  enrollmentId: string;
};

export type AdapterImportContext = {
  selected: string;
  organization: string;
  enrollment: string;
  revision: number | undefined;
  canConfigure: boolean;
  pending: boolean;
  draft: string;
  configuration: Record<string, unknown> | null;
};

export function assertAdapterImportContext(start: AdapterImportContext, current: AdapterImportContext): void {
  if (JSON.stringify(start) !== JSON.stringify(current))
    throw new Error("Le poste, l’enrôlement, la révision ou le brouillon a changé pendant l’import.");
}

const id = (s: unknown): s is string =>
  typeof s === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(s);
const uuid = (s: unknown): s is string =>
  typeof s === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(s);

export function parseAdapterRequest(json: string, scope: AdapterScope, now: number): AdapterRequest {
  if (json.length < 20 || json.length > 4096) throw new Error("Demande trop volumineuse.");
  const item: unknown = JSON.parse(json);
  if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error("Document invalide.");
  const value = item as Record<string, unknown>;
  const keys = ["version", "schema", "mode", "organizationId", "machineId", "requestId",
    "kind", "name", "createdAt", "expiresAt", "attestation"];
  if (Object.keys(value).length !== keys.length || keys.some(k => !Object.hasOwn(value, k)) ||
    value.version !== 1 || value.schema !== "kermaria-adapter-request-v1" || value.mode !== "LAB_ONLY" ||
    !id(value.organizationId) || !id(value.machineId) ||
    value.organizationId !== scope.organizationId || value.machineId !== scope.machineId ||
    !uuid(value.requestId) || !["l2", "l3"].includes(String(value.kind)) ||
    typeof value.name !== "string" || value.name.length < 3 || value.name.length > 80 ||
    !/^[\p{L}\p{N} _.-]+$/u.test(value.name) ||
    value.attestation !== "untrusted_request_only" ||
    typeof value.createdAt !== "string" || typeof value.expiresAt !== "string") {
    throw new Error("Demande incorrecte ou concernant un autre poste.");
  }
  // WPF timestamps must carry an explicit timezone; local dates are ambiguous.
  const zonedTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-](?:0\d|1[0-3]):[0-5]\d|[+-]14:00)$/;
  if (!zonedTimestamp.test(value.createdAt) || !zonedTimestamp.test(value.expiresAt))
    throw new Error("Horodatage de demande incorrect.");
  const created = Date.parse(value.createdAt);
  const expires = Date.parse(value.expiresAt);
  if (!Number.isFinite(created) || !Number.isFinite(expires) ||
    created > now + 120_000 || created < now - 3_600_000 ||
    expires <= now || expires > created + 3_600_000) {
    throw new Error("Demande expirée ou période incorrecte.");
  }
  return value as AdapterRequest;
}

export function prepareAdapterDraft(
  current: Record<string, unknown>, scope: AdapterScope,
  request: AdapterRequest, newAdapterId: string, currentRevision: number, now: number = Date.now(),
  existingDraft: string = ""
): Record<string, unknown> {
  // A typed object is not proof of scope, freshness or authorization.
  // Revalidate at draft creation, even if file import validated earlier.
  const validRequest = parseAdapterRequest(JSON.stringify(request), scope, now);
  const config = current as { revision?: unknown; scope?: unknown; adapters?: unknown };
  if (!Number.isSafeInteger(currentRevision) || currentRevision < 1 || currentRevision >= Number.MAX_SAFE_INTEGER ||
    config.revision !== currentRevision || !config.scope || typeof config.scope !== "object" ||
    !Array.isArray(config.adapters) || config.adapters.length >= 32 || !uuid(newAdapterId)) {
    throw new Error("Configuration centrale courante indisponible.");
  }
  const sourceScope = config.scope as Record<string, unknown>;
  if (sourceScope.organization_id !== scope.organizationId ||
    sourceScope.machine_id !== scope.machineId ||
    sourceScope.enrollment_id !== scope.enrollmentId) {
    throw new Error("Enrôlement central différent.");
  }
  if (existingDraft.trim()) {
    let existing: unknown;
    try { existing = JSON.parse(existingDraft); }
    catch { throw new Error("Le brouillon contient des modifications ou du JSON invalide."); }
    if (JSON.stringify(existing) !== JSON.stringify({ ...current, revision: currentRevision + 1 }))
      throw new Error("Le brouillon contient des modifications : publiez-les ou rechargez-le avant l’import.");
  }
  if (config.adapters.some(a => !!a && typeof a === "object" &&
      String((a as { name?: unknown }).name).toLocaleLowerCase() === validRequest.name.toLocaleLowerCase())) {
    throw new Error("Une carte porte déjà ce nom.");
  }
  return {
    ...current,
    revision: currentRevision + 1,
    adapters: [...config.adapters, {
      id: newAdapterId,
      generation: currentRevision + 1,
      name: validRequest.name,
      kind: validRequest.kind
    }]
  };
}
