// Observations arrive every 30 seconds. Persisted observations expire.
export function currentManagedObservation(online: boolean, receivedAt: string | null,
  observedAt: string | null, desiredRevision: number | undefined, observedRevision: number | undefined,
  now = Date.now()): boolean {
  if (!online || desiredRevision === undefined || desiredRevision !== observedRevision) return false;
  return [receivedAt, observedAt].every(value => {
    const at = value === null ? NaN : Date.parse(value);
    return Number.isFinite(at) && now - at >= -5000 && now - at <= 75000;
  });
}

// The API journal records an operation receipt; a recent agent observation is
// independently required to describe the current machine state as applied.
export function managedRevisionStatus(desiredRevision: number | undefined, journalRevision: number | null,
  observation: { appliedRevision: number | null; status: string } | null): string {
  if (!Number.isSafeInteger(desiredRevision) || (desiredRevision ?? 0) < 1 || !observation)
    return "Application actuelle non confirmée";
  if (observation.appliedRevision !== journalRevision)
    return "Révisions du journal et du poste incohérentes";
  if (observation.status === "failed") return "Application en échec";
  if (observation.status === "pending" || observation.status === "requested") return "Application en attente";
  if (observation.status !== "applied") return "Application actuelle non confirmée";
  if (journalRevision !== desiredRevision) return "Révision demandée en attente d’application";
  return `Révision ${desiredRevision} confirmée par le poste`;
}
