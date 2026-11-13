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
