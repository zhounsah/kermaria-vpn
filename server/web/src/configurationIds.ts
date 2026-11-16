// IDs are opaque stable references. Display names never become network identities.
export function createConfigurationId(prefix: string, existing: ReadonlyArray<{ id?: unknown }>): string {
  if (!/^[A-Za-z][A-Za-z0-9-]{0,31}$/.test(prefix)) throw new Error("Invalid identifier prefix");
  const used = new Set(existing.map(row => row.id));
  for (let attempt = 0; attempt < 8; attempt++) {
    const id = `${prefix}-${crypto.randomUUID()}`;
    if (/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(id) && !used.has(id)) return id;
  }
  throw new Error("Unable to allocate a unique identifier. Retry the operation.");
}
