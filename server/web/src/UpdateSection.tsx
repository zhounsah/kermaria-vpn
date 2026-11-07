import { useEffect, useRef, useState } from "react";
import { listEnrollments } from "./api";
import { UpdatePanel, type UpdateSnapshot } from "./UpdatePanel";

type Status = { catalogRevision: number | null; catalogStatus?: string; packages: { version: string; sha256: string; status: "quarantined" | "revoked" }[]; rollouts: { rolloutId: string; version: string; status: string; targetVerification: string }[]; clientResults: { status: string } };

// Le navigateur ne décide pas de la confiance ; le serveur valide signatures et droits.
export function UpdateSection({ csrf, organization, canManage }: { csrf: string; organization: string; canManage: boolean }) {
  const [snapshot, setSnapshot] = useState<UpdateSnapshot | null>(null);
  const [revision, setRevision] = useState<number | null>(null);
  const [error, setError] = useState("");
  const keys = useRef(new Map<string, string>());
  const requestId = useRef(0);
  function keyFor(operation: string) { let key = keys.current.get(operation); if (!key) { key = crypto.randomUUID(); keys.current.set(operation, key); } return key; }
  async function refresh() {
    const current = ++requestId.current;
    const [response, enrolled] = await Promise.all([fetch("/api/v1/updates/status", { cache: "no-store" }), listEnrollments(csrf, organization)]);
    if (!response.ok) throw new Error("unavailable");
    const status = await response.json() as Status;
    if (!status || !(status.catalogRevision === null || Number.isSafeInteger(status.catalogRevision) && status.catalogRevision > 0) || !Array.isArray(status.packages) || status.packages.length > 256 || !Array.isArray(status.rollouts) || status.rollouts.length > 4096 || status.rollouts.some(r => !r || !/^[0-9a-f-]{36}$/i.test(r.rolloutId) || !/^[A-Za-z0-9.-]{1,64}$/.test(r.version) || r.status !== "planned" || r.targetVerification !== "unavailable") || !status.clientResults || status.clientResults.status !== "unavailable" || status.packages.some(p => !p || !/^[A-Za-z0-9.-]{1,64}$/.test(p.version) || !/^[0-9a-f]{64}$/.test(p.sha256) || !["quarantined", "revoked"].includes(p.status))) throw new Error("unexpected");
    const ids = new Map<string, number>();
    for (const entry of enrolled.enrollments) if (entry.lastConfirmedState === "applied") ids.set(entry.clientId, (ids.get(entry.clientId) ?? 0) + 1);
    const clients = enrolled.enrollments.filter(e => e.lastConfirmedState === "applied" && ids.get(e.clientId) === 1).map(e => ({ id: e.clientId, state: e.clientSession === "connected" ? "connecté observé" : e.clientSession === "not_observed" ? "non observé" : "indisponible", version: null }));
    if (current !== requestId.current) return;
    setRevision(status.catalogRevision); setSnapshot({ releases: status.packages, clients, results: [], resultsAvailable: false, rollouts: status.rollouts }); setError("");
  }
  useEffect(() => { let active = true; setSnapshot(null); void refresh().catch(() => { if (active) setError("Service de mises à jour indisponible."); }); return () => { active = false; requestId.current++; }; }, [csrf, organization]);
  async function post(url: string, body: BodyInit, type: string, reason: string, key: string) {
    const response = await fetch(url, { method: "POST", headers: { "X-KVPN-CSRF": csrf, "Content-Type": type, "X-Action-Reason": reason, "Idempotency-Key": key }, body, cache: "no-store" });
    if (response.status !== 200 && response.status !== 201) throw new Error("refused");
    return response.json();
  }
  async function publish(catalog: File, msi: File, version: string, reason: string) {
    if (catalog.size > 256 * 1024 || !/^[A-Za-z0-9.-]{1,64}$/.test(version)) throw new Error("invalid");
    const text = await catalog.text();
    const envelope = JSON.parse(text) as { payload?: string; signature?: string };
    if (!envelope || typeof envelope.payload !== "string" || typeof envelope.signature !== "string") throw new Error("invalid");
    const raw = Uint8Array.from(atob(envelope.payload), c => c.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw)) as { revision?: number };
    if (!Number.isSafeInteger(payload.revision) || (payload.revision ?? 0) <= 0) throw new Error("invalid");
    const prefix = JSON.stringify([organization, text, msi.name, msi.size, msi.lastModified, version, reason]);
    const catalogResult = await post("/api/v1/updates/catalogs", text, "application/json", reason, keyFor("catalog:" + JSON.stringify([organization, text, reason])));
    if (catalogResult.organization !== organization || catalogResult.revision !== payload.revision || catalogResult.status !== "stored") throw new Error("unexpected");
    const packageResult = await post(`/api/v1/updates/packages/${encodeURIComponent(version)}?catalogRevision=${payload.revision}`, msi, "application/octet-stream", reason, keyFor("package:" + prefix));
    if (packageResult.version !== version || packageResult.catalogRevision !== payload.revision || packageResult.status !== "quarantined") throw new Error("unexpected");
  }
  async function schedule(version: string, clients: string[], notBefore: string, batchSize: number, intervalMinutes: number, reason: string) {
    if (!revision) throw new Error("unavailable");
    const body = JSON.stringify({ catalogRevision: revision, version, clients, notBefore, batchSize, intervalMinutes });
    const result = await post("/api/v1/updates/rollouts", body, "application/json", reason, keyFor("rollout:" + body + ":" + reason));
    if (result.catalogRevision !== revision || result.status !== "planned" || result.targetVerification !== "unavailable") throw new Error("unexpected");
  }
  return error ? <section className="panel"><h2>Mises à jour</h2><p role="alert">{error}</p><button className="secondary" onClick={() => void refresh().catch(() => setError("Service de mises à jour indisponible."))}>Réessayer</button></section> : snapshot ? <UpdatePanel snapshot={snapshot} actions={{ publish, schedule, refresh }} canManage={canManage} /> : <section className="panel"><p>Chargement des mises à jour…</p></section>;
}
