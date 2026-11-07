import { UpdaterEnrollmentPanel } from "./UpdaterEnrollmentPanel";
import { useEffect, useRef, useState } from "react";
import { listEnrollments } from "./api";
import { UpdatePanel, type UpdateSnapshot } from "./UpdatePanel";
import { UpdateGroupPanel } from "./UpdateGroupPanel";

import { UpdateRequests, isMsiVersion, readAutomaticPolicy, type UpdateStatus } from "./updateApi";

// Le navigateur ne décide pas de la confiance ; le serveur valide signatures et droits.
export function UpdateSection({ csrf, organization, canManage }: { csrf: string; organization: string; canManage: boolean }) {
  const [snapshot, setSnapshot] = useState<UpdateSnapshot | null>(null);
  const [revision, setRevision] = useState<number | null>(null);
  const [error, setError] = useState("");
  const requestClient = useRef(new UpdateRequests(csrf, organization));
  const requestId = useRef(0);
  async function refresh() {
    const current = ++requestId.current;
    const enrolledRequest = listEnrollments(csrf, organization).catch(error => {
      if (error instanceof TypeError || error instanceof Error && error.message === "unavailable") return null;
      throw error;
    });
    const [response, enrolled, resultResponse, inventoryResponse] = await Promise.all([fetch("/api/v1/updates/status", { cache: "no-store" }), enrolledRequest, fetch("/api/v1/updates/results", { cache: "no-store" }), fetch("/api/v1/updates/inventory", { cache: "no-store" })]);
    if (!response.ok) throw new Error("unavailable");
    const status = await response.json() as UpdateStatus;
    if (!status || !(status.catalogRevision === null || Number.isSafeInteger(status.catalogRevision) && status.catalogRevision > 0) || (status.catalogRevision !== null && !["stored", "expired"].includes(status.catalogStatus ?? "")) || !Array.isArray(status.packages) || status.packages.length > 256 || !Array.isArray(status.rollouts) || status.rollouts.length > 4096 || status.rollouts.some(r => !r || !/^[0-9a-f-]{36}$/i.test(r.rolloutId) || !isMsiVersion(r.version) || !["planned", "closed"].includes(r.status) || r.targetVerification !== "unavailable" || (r.groupId != null && (typeof r.groupId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(r.groupId) || !Number.isSafeInteger(r.groupRevision) || (r.groupRevision ?? 0) < 1)) || (r.groupId == null && r.groupRevision != null)) || !status.clientResults || status.clientResults.status !== "unavailable" || status.packages.some(p => !p || !isMsiVersion(p.version) || !/^[0-9a-f]{64}$/.test(p.sha256) || !["quarantined", "revoked"].includes(p.status) || !["recorded_historical", "unavailable"].includes(p.authenticodeApproval) || !["recorded_historical", "unavailable"].includes(p.publication))) throw new Error("unexpected");
    let results: UpdateSnapshot["results"] = []; let resultsAvailable = false;
    if (resultResponse.ok) {
      const value = await resultResponse.json() as { mode?: string; organization?: string; results?: UpdateSnapshot["results"] };
      if (value.mode !== "LAB_ONLY" || value.organization !== organization || !Array.isArray(value.results) || value.results.length > 10000 || value.results.some(r => !r || !/^[A-Za-z0-9_-]{1,64}$/.test(r.clientId) || !isMsiVersion(r.version) || !["installed", "failed", "rollback_succeeded", "rollback_failed"].includes(r.state) || !r.at || !Number.isFinite(Date.parse(r.at)))) throw new Error("unexpected");
      results = value.results; resultsAvailable = true;
    } else if (resultResponse.status !== 503) throw new Error("unavailable");
    let inventory: UpdateSnapshot["inventory"] = []; let inventoryAvailable = false;
    if (inventoryResponse.ok) {
      const value = await inventoryResponse.json() as { mode?: string; organization?: string; reports?: UpdateSnapshot["inventory"] };
      if (value.mode !== "LAB_ONLY" || value.organization !== organization || !Array.isArray(value.reports) || value.reports.length > 10000 ||
        new Set(value.reports.map(r => r?.clientId)).size !== value.reports.length ||
        value.reports.some(r => !r || !/^[A-Za-z0-9_.-]{1,128}$/.test(r.clientId) || !isMsiVersion(r.productVersion) ||
          !/^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/.test(r.productCode) ||
          !r.receivedAt || !Number.isFinite(Date.parse(r.receivedAt)) || r.source !== "machine_report")) throw new Error("unexpected");
      inventory = value.reports; inventoryAvailable = true;
    } else if (inventoryResponse.status !== 503) throw new Error("unavailable");
    const ids = new Map<string, number>();
    for (const entry of enrolled?.enrollments ?? []) if (entry.lastConfirmedState === "applied") ids.set(entry.clientId, (ids.get(entry.clientId) ?? 0) + 1);
    const reports = new Map(inventory.map(r => [r.clientId, r]));
    const clients = (enrolled?.enrollments ?? []).filter(e => e.lastConfirmedState === "applied" && ids.get(e.clientId) === 1).map(e => {
      const reported = reports.get(e.clientId);
      return { id: e.clientId, state: e.clientSession === "connected" ? "connecté observé" : e.clientSession === "not_observed" ? "non observé" : "indisponible", version: reported?.productVersion ?? null, reportedAt: reported?.receivedAt ?? null };
    });
    if (current !== requestId.current) return;
    setRevision(status.catalogRevision); setSnapshot({ automaticPolicy: readAutomaticPolicy(status.automaticPolicy), revision: status.catalogRevision, catalogStatus: status.catalogRevision === null ? "absent" : status.catalogStatus === "stored" ? "stored" : "expired", releases: status.packages, clients, targetsAvailable: enrolled !== null, inventory, inventoryAvailable, results, resultsAvailable, rollouts: status.rollouts }); setError("");
  }
  useEffect(() => { let active = true; requestClient.current = new UpdateRequests(csrf, organization); setSnapshot(null); void refresh().catch(() => { if (active) setError("Service de mises à jour indisponible."); }); return () => { active = false; requestId.current++; }; }, [csrf, organization]);
  return <><UpdaterEnrollmentPanel csrf={csrf} organization={organization} canManage={canManage} />{error ? <section className="panel"><h2>Mises à jour</h2><p role="alert">{error}</p><button className="secondary" onClick={() => void refresh().catch(() => setError("Service de mises à jour indisponible."))}>Réessayer</button></section> : snapshot ? <><UpdatePanel snapshot={snapshot} actions={{ automaticPolicy: (...args) => requestClient.current.automaticPolicy(...args), publishDecision: (version, reason) => requestClient.current.publishDecision(revision, version, reason), approve: (version, reason) => requestClient.current.approve(revision, version, reason), publishPolicy: (...args) => requestClient.current.publishPolicy(...args), publish: (...args) => requestClient.current.publish(...args), schedule: (...args) => requestClient.current.schedule(revision, ...args), refresh }} canManage={canManage} /><UpdateGroupPanel key={`${csrf}:${organization}`} csrf={csrf} organization={organization} canManage={canManage} revision={snapshot.catalogStatus === "stored" ? revision : null} releases={snapshot.releases} rollouts={snapshot.rollouts} refreshStatus={refresh} /></> : <section className="panel"><p>Chargement des mises à jour…</p></section>}</>;
}
