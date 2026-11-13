import { useEffect, useState } from "react";
import { canUse, type Capabilities } from "./api";
import { readProviderRuntime, runtimeIsFresh, type ProviderRuntime } from "./providerRuntime";

export function ProviderRuntimePanel({ organization, capabilities, session, refreshing, language }: {
  organization: string; capabilities: Capabilities; session: string; refreshing: boolean; language: "fr" | "en";
}) {
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<{ organization: string; session: string; value: ProviderRuntime } | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const fr = language === "fr";
  const allowed = capabilities.organization === organization && canUse(capabilities, "engine.provider.runtime.read");
  useEffect(() => {
    setResult(null); setError(""); setLoading(false);
    if (!allowed || refreshing) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    setLoading(true);
    void readProviderRuntime(organization, controller.signal).then(value => {
      if (controller.signal.aborted) return;
      setResult({ organization, session, value }); setLoading(false);
      timer = setTimeout(() => { setResult(null); setError("expired"); }, (value.capturedAt + 5) * 1000 - Date.now());
    }).catch(e => {
      if (!controller.signal.aborted) { setResult(null); setError(e instanceof Error ? e.message : "unavailable"); setLoading(false); }
    });
    return () => { controller.abort(); clearTimeout(timer); };
  }, [organization, session, allowed, refreshing, attempt]);
  const runtime = !refreshing && allowed && result?.organization === organization && result.session === session && runtimeIsFresh(result.value) ? result.value : null;
  const timestamp = (seconds: number) => new Date(seconds * 1000).toISOString();
  return <section className="panel" aria-label={fr ? "Supervision du cycle provider" : "Provider lifecycle supervision"}>
    <div className="panel-heading"><h2>{fr ? "Supervision du cycle provider" : "Provider lifecycle supervision"}</h2>
      <button className="secondary" disabled={!allowed || loading || refreshing} onClick={() => { setResult(null); setAttempt(n => n + 1); }}>{fr ? "Relire le cycle" : "Read lifecycle again"}</button></div>
    <p className="panel-note">{fr ? "LAB_ONLY — observations historiques du moteur. HOLD ne prouve ni tunnel ni trafic ni droits actuels. Activation indisponible ; aucun repli automatique." : "LAB_ONLY — historical engine observations. HOLD proves neither a tunnel, traffic nor current rights. Activation unavailable; no automatic fallback."}</p>
    <p className="panel-note">{fr ? "Arrêt Web indisponible : le moteur n’expose aucune commande HTTP d’arrêt de ce cycle." : "Web stop unavailable: the engine exposes no HTTP stop command for this lifecycle."}</p>
    {!allowed ? <p role="status">{fr ? "Lecture non autorisée pour ce rôle." : "Read not authorized for this role."}</p> :
      loading || refreshing ? <p role="status">{fr ? "Lecture en cours ; observations précédentes retirées." : "Reading; previous observations removed."}</p> :
      !runtime ? <p role="status">{error === "runtime_503" ? (fr ? "Supervision indisponible (503)." : "Supervision unavailable (503).") :
        error === "expired" ? (fr ? "Capture expirée ; relisez le cycle. État actuel inconnu." : "Capture expired; read again. Current state unknown.") :
        error === "forbidden" ? (fr ? "Lecture refusée (403)." : "Read forbidden (403).") :
        error === "unauthorized" ? (fr ? "Session non authentifiée (401)." : "Unauthenticated session (401).") :
        (fr ? "Supervision indisponible ou réponse non vérifiable ; état actuel inconnu." : "Supervision unavailable or response unverified; current state unknown.")}</p> :
      <><p className="panel-note">{fr ? "Capture moteur" : "Engine capture"} : <time dateTime={timestamp(runtime.capturedAt)}>{timestamp(runtime.capturedAt)}</time></p>
        {runtime.runs.length === 0 ? <p role="status">{fr ? "Aucune tentative de cycle observée dans cette capture." : "No lifecycle attempt observed in this capture."}</p> :
          <div className="table-wrap" tabIndex={0} role="region" aria-label={fr ? "Observations du cycle, tableau défilant" : "Lifecycle observations, scrollable table"}><table><thead><tr><th>Provider / hub / port</th><th>{fr ? "Phase historique" : "Historical phase"}</th><th>Observation</th><th>{fr ? "Motif d’arrêt" : "Stop reason"}</th><th>{fr ? "Corrélation" : "Correlation"}</th></tr></thead>
            <tbody>{runtime.runs.map(run => <tr key={run.providerId}>
              <td>{run.providerId}<br/>{run.hubId} / {run.portId}</td>
              <td><strong>{run.phase === "quarantine" ? "Quarantine (quarantine)" : run.phase === "held" ? "HOLD (held)" : run.phase}</strong><br/>{fr ? "Activation : indisponible" : "Activation: unavailable"}</td>
              <td><time dateTime={timestamp(run.observedAt)}>{timestamp(run.observedAt)}</time><br/>PID {fr ? "observé" : "observed"} : {run.backendPid ?? "—"}</td>
              <td>{run.stopReason ?? "—"}</td>
              <td><details><summary>{fr ? "Identifiants exacts" : "Exact identifiers"}</summary>
                <dl><dt>{fr ? "Génération mTLS" : "mTLS generation"}</dt><dd style={{ overflowWrap: "anywhere" }}>{run.generation}</dd>
                  <dt>{fr ? "Révision de politique" : "Policy revision"}</dt><dd>{run.policyRevision}</dd>
                  <dt>SHA-256</dt><dd style={{ overflowWrap: "anywhere" }}>{run.policySha256}</dd>
                  <dt>{fr ? "Corrélation du cycle" : "Lifecycle correlation"}</dt><dd style={{ overflowWrap: "anywhere" }}>{run.correlationId}</dd></dl></details></td>
            </tr>)}</tbody></table></div>}</>}
  </section>;
}
