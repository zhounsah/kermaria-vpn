import { useEffect, useRef, useState } from "react";
import { fetchIngressPreference, type IngressPreference } from "./ingressPreferenceApi";
import { compareIngressPreference, fetchIngressRuntime, type IngressRuntime } from "./ingressRuntimeApi";
import { useLanguage } from "./i18n";

type Result<T> = { status: "idle" | "loading" | "error" } | { status: "ok"; value: T };
export default function IngressRuntimePanel({ token, preferenceEnabled }: { token: string; preferenceEnabled: boolean }) {
  const { t } = useLanguage();
  const [runtime, setRuntime] = useState<Result<IngressRuntime>>({ status: "idle" });
  const [preference, setPreference] = useState<Result<IngressPreference>>({ status: "idle" });
  const controller = useRef<AbortController | null>(null);
  useEffect(() => { setRuntime({ status: "idle" }); setPreference({ status: "idle" }); return () => { controller.current?.abort(); controller.current = null; }; }, [token, preferenceEnabled]);
  async function refresh() {
    if (controller.current) return;
    const request = new AbortController(); controller.current = request;
    const timeout = setTimeout(() => request.abort(), 10000);
    setRuntime({ status: "loading" }); setPreference({ status: preferenceEnabled ? "loading" : "idle" });
    const readRuntime = fetchIngressRuntime(token, request.signal).then(value => { if (controller.current === request) setRuntime({ status: "ok", value }); }, () => { if (controller.current === request) setRuntime({ status: "error" }); });
    const readPreference = preferenceEnabled ? fetchIngressPreference(token, request.signal).then(value => { if (controller.current === request) setPreference({ status: "ok", value }); }, () => { if (controller.current === request) setPreference({ status: "error" }); }) : Promise.resolve();
    await Promise.all([readRuntime, readPreference]); clearTimeout(timeout);
    if (controller.current === request) controller.current = null;
  }
  const labels = { "scope-mismatch": t("Périmètres différents : comparaison impossible.", "Different scopes: comparison unavailable."), "backends-mismatch": t("Liste ou ordre des moteurs différents : comparaison impossible.", "Backend list or order differs: comparison unavailable."), "not-dynamic": t("Aucune révision dynamique active à comparer.", "No active dynamic revision to compare."), "matches": t("La préférence dynamique observée correspond à la préférence enregistrée.", "The observed dynamic preference matches the saved preference."), "different": t("La préférence dynamique observée diffère de la préférence enregistrée.", "The observed dynamic preference differs from the saved preference.") };
  return <section className="panel" aria-label={t("État du frontal", "Frontend status")}>
    <div className="panel-heading"><h2>{t("État du frontal", "Frontend status")}</h2><button type="button" className="secondary" disabled={runtime.status === "loading" || preference.status === "loading"} onClick={() => void refresh()}>{t("Actualiser", "Refresh")}</button></div>
    {runtime.status === "idle" && <p>{t("Actualisez pour lire l’état.", "Refresh to read the status.")}</p>}
    {runtime.status === "loading" && <p role="status">{t("Lecture de l’état…", "Reading status…")}</p>}
    {runtime.status === "error" && <p role="alert">{t("État du frontal indisponible ou réponse invalide.", "Frontend status unavailable or invalid response.")}</p>}
    {runtime.status === "ok" && <><dl className="commercial-facts">
      <div><dt>{t("Capture UTC", "Captured UTC")}</dt><dd>{runtime.value.observedAtUtc}</dd></div>
      <div><dt>{t("Écoute TCP", "TCP listener")}</dt><dd>{runtime.value.listenerBound ? t("Ouverte", "Open") : t("Fermée", "Closed")}</dd></div>
      <div><dt>{t("Conditions de sélection", "Selection conditions")}</dt><dd>{runtime.value.selectionReady ? t("Réunies", "Met") : t("Non réunies", "Unmet")}</dd></div>
      <div><dt>{t("Moteur préféré observé", "Observed preferred backend")}</dt><dd>{runtime.value.preferredBackendId ?? t("Aucun", "None")}</dd></div><div><dt>{t("Révision dynamique observée", "Observed dynamic revision")}</dt><dd>{runtime.value.preferenceRevision ?? t("Aucune", "None")}</dd></div></dl>
      <div className="table-wrap"><table>
        <thead><tr><th scope="col">{t("Moteur", "Backend")}</th><th scope="col">{t("Éligibilité", "Eligibility")}</th><th scope="col">{t("Relais TCP actifs", "Active TCP relays")}</th><th scope="col">{t("Âge de la sonde", "Observation age")}</th></tr></thead>
        <tbody>{runtime.value.backends.map(b => <tr key={b.backendId}><th scope="row">{b.backendId}</th><td>{b.ready ? t("Éligible", "Eligible") : t("Indisponible", "Unavailable")}</td><td>{b.activeRelays}</td><td>{b.observationAgeMs === null ? t("Indisponible", "Unavailable") : `${b.observationAgeMs} ms`}</td></tr>)}</tbody>
      </table></div>
      <details><summary>{t("Empreinte de configuration", "Configuration hash")}</summary><code className="ha-digest">{runtime.value.configSha256}</code></details></>}
    {preferenceEnabled && preference.status !== "idle" && <div><h3>{t("Préférence enregistrée", "Saved preference")}</h3>
      {preference.status === "loading" && <p role="status">{t("Lecture de la préférence…", "Reading preference…")}</p>}
      {preference.status === "error" && <p role="alert">{t("Préférence enregistrée indisponible ou réponse invalide.", "Saved preference unavailable or invalid response.")}</p>}
      {preference.status === "ok" && <p>{preference.value.preferredBackendId ?? t("Aucun moteur préféré", "No preferred backend")} · {t("Révision", "Revision")} {preference.value.revision}</p>}
    </div>}
    {runtime.status === "ok" && preference.status === "ok" && <p role="status">{labels[compareIngressPreference(runtime.value, preference.value)]}</p>}
  </section>;
}
