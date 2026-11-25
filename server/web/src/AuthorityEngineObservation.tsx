import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";

type Observation = { policyRevision: string; policySha256: string; observedAt: string };

export default function AuthorityEngineObservation({ organizationId, authorityId, token, published }: {
  organizationId: string; authorityId: string; token: string; published?: { revision: number; policySha256: string }
}) {
  const { t } = useLanguage();
  const [state, setState] = useState<{ status: "loading" } | { status: "unavailable" } | { status: "observed"; value: Observation }>({ status: "loading" });
  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading" });
    void (async () => {
      try {
        const response = await fetch(`/api/v1/policy-authoring/authorities/${encodeURIComponent(authorityId)}/engine-policy`, {
          credentials: "same-origin", cache: "no-store", signal: controller.signal, headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
        if (!response.ok) throw new Error("unavailable");
        const value: unknown = await response.json();
        if (!isObject(value) || value.organizationId !== organizationId || value.authorityId !== authorityId || value.observationAvailable !== true ||
          typeof value.policyRevision !== "string" || !/^[1-9][0-9]*$/.test(value.policyRevision) ||
          typeof value.policySha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.policySha256) ||
          typeof value.observedAt !== "string" || !Number.isFinite(Date.parse(value.observedAt))) throw new Error("unavailable");
        if (!controller.signal.aborted) setState({ status: "observed", value: { policyRevision: value.policyRevision, policySha256: value.policySha256, observedAt: value.observedAt } });
      } catch { if (!controller.signal.aborted) setState({ status: "unavailable" }); }
    })();
    return () => controller.abort();
  }, [organizationId, authorityId, token]);
  return <section aria-label={t("Observation de la politique du moteur", "Engine policy observation")}>
    <h3>{t("Politique observée dans le moteur", "Policy observed in the engine")}</h3>
    {state.status === "loading" ? <p role="status">{t("Lecture en cours…", "Reading…")}</p> : state.status === "unavailable" ?
      <p role="status">{t("Observation indisponible. Le moteur peut être arrêté ou détaché.", "Observation unavailable. The engine may be stopped or detached.")}</p> :
      <><dl><dt>{t("Révision observée", "Observed revision")}</dt><dd>{state.value.policyRevision}</dd><dt>{t("Empreinte observée", "Observed fingerprint")}</dt><dd><code>{state.value.policySha256}</code></dd><dt>{t("Date de l’observation", "Observation time")}</dt><dd>{state.value.observedAt}</dd></dl>
      {published && Number.isSafeInteger(published.revision) && <p>{String(published.revision) === state.value.policyRevision &&
        published.policySha256 === state.value.policySha256 ? t("La dernière publication est chargée.", "The latest publication is loaded.") :
        t("Le moteur signale une version différente de la dernière publication.", "The engine reports a version different from the latest publication.")}</p>}</>}
  </section>;
}
