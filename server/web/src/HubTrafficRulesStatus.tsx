import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";

type State = "checking" | "applied" | "pending" | "not_configured" | "error";
type Observation = { revision: string; state: Exclude<State, "checking">; reason: string };

export async function readHubTrafficRulesStatus(organizationId: string, hubId: string, token: string, signal?: AbortSignal): Promise<Observation> {
  const path = `/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/traffic-rules/application`;
  const response = await fetch(path, { cache: "no-store", credentials: "same-origin", signal,
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!response.ok) throw new Error("traffic_rules_status_unavailable");
  const data = await response.json();
  if (!["applied", "pending", "not_configured", "error"].includes(data?.state) ||
      typeof data.desiredRevision !== "string" || !/^[1-9][0-9]*$/.test(data.desiredRevision) || typeof data.reason !== "string")
    throw new Error("traffic_rules_status_invalid");
  return { revision: data.desiredRevision, state: data.state, reason: data.reason };
}

export default function HubTrafficRulesStatus({ organizationId, hubId, revision, token }: {
  organizationId: string; hubId: string; revision: string; token: string;
}) {
  const { t } = useLanguage();
  const [result, setResult] = useState<{ revision: string; state: State; reason?: string }>();
  const [refresh, setRefresh] = useState(0);
  const current = result?.revision === revision ? result : undefined;
  const state = current?.state ?? "checking";

  useEffect(() => {
    const controller = new AbortController();
    setResult(undefined);
    void readHubTrafficRulesStatus(organizationId, hubId, token, controller.signal).then(observation => {
      if (!controller.signal.aborted) setResult(observation.revision === revision
        ? observation
        : { revision, state: "pending", reason: "configuration_changed_during_observation" });
    }).catch(() => {
      if (!controller.signal.aborted) setResult({ revision, state: "error" });
    });
    return () => controller.abort();
  }, [organizationId, hubId, revision, token, refresh]);

  const label = {
    checking: t("Vérification…", "Checking…"), applied: t("Appliqué", "Applied"),
    pending: t("En attente", "Pending"), not_configured: t("Non configuré", "Not configured"), error: t("Erreur", "Error"),
  }[state];
  const detail = state === "applied" ? t("Les ACL IP correspondent à la dernière lecture du moteur.", "IP ACLs match the last engine observation.")
    : state === "not_configured" ? t("Raccordez le moteur à cette organisation pour appliquer les règles.", "Link the engine to this organization to apply the rules.")
    : state === "pending" ? t("Actualisez pour vérifier l’application des règles.", "Refresh to check whether the rules were applied.")
    : state === "error" ? current?.reason === "invalid_traffic_rules" ? t("Vérifiez les familles IP, le protocole et le port de la règle.", "Check the rule’s IP families, protocol and port.")
      : t("État du moteur indisponible. Consultez les diagnostics.", "Engine status is unavailable. Check diagnostics.")
    : null;

  return <div className="ham-actions">
    <p role="status"><strong className={`ham-state ham-state-${state}`}>{label}</strong> {detail}</p>
    <button type="button" className="secondary" disabled={state === "checking"} onClick={() => setRefresh(value => value + 1)}>{t("Vérifier l’application", "Check application")}</button>
  </div>;
}
