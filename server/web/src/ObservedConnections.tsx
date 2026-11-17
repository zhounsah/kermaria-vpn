import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { parseHubSnapshot, type HubSnapshot } from "./commercialSessionSnapshot";

type Hub = { id: string; name?: string; organizationId: string };
type Props = { hubs: Hub[]; organizations: { id: string; name: string }[]; token?: string };
type Result = { key: string; status: "loading" } | { key: string; status: "error"; reason: string } | { key: string; status: "ready"; snapshot: HubSnapshot };

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export default function ObservedConnections({ hubs, organizations, token = "" }: Props) {
  const { t } = useLanguage();
  const [selection, setSelection] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [result, setResult] = useState<Result | null>(null);
  const hubKey = (hub: Hub) => JSON.stringify([hub.organizationId, hub.id]);
  const selected = hubs.find(hub => hubKey(hub) === selection);
  // The key also prevents a previous result from being rendered during the render
  // before the effect for a new selection or credential has run.
  const requestKey = selected ? JSON.stringify([selected.organizationId, selected.id, token, refresh]) : "";

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    let current = true;
    const key = requestKey;
    const path = `/api/v1/hubs/${encodeURIComponent(selected.organizationId)}/${encodeURIComponent(selected.id)}/sessions`;
    setResult({ key, status: "loading" });
    void (async () => {
      try {
        const response = await fetch(path, { credentials: "same-origin", cache: "no-store", signal: controller.signal, headers: token ? { Authorization: `Bearer ${token}` } : {} });
        let data: unknown = null;
        try { data = await response.json(); } catch { /* A missing response is not an empty snapshot. */ }
        if (!current) return;
        if (!response.ok) {
          const reason = response.status === 401 ? "unauthorized" : response.status === 403 ? "forbidden" : response.status === 404 ? "scope" : isObject(data) && data.available === false && typeof data.reason === "string" ? data.reason : "unavailable";
          setResult({ key, status: "error", reason });
          return;
        }
        const snapshot = parseHubSnapshot(data, selected.id);
        setResult(snapshot ? { key, status: "ready", snapshot } : { key, status: "error", reason: "invalid" });
      } catch {
        if (current && !controller.signal.aborted) setResult({ key, status: "error", reason: "unavailable" });
      }
    })();
    return () => { current = false; controller.abort(); };
  }, [requestKey]);

  const visible = result?.key === requestKey ? result : null;
  function errorMessage(reason: string) {
    switch (reason) {
      case "unauthorized": return t("Authentification administrateur requise.", "Administrator authentication required.");
      case "forbidden": return t("Accès refusé pour ce compte.", "Access denied for this account.");
      case "scope": return t("Ce réseau n’est plus disponible. Actualisez la configuration.", "This network is no longer available. Refresh the configuration.");
      case "unconfigured": return t("Moteur non raccordé pour cette organisation.", "No engine is linked to this organization.");
      case "unreachable_or_invalid_engine_response": return t("Moteur inaccessible ou réponse du moteur invalide.", "Engine unreachable or invalid engine response.");
      case "configuration_unavailable": return t("Configuration du moteur indisponible.", "Engine configuration unavailable.");
      case "invalid": return t("Réponse des sessions invalide ou incompatible.", "Invalid or incompatible sessions response.");
      default: return t("Service des sessions indisponible.", "Session service unavailable.");
    }
  }
  return <section className="panel" aria-labelledby="observed-connections-title">
    <div className="panel-heading"><h2 id="observed-connections-title">{t("Connexions observées", "Observed connections")}</h2></div>
    <p className="panel-note">{t("Consultez l’instantané des sessions remontées par le moteur pour un réseau VPN.", "View the engine’s session snapshot for a VPN network.")}</p>
    {hubs.length === 0 ? <p>{t("Aucun réseau VPN enregistré.", "No saved VPN network.")}</p> : <>
      <label>{t("Réseau VPN et organisation", "VPN network and organization")}{" "}
        <select value={selected ? selection : ""} onChange={event => setSelection(event.target.value)}>
          <option value="">{t("Choisir un réseau", "Choose a network")}</option>
          {hubs.map(hub => <option key={hubKey(hub)} value={hubKey(hub)}>{hub.name?.trim() || hub.id} — {organizations.find(org => org.id === hub.organizationId)?.name || hub.organizationId}</option>)}
        </select>
      </label>{" "}
      <button type="button" disabled={!selected || visible?.status === "loading"} onClick={() => setRefresh(value => value + 1)}>{t("Actualiser", "Refresh")}</button>
      {!selected ? <p>{t("Sélectionnez un réseau pour consulter ses sessions.", "Select a network to view its sessions.")}</p> : !visible || visible.status === "loading" ? <p role="status">{t("Lecture des sessions…", "Loading sessions…")}</p> : visible.status === "error" ? <p role="alert">{errorMessage(visible.reason)} {t("Nombre de sessions inconnu.", "Session count unknown.")}</p> : <>
        <p>{t("Révision de l’instantané :", "Snapshot revision:")} {visible.snapshot.revision} · {t("Sessions observées :", "Observed sessions:")} {visible.snapshot.sessions.length}</p>
        {visible.snapshot.sessions.length === 0 ? <p>{t("Aucune session dans cet instantané.", "No sessions in this snapshot.")}</p> : <div style={{ overflowX: "auto" }}><table><thead><tr><th>{t("Port", "Port")}</th><th>{t("Génération", "Generation")}</th><th>{t("Identité authentifiée", "Authenticated identity")}</th><th>{t("État retourné par le moteur", "State returned by engine")}</th></tr></thead><tbody>{visible.snapshot.sessions.map(session => <tr key={`${session.portId}:${session.generation}`}><td>{session.portId}</td><td><code>{session.generation}</code></td><td><code>{session.identity_type==="directory"?`${session.directory_subject_id} · ${session.layer}`:session.certificateThumbprint}</code></td><td>{session.state === "admitted" ? t("Admis par le moteur", "Admitted by engine") : session.state === "connected" ? t("Connecté", "Connected") : session.state}</td></tr>)}</tbody></table></div>}
        <p className="panel-note">{t("Instantané ponctuel : les sessions peuvent évoluer depuis cette lecture.", "Point-in-time snapshot: sessions may have changed since this read.")}</p>
      </>}
    </>}
  </section>;
}
