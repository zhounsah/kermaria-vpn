import { useEffect, useState } from "react";
import { readCommercialCapabilities, type CommercialFeature, type CommercialFeatureId } from "./commercialCapabilities";
import { useLanguage } from "./i18n";
import NativeGatewayProtocols from "./NativeGatewayProtocols";
import { protocolRuntime, readProtocolSnapshot, type ProtocolSnapshot, type UnavailableMetric } from "./commercialProtocols";

const metricLabels: Record<UnavailableMetric, [string, string]> = {
  connections_accepted: ["connexions acceptées", "accepted connections"],
  admissions_rejected: ["admissions refusées", "rejected admissions"],
  connections_dropped: ["connexions interrompues", "dropped connections"],
  active_sessions: ["sessions actives", "active sessions"],
  frames_sent: ["trames envoyées", "frames sent"],
  frames_received: ["trames reçues", "frames received"],
  bytes_sent: ["octets envoyés", "bytes sent"],
  bytes_received: ["octets reçus", "bytes received"],
};

const descriptions: Record<Exclude<CommercialFeatureId, "protocols">, [string, string]> = {
  updates: ["Le catalogue signé et les paquets sont gérés par organisation ; les paquets importés restent en quarantaine.", "Signed catalogs and packages are managed per organization; imported packages remain in quarantine."],
  ha: ["La supervision et les commandes de haute disponibilité nécessitent un contrôleur HA et une API commerciale raccordés.", "High availability monitoring and commands require a connected HA controller and commercial API."],
  diagnostics: ["Les diagnostics ci-dessous concernent uniquement le processus d’administration ; l’observation du moteur n’est pas exposée ici.", "The diagnostics below concern only the management process; engine observation is not exposed here."],
  clients: ["L’inventaire des clients nécessite une API commerciale d’inscription ou d’observation des clients.", "Client inventory requires a commercial client enrollment or observation API."],
  ports: ["L’état et la gestion des ports nécessitent une API commerciale reliée aux ports effectifs du moteur.", "Port state and management require a commercial API connected to actual engine ports."],
  network: ["L’application et l’observation du routage nécessitent une API commerciale reliée au réseau effectif du moteur.", "Applying and observing routing require a commercial API connected to the engine's actual network."],
  bridges: ["L’état du pont provient du moteur et de l’interface ouverte.", "Bridge status comes from the engine and the opened interface."],
  radius: ["L’authentification RADIUS nécessite un fournisseur et une API commerciale de configuration raccordés.", "RADIUS authentication requires a connected provider and commercial configuration API."],
};

type Diagnostics = { os: string; architecture: string; processUptimeSeconds: number; observedAt: string };
type Detail = {kind: "diagnostics"; value: Diagnostics} | {kind: "protocols"; value: ProtocolSnapshot};
const protocolLabels: Readonly<Partial<Record<string, string>>> = {
  "tls-tcp": "SSL-VPN Kermaria · TLS/TCP",
  quic: "QUIC",
  openvpn: "OpenVPN",
  sstp: "SSTP",
};

function ProtocolDetails({ snapshot }: { snapshot: ProtocolSnapshot }) {
  const { t } = useLanguage();
  const states = {
    listening: t("En écoute", "Listening"),
    draining: t("Admissions suspendues", "Admissions paused"),
    paused: t("En pause", "Paused"),
    unavailable: t("Indisponible dans Kermaria", "Unavailable in Kermaria"),
    stopped: t("Arrêté", "Stopped"),
    unknown: t("État non vérifié", "State unverified"),
    unconfigured: t("Non configuré", "Unconfigured"),
  };
  const listenerStates = {
    listening: states.listening,
    draining: states.draining,
    stopped: states.stopped,
    disabled: t("Désactivé", "Disabled"),
  };
  const label = (id: string) => id === "wss"
    ? t("WebSocket sécurisé (WSS)", "Secure WebSocket (WSS)")
    : Object.hasOwn(protocolLabels, id) ? protocolLabels[id] : id;
  const openVpnInventory = {
    openvpn_community_payload_observed: t("Exécutable Community déclaré et présent", "Registered Community executable present"),
    openvpn_community_not_registered: t("Installation Community non déclarée", "Community installation not registered"),
    openvpn_community_registration_unusable: t("Installation Community déclarée inutilisable", "Registered Community installation unusable"),
    openvpn_community_inventory_unavailable: t("Inventaire Community indisponible", "Community inventory unavailable"),
  };
  const endpoint = ({ bind, port }: { bind: string; port: number }) => `${bind.includes(":") ? `[${bind}]` : bind}:${port}`;

  return <>
    <div style={{ overflowX: "auto" }}>
      <table>
        <thead><tr><th>{t("Protocole", "Protocol")}</th><th>{t("État sur ce serveur", "State on this server")}</th>
          <th>{t("Écoutes actives", "Active listeners")}</th></tr></thead>
        <tbody>{snapshot.protocols.map(protocol => {
          const runtime = protocolRuntime(snapshot, protocol);
          const active = [...new Set(runtime.listeners.filter(listener => listener.state === "listening").map(endpoint))];
          return <tr key={protocol.id}>
            <th scope="row">{label(protocol.id)}</th><td>{states[runtime.state]}
              {protocol.id === "openvpn" && Object.hasOwn(openVpnInventory, protocol.reason) &&
                <div><small>{openVpnInventory[protocol.reason as keyof typeof openVpnInventory]}</small></div>}
            </td><td>{active.join(", ") || "—"}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>
    {!snapshot.runtimeAvailable && <p role="status">{t("Le moteur n’a pas confirmé d’écoute pour le moment.", "The engine has not confirmed any listeners yet.")}</p>}
    <details className="commercial-details">
      <summary>{t("Détails des écoutes par organisation", "Listener details by organization")}</summary>
      <p>{t("Qualification de l’interopérabilité non vérifiée dans cette vue.", "Interoperability qualification is unverified in this view.")}</p>
      {snapshot.organizations === null ? <p role="alert">{t("Observation du moteur indisponible.", "Engine observation unavailable.")}</p> :
        snapshot.organizations.length === 0 ? <p>{t("Aucune organisation configurée.", "No organizations configured.")}</p> :
        snapshot.organizations.map(organization => <section key={organization.organizationId}>
          <h4>{organization.organizationId}</h4>
          {organization.data ? organization.data.listeners.length === 0 ? <p>{t("Aucune écoute observée.", "No observed listeners.")}</p> :
            <div style={{ overflowX: "auto" }}><table>
              <thead><tr><th>{t("Écoute", "Listener")}</th><th>{t("Adresse et port", "Address and port")}</th>
                <th>{t("État observé", "Observed state")}</th><th>{t("Sessions déclarées", "Reported sessions")}</th>
                <th>{t("Métriques indisponibles", "Unavailable metrics")}</th></tr></thead>
              <tbody>{organization.data.listeners.map(listener => <tr key={listener.instanceId}>
                <td>{listener.id} · {listener.type}</td><td>{endpoint(listener)}</td><td>{listenerStates[listener.state]}</td>
                <td>{listener.activeSessions ?? "—"}</td>
                <td>{listener.metricsUnavailable?.map(metric => t(...metricLabels[metric])).join(", ") || "—"}</td>
              </tr>)}</tbody>
            </table></div> :
            <p>{organization.state === "unconfigured" ? t("Moteur non raccordé.", "Engine not connected.") : t("Observation moteur indisponible.", "Engine observation unavailable.")}</p>}
        </section>)}
    </details>
  </>;
}
async function readDetail(featureId: "diagnostics" | "protocols", token: string, signal: AbortSignal): Promise<Detail> {
  if(featureId==="protocols")return {kind:"protocols",value:await readProtocolSnapshot(token,signal)};
  const response = await fetch(`/api/v1/administration/${featureId}`, {cache:"no-store",credentials:"same-origin",headers:token?{Authorization:`Bearer ${token}`}:{},signal});
  if (!response.ok) throw new Error("unavailable");
  const value: unknown = await response.json();
  if (!value || typeof value !== "object") throw new Error("invalid response");
  const data = value as Record<string, unknown>;
  if (featureId === "diagnostics") {
    if (data.available !== true || data.source !== "management_process" || typeof data.os !== "string" || typeof data.architecture !== "string" || typeof data.observedAt !== "string" || !Number.isFinite(Date.parse(data.observedAt)) || !Number.isSafeInteger(data.processUptimeSeconds) || (data.processUptimeSeconds as number) < 0 || data.engineState !== "unavailable" || data.vpnConnectivity !== "unavailable") throw new Error("invalid diagnostics");
    return {kind:"diagnostics",value:data as Diagnostics};
  }
  throw new Error("invalid detail");
}

export default function CommercialOperations({ featureId, token, navigate }: { featureId: CommercialFeatureId; token: string; navigate?: (page: "networks" | "incoming" | "connections") => void }) {
  const { t, language } = useLanguage();
  const [state, setState] = useState<{status: "loading" | "error" | "ready"; feature?: CommercialFeature}>({status:"loading"});
  const [attempt, setAttempt] = useState(0);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [detailError, setDetailError] = useState(false);
  useEffect(() => {
    if (featureId === "protocols") return;
    const controller = new AbortController();
    setState({status:"loading"});
    void readCommercialCapabilities(token, controller.signal).then(features => {
      if (!controller.signal.aborted) setState({status:"ready", feature:features.find(feature => feature.id === featureId)});
    }).catch(() => { if (!controller.signal.aborted) setState({status:"error"}); });
    return () => controller.abort();
  }, [featureId, token, attempt]);
  useEffect(() => {
    const controller = new AbortController();
    setDetail(null); setDetailError(false);
    if (featureId === "diagnostics" || featureId === "protocols") void readDetail(featureId, token, controller.signal).then(value => { if (!controller.signal.aborted) setDetail(value); }).catch(() => { if (!controller.signal.aborted) setDetailError(true); });
    return () => controller.abort();
  }, [featureId, token, attempt]);
  const feature = state.feature;
  const protocols = featureId === "protocols";
  const loading = protocols ? detail === null && !detailError : state.status === "loading";
  return <section className="panel" aria-live="polite">
    <div className="panel-heading"><h2>{protocols ? t("Protocoles et écoutes", "Protocols and listeners") : t("Capacité et état d’exécution", "Capability and runtime state")}</h2><button type="button" className="secondary" disabled={loading} onClick={() => setAttempt(value => value + 1)}>{t("Actualiser", "Refresh")}</button></div>
    {loading && <p className="panel-note">{protocols ? t("Lecture des écoutes du moteur…", "Reading engine listeners…") : t("Lecture des capacités du serveur…", "Reading server capabilities…")}</p>}
    {!protocols && <>
    {state.status === "error" && <p className="panel-note" role="alert">{t("Capacités indisponibles : le serveur n’a pas fourni de réponse valide. Aucun état effectif ne peut être déduit.", "Capabilities unavailable: the server did not provide a valid response. No runtime state can be inferred.")}</p>}
    {state.status === "ready" && !feature && <p className="panel-note">{t("Cette capacité n’est pas déclarée par le serveur. Son état est inconnu.", "This capability is not declared by the server. Its state is unknown.")}</p>}
    {feature && <><dl className="commercial-facts"><div><dt>{t("Implémentation", "Implementation")}</dt><dd>{feature.implementation === "available" ? t("Disponible", "Available") : t("Indisponible", "Unavailable")}</dd></div><div><dt>{t("État d’exécution", "Runtime state")}</dt><dd>{feature.runtime === "configured" ? t("Configuré", "Configured") : feature.runtime === "unconfigured" ? t("Non configuré", "Unconfigured") : t("Indisponible", "Unavailable")}</dd></div><div><dt>{t("Qualification", "Qualification")}</dt><dd>{t("Non vérifiée", "Unverified")}</dd></div></dl>{feature.reason && (featureId === "diagnostics" ? <><p className="panel-note">{feature.reason === "local_process_observation_only" ? t("Observation limitée au processus d’administration local.", "Observation limited to the local management process.") : t("Précision du serveur non reconnue.", "Unrecognized server detail.")}</p>{feature.reason !== "local_process_observation_only" && <details className="commercial-details"><summary>{t("Détails avancés", "Advanced details")}</summary><code>{feature.reason}</code></details>}</> : <p className="panel-note">{t("Précision du serveur :", "Server detail:")} {feature.reason}</p>)}</>}
    <p className="panel-note">{t(...descriptions[featureId])}</p>
    </>}
    {detailError && <p className="panel-note" role="alert">{t("Détails indisponibles ou réponse du serveur invalide.", "Details unavailable or invalid server response.")}</p>}
    {detail?.kind === "diagnostics" && <><h3>{t("Processus d’administration", "Management process")}</h3><dl className="commercial-facts"><div><dt>{t("Système", "System")}</dt><dd>{detail.value.os}</dd></div><div><dt>Architecture</dt><dd>{detail.value.architecture}</dd></div><div><dt>{t("Durée du processus", "Process uptime")}</dt><dd>{detail.value.processUptimeSeconds} s</dd></div><div><dt>{t("Observation", "Observed at")}</dt><dd className="commercial-observed-at"><time dateTime={detail.value.observedAt}>{new Date(detail.value.observedAt).toLocaleString(language === "fr" ? "fr-FR" : "en-GB", { dateStyle: "short", timeStyle: "short" })}</time></dd></div></dl><p className="panel-note">{t("État du moteur et connectivité VPN : indisponibles.", "Engine state and VPN connectivity: unavailable.")}</p></>}
    {detail?.kind === "protocols" && <ProtocolDetails snapshot={detail.value}/>}
    {protocols && <NativeGatewayProtocols token={token} refresh={attempt}/>}
    {!protocols && <p className="panel-note">{featureId === "updates" ? t("Un état configuré ne prouve pas la livraison des mises à jour.", "A configured state does not prove update delivery.") : t("Cette vue n’expose pas encore d’opération commerciale pour cette capacité. Un état configuré ne prouve pas son fonctionnement.", "This view does not yet expose a commercial operation for this capability. A configured state does not prove it is working.")}</p>}
    {protocols && navigate && <p><button type="button" className="secondary" onClick={() => navigate("incoming")}>{t("Gérer les ports d’écoute", "Manage listening ports")}</button></p>}
    {featureId === "network" && navigate && <p><button type="button" className="secondary" onClick={() => navigate("networks")}>{t("Voir la configuration des réseaux VPN", "View VPN network configuration")}</button></p>}
    {featureId === "clients" && navigate && <p><button type="button" className="secondary" onClick={() => navigate("connections")}>{t("Voir les sessions observées", "View observed sessions")}</button></p>}
  </section>;
}
