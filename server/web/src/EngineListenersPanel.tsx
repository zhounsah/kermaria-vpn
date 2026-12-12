import { lazy, Suspense, useCallback, useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";
import { AutomaticRenewalObservation } from "./AuthorityEngineObservation";

const EngineConfigurationWizard = lazy(() => import("./EngineConfigurationWizard"));
const route = "/api/v1/engine-setup/provision/listeners";
type PolicyExpiry = { revision: string; expiresAtUtc: string };
type DataTransport = "tls_tcp" | "wss_data";
type State = { state: "unavailable" | "not_configured" } | {
  state: "observed" | "unverified"; organizationId: string; revision: string; primaryAddress: string;
  canAdd: boolean; canStart: boolean; requiresRestart: boolean; supportsWss: boolean;
  listeners: { address: string; port: number; bound?: boolean; type?: DataTransport }[];
  policyExpiry: PolicyExpiry | null;
};
type Props = {
  organizations: { id: string; name: string }[]; token: string; disabled: boolean;
  onEditingChange: (editing: boolean) => void;
};

const validPort = (port: unknown): port is number => typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
function readSnapshot(value: unknown): State {
  if (!isObject(value)) throw new Error();
  if (value.state === "unavailable" || value.state === "not_configured") return { state: value.state };
  if ((value.state !== "observed" && value.state !== "unverified") || typeof value.organizationId !== "string" ||
    typeof value.revision !== "string" || !/^[1-9][0-9]{0,19}$/.test(value.revision) || typeof value.primaryAddress !== "string" ||
    typeof value.canAdd !== "boolean" || (value.canStart !== undefined && typeof value.canStart !== "boolean") ||
    (value.requiresRestart !== undefined && typeof value.requiresRestart !== "boolean") ||
    (value.supportsWss !== undefined && typeof value.supportsWss !== "boolean") ||
    !Array.isArray(value.listeners) || value.listeners.length === 0 || value.listeners.length > 32 ||
    !value.listeners.every((row, index) => isObject(row) && typeof row.address === "string" && validPort(row.port) &&
      (row.type === undefined || row.type === "tls_tcp" || (row.type === "wss_data" && index > 0 && value.supportsWss === true)) &&
      (row.bound === undefined || typeof row.bound === "boolean"))) throw new Error();
  const expiry = value.policyExpiry;
  if (value.canAdd && value.state !== "observed" && expiry == null) throw new Error();
  if (expiry != null && (value.state !== "unverified" || !isObject(expiry) ||
    typeof expiry.revision !== "string" || !/^[1-9][0-9]{0,19}$/.test(expiry.revision) ||
    typeof expiry.expiresAtUtc !== "string" || !Number.isFinite(Date.parse(expiry.expiresAtUtc)))) throw new Error();
  return { state: value.state, organizationId: value.organizationId, revision: value.revision, primaryAddress: value.primaryAddress,
    canAdd: value.canAdd, canStart: value.canStart === true, requiresRestart: value.requiresRestart !== false,
    supportsWss: value.supportsWss === true,
    listeners: value.listeners, policyExpiry: (expiry ?? null) as PolicyExpiry | null };
}

export default function EngineListenersPanel({ organizations, token, disabled, onEditingChange }: Props) {
  const { t, language } = useLanguage();
  const [snapshot, setSnapshot] = useState<State | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [form, setForm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [address, setAddress] = useState("");
  const [port, setPort] = useState("");
  const [transport, setTransport] = useState<DataTransport>("tls_tcp");
  const [accept, setAccept] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [configuration, setConfiguration] = useState("");
  const [selection, setSelection] = useState("");
  const organization = organizations.find(item => item.id === selection)?.id ??
    (organizations.length === 1 ? organizations[0].id : "");
  const current = snapshot && "listeners" in snapshot ? snapshot : null;
  const refreshListeners = useCallback(() => setRefresh(value => value + 1), []);

  useEffect(() => {
    onEditingChange(busy || form || configuration !== "");
    return () => onEditingChange(false);
  }, [busy, form, configuration, onEditingChange]);

  useEffect(() => {
    const controller = new AbortController();
    setSnapshot(null);
    void fetch(route, { credentials: "same-origin", cache: "no-store",
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]) })
      .then(async response => {
        if (!response.ok) throw new Error();
        const state = readSnapshot(await response.json());
        if (!controller.signal.aborted) setSnapshot(state);
      }).catch(() => { if (!controller.signal.aborted) setSnapshot({ state: "unavailable" }); });
    return () => controller.abort();
  }, [token, refresh]);

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const added = Number(port);
    if (!current?.canAdd || disabled || busy || (current.requiresRestart && !accept) || !address.trim() || !validPort(added)) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const response = await fetch(route, { method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...auditHeaders(t("Ajout d’une écoute TLS du moteur VPN", "Add a VPN engine TLS listener")) },
        body: JSON.stringify({ organizationId: current.organizationId, expectedRevision: current.revision, address: address.trim(),
          port: added, ...(current.supportsWss ? { type: transport } : {}), acceptSessionInterruption: current.requiresRestart && accept }),
      });
      const result: unknown = await response.json();
      if (!isObject(result)) throw new Error();
      if (response.ok && result.ok === true && result.status === "applied" && result.port === added &&
          (result.type === transport || (!current.supportsWss && result.type === undefined && transport === "tls_tcp"))) {
        setNotice(result.vpnAccessSuspended === true
          ? t(`TCP ${added} est en écoute. Les connexions VPN restent suspendues.`,
            `TCP ${added} is listening. VPN connections remain suspended.`)
          : t(`Le moteur confirme l’ouverture du port TCP ${added}.`, `The engine confirms TCP port ${added} is listening.`));
      } else {
        setError(result.status === "restored" ?
          t("Le nouveau port n’a pas pu être confirmé. Le moteur a repris avec les écoutes précédentes.",
            "The new port could not be confirmed. The engine recovered with the previous listeners.") :
        result.status === "manual_review" ?
          t("L’état du moteur doit être vérifié dans les diagnostics avant de réessayer.", "Check engine state in Diagnostics before retrying.") :
        result.reason === "listener_port_already_configured" ?
          t("Ce port est déjà utilisé dans la configuration du moteur.", "This port is already used in the engine configuration.") :
        result.reason === "invalid_listener_request" ?
          t("Vérifie l’adresse IP et le numéro de port.", "Check the IP address and port number.") :
        result.reason === "listener_address_in_use" ?
          t("Cette adresse et ce port sont déjà utilisés sur le serveur.", "This address and port are already in use on the server.") :
        result.reason === "listener_address_unavailable" ?
          t("Cette adresse IP n’est pas disponible sur le serveur.", "This IP address is unavailable on the server.") :
        result.reason === "listener_bind_denied" ?
          t("Windows a refusé l’ouverture de ce port. Vérifie les réservations TCP du serveur.",
            "Windows refused to open this port. Check the server’s TCP reservations.") :
        result.reason === "listener_restart_consent_required" ?
          t("Le moteur a changé d’état. Actualise les écoutes avant de réessayer.", "The engine state changed. Refresh listeners before retrying.") :
        result.status === "pending" ?
          t("Ouverture non confirmée. Actualise les écoutes avant de réessayer.", "Opening is unconfirmed. Refresh listeners before retrying.") :
          t("Ajout refusé. Relis les écoutes et vérifie les diagnostics du moteur.", "Addition refused. Refresh listeners and check engine diagnostics."));
      }
    } catch {
      setError(t("Résultat inconnu. Relis les écoutes avant toute nouvelle tentative.", "Unknown outcome. Refresh listeners before retrying."));
    } finally {
      setAccept(false); setForm(false); setBusy(false); setRefresh(value => value + 1);
    }
  }

  async function startEngine() {
    if (!current?.canStart || disabled || busy || form ||
        !window.confirm(t("Démarrer le moteur VPN avec la configuration enregistrée ?", "Start the VPN engine with its saved configuration?"))) return;
    setBusy(true); setError(""); setNotice("");
    const reason = t("Démarrage du moteur depuis les ports d’écoute", "Start engine from listening ports");
    try {
      const response = await fetch("/api/v1/engine-setup/provision/start", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders(reason) },
        body: JSON.stringify({ organizationId: current.organizationId, reason }) });
      const result: unknown = await response.json();
      if (!response.ok || !isObject(result) || result.ok !== true || result.serviceState !== "Running") throw new Error();
    } catch {
      setError(t("Démarrage non confirmé. Vérifie l’état affiché ou consulte les diagnostics du serveur.",
        "Startup is unconfirmed. Check the displayed status or see server diagnostics."));
    } finally { setBusy(false); refreshListeners(); }
  }

  return <>
    <section className="sm-section" inert={configuration !== "" || undefined}>
      <div className="sm-section-heading">
        <div><h2>{t("Écoutes TLS du moteur VPN", "VPN engine TLS listeners")}</h2></div>
        <div className="sm-actions">
          {current?.canStart && <button type="button" className="primary" disabled={disabled || busy}
            onClick={() => void startEngine()}>{t("Démarrer le moteur VPN", "Start VPN engine")}</button>}
          {current?.canAdd && <button type="button" className="primary" disabled={disabled || busy || form} onClick={() => {
            setAddress(current.primaryAddress); setPort(""); setTransport("tls_tcp"); setAccept(false); setNotice(""); setError(""); setForm(true);
          }}>{t("Ajouter un port d’écoute", "Add a listening port")}</button>}
          <button type="button" className="secondary" disabled={disabled || busy || form}
            onClick={() => setRefresh(value => value + 1)}>{t("Actualiser", "Refresh")}</button>
        </div>
      </div>
      {notice && <p className="sm-empty" role="status">{notice}</p>}
      {error && <p className="sm-empty" role="alert">{error}</p>}
      {!snapshot && <p className="sm-empty" role="status">{t("Lecture des écoutes du moteur…", "Reading engine listeners…")}</p>}
      {snapshot?.state === "unavailable" && <p className="sm-empty" role="status">
        {t("Les écoutes du moteur sont indisponibles. Vérifie l’état du service dans les diagnostics.",
          "Engine listeners are unavailable. Check the service state in Diagnostics.")}</p>}
      {snapshot?.state === "not_configured" && <div className="sm-settings">
        {organizations.length > 1 && <label>{t("Organisation", "Organization")}{" "}
          <select value={selection} disabled={disabled} onChange={event => setSelection(event.target.value)}>
            <option value="">{t("Choisir", "Select")}</option>
            {organizations.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>}
        <button type="button" className="primary" disabled={disabled || !organization} onClick={() => setConfiguration(organization)}>
          {t("Configurer le moteur", "Configure the engine")}
        </button>
      </div>}
      {current && <div className="table-wrap"><table>
        <thead><tr><th>{t("Adresse IP", "IP address")}</th><th>{t("Port TCP", "TCP port")}</th><th>Transport</th><th>{t("État", "Status")}</th></tr></thead>
        <tbody>{current.listeners.map(listener => <tr key={listener.port}><td>{listener.address}</td><td>{listener.port}</td>
          <td>{listener.type === "wss_data" ? "WSS" : "TLS/TCP"}</td>
          <td>{current.canStart ? t("Moteur arrêté", "Engine stopped") : current.state === "observed" ? t("En écoute", "Listening") :
            current.policyExpiry ? listener.bound
              ? t("TCP en écoute · VPN suspendu", "TCP listening · VPN suspended")
              : t("Fermée", "Closed") : t("À vérifier", "Unverified")}</td></tr>)}</tbody>
      </table></div>}
      {current?.policyExpiry && <div className="sm-empty" role="alert">
        <p>{t(`Les accès VPN sont suspendus depuis le ${new Date(current.policyExpiry.expiresAtUtc).toLocaleString(language)}. Les ports en écoute refusent les connexions VPN.`,
          `VPN access has been suspended since ${new Date(current.policyExpiry.expiresAtUtc).toLocaleString(language)}. Listening ports reject VPN connections.`)}</p>
        <AutomaticRenewalObservation organizationId={current.organizationId} token={token}
          disabled={disabled || busy || form} expiredRevision={current.policyExpiry.revision} onRecovered={refreshListeners}/>
      </div>}
      {current?.state === "unverified" && !current.policyExpiry && !current.canStart && <p className="sm-empty" role="status">
        {t("Les ouvertures restent à vérifier sur le service moteur avant tout ajout.",
          "Verify open listeners on the engine service before adding a port.")}</p>}
      {form && <form className="sm-create" onSubmit={event => void add(event)}>
        <fieldset disabled={disabled || busy}>
          <div className="sm-form-grid">
            <label>{t("Adresse IP d’écoute", "Listen IP address")}<input required maxLength={64} value={address}
              onChange={event => { setAddress(event.target.value); setAccept(false); }}/></label>
            {current?.supportsWss && <label>Transport<select value={transport}
              onChange={event => { setTransport(event.target.value === "wss_data" ? "wss_data" : "tls_tcp"); setAccept(false); }}>
              <option value="tls_tcp">TLS/TCP</option>
              <option value="wss_data">{t("WSS de données", "WSS data")}</option>
            </select></label>}
            <label>{t("Nouveau port TCP", "New TCP port")}<input required type="number" min={1} max={65535} value={port}
              onChange={event => { setPort(event.target.value); setAccept(false); }}/></label>
          </div>
          <p>{t("La nouvelle écoute reprend l’authentification de l’écoute principale.",
            "The new listener uses the primary listener’s authentication.")}</p>
          {current?.policyExpiry && <p>{t("Le port s’ouvrira en TCP. Les connexions VPN resteront suspendues.",
            "The port will open for TCP. VPN connections will remain suspended.")}</p>}
          {current?.requiresRestart && <label><input type="checkbox" required checked={accept} onChange={event => setAccept(event.target.checked)}/>
            {t("J’autorise le redémarrage du moteur et l’interruption des sessions actives.",
              "I authorize restarting the engine and interrupting active sessions.")}</label>}
          <div className="sm-actions">
            <button type="submit" className="primary" disabled={!current?.canAdd || (current.requiresRestart && !accept)}>{t("Appliquer", "Apply")}</button>
            <button type="button" className="secondary" onClick={() => setForm(false)}>{t("Annuler", "Cancel")}</button>
          </div>
        </fieldset>
        {busy && <p role="status">{t("Ouverture et vérification du port…", "Opening and verifying the port…")}</p>}
      </form>}
    </section>
    {current?.state === "observed" && <section className="sm-section"><div className="sm-empty">
      <AutomaticRenewalObservation organizationId={current.organizationId} token={token} disabled={disabled || busy || form}/>
    </div></section>}
    {configuration && <Suspense fallback={<p role="status">{t("Ouverture de la configuration du moteur…", "Opening engine configuration…")}</p>}>
      <EngineConfigurationWizard organizationId={configuration} token={token} disabled={disabled}
        onClose={() => { setConfiguration(""); setRefresh(value => value + 1); }}/>
    </Suspense>}
  </>;
}
