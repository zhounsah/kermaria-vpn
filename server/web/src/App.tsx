import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { isMockUi, mockTokens } from "./mock.ts";

import { Activity, Boxes, CircleAlert, ClipboardList, CloudOff, KeyRound, LayoutDashboard, LockKeyhole, LogOut, Monitor, Plus, RefreshCw, Server, Settings, ShieldCheck, X } from "lucide-react";

import { createEngineHub, deleteEngineHub, createHub, loadDashboard, sessionTargets, disconnectSession, canUse, type Capabilities, type SessionTarget, type Audit, type Hub, type EngineSnapshot } from "./api";



const dictionaries = {

  fr: {
    closeClient: "DÃƒÂ©connecter", closeClientTitle: "DÃƒÂ©connecter cette session", closeClientHint: "Cette action ferme la session observÃƒÂ©e. En cas d'erreur, rÃƒÂ©essayez avec le mÃƒÂªme motif ; une nouvelle connexion ne sera pas fermÃƒÂ©e.", clientClosed: "DÃƒÂ©connexion confirmÃƒÂ©e ou demande dÃƒÂ©jÃƒÂ  traitÃƒÂ©e.",
    realDelete: "Supprimer un hub administratif vide", deleteHint: "Seuls les hubs administratifs vides peuvent ÃƒÂªtre supprimÃƒÂ©s. AprÃƒÂ¨s une erreur, rÃƒÂ©essayez avec les mÃƒÂªmes champs.", deleted: "Suppression confirmÃƒÂ©e ou demande reprise par le moteur.", delete: "Supprimer",

    dashboard: "Tableau de bord", servers: "Serveurs et HA", hubs: "Hubs", clients: "Clients", identities: "IdentitÃƒÂ©s", policies: "Politiques", audit: "Journal", settings: "ParamÃƒÂ¨tres",

    title: "Console dÃ¢â‚¬â„¢administration", subtitle: "Supervision et configuration de Kermaria VPN en laboratoire.", lab: "LAB uniquement", simulated: "DonnÃƒÂ©es simulÃƒÂ©es",

    engineAvailable: "Moteur disponible", engineAvailableText: "Ãƒâ€°tat observÃƒÂ© du moteur de laboratoire.", realHubs: "Hubs observÃƒÂ©s", trafficCounters: "Depuis reconstruction : trames reÃƒÂ§ues (octets) / livraisons dÃƒÂ©cidÃƒÂ©es (octets) / rejets du switch", observedSessions: "Sessions observÃƒÂ©es", noSessions: "Aucune session active dans cet instantanÃƒÂ©.", port: "Port", ports: "Ports", portConnected: "ConnectÃƒÂ©", portDisconnected: "DÃƒÂ©connectÃƒÂ©", portUnknown: "Inconnu", engine: "Moteur indisponible", engineText: "Le moteur ne rÃƒÂ©pond pas ou son ÃƒÂ©tat ne peut pas ÃƒÂªtre vÃƒÂ©rifiÃƒÂ©.", organization: "Organisation", role: "RÃƒÂ´le", api: "API dÃ¢â‚¬â„¢administration", apiOnline: "Disponible", apiOffline: "Non authentifiÃƒÂ©e", sessions: "Sessions actives", connected: "Clients connectÃƒÂ©s", notMeasured: "Non mesurÃƒÂ©",

    login: "AccÃƒÂ©der ÃƒÂ  lÃ¢â‚¬â„¢API de laboratoire", token: "Jeton dÃ¢â‚¬â„¢accÃƒÂ¨s", tokenHint: "Le jeton reste uniquement dans la mÃƒÂ©moire de cet onglet.", connect: "Ouvrir la session", disconnect: "Fermer la session", refresh: "Actualiser",

    hubList: "Hubs simulÃƒÂ©s", addHub: "Ajouter un hub", id: "Identifiant", name: "Nom", status: "Ãƒâ€°tat", action: "Action", actor: "Utilisateur", date: "Date et heure", result: "RÃƒÂ©sultat", noHubs: "Aucun hub simulÃƒÂ©", noHubsDetail: "Les hubs crÃƒÂ©ÃƒÂ©s ici existent uniquement dans le backend de laboratoire.", noAudit: "Aucun ÃƒÂ©vÃƒÂ©nement pour cette organisation.", unauth: "Renseignez un jeton de laboratoire pour lire lÃ¢â‚¬â„¢API.",

    unavailable: "LÃ¢â‚¬â„¢API ne rÃƒÂ©pond pas ou sa rÃƒÂ©ponse est inattendue.", unauthorized: "Jeton refusÃƒÂ©.", forbidden: "Cette action nÃ¢â‚¬â„¢est pas autorisÃƒÂ©e pour votre rÃƒÂ´le.", conflict: "Cet identifiant existe dÃƒÂ©jÃƒÂ  ou la demande est en conflit.", retry: "RÃƒÂ©essayez aprÃƒÂ¨s vÃƒÂ©rification.",

    realCreate: "CrÃƒÂ©er un hub moteur vide", newRealHub: "Nouveau hub moteur vide", realHint: "Le hub est crÃƒÂ©ÃƒÂ© sans port ni permission. Une politique signÃƒÂ©e est nÃƒÂ©cessaire pour autoriser un accÃƒÂ¨s. AprÃƒÂ¨s un dÃƒÂ©lai ou une erreur, rÃƒÂ©essayez sans modifier les champs pour reprendre la mÃƒÂªme demande.", realCreated: "Hub moteur crÃƒÂ©ÃƒÂ© ou demande reprise.", newHub: "Nouveau hub simulÃƒÂ©", reason: "Motif de lÃ¢â‚¬â„¢action", cancel: "Annuler", create: "CrÃƒÂ©er", creating: "CrÃƒÂ©ationÃ¢â‚¬Â¦", created: "Hub simulÃƒÂ© crÃƒÂ©ÃƒÂ©.", notAvailable: "Cette section nÃ¢â‚¬â„¢est pas encore dÃƒÂ©veloppÃƒÂ©e.", pending: "ChargementÃ¢â‚¬Â¦", close: "Fermer", language: "Langue"

  },

  en: {

    closeClient: "Disconnect", closeClientTitle: "Disconnect this session", closeClientHint: "This closes the observed session. If an error occurs, retry with the same reason; a new connection will not be closed.", clientClosed: "Disconnection confirmed or request already processed.",
    dashboard: "Dashboard", servers: "Servers and HA", hubs: "Hubs", clients: "Clients", identities: "Identities", policies: "Policies", audit: "Audit log", settings: "Settings",

    title: "Administration console", subtitle: "Monitor and configure Kermaria VPN in a laboratory.", lab: "LAB only", simulated: "Simulated data",

    engineAvailable: "Engine available", engineAvailableText: "Observed laboratory engine state.", realHubs: "Observed hubs", trafficCounters: "Since rebuild: received frames (bytes) / forwarding decisions (bytes) / switch rejections", observedSessions: "Observed sessions", noSessions: "No active sessions in this snapshot.", port: "Port", ports: "Ports", portConnected: "Connected", portDisconnected: "Disconnected", portUnknown: "Unknown", engine: "Engine unavailable", engineText: "The engine is not responding or its state cannot be verified.", organization: "Organization", role: "Role", api: "Administration API", apiOnline: "Available", apiOffline: "Not authenticated", sessions: "Active sessions", connected: "Connected clients", notMeasured: "Not measured",

    login: "Access the laboratory API", token: "Access token", tokenHint: "The token stays in this tabÃ¢â‚¬â„¢s memory only.", connect: "Open session", disconnect: "Close session", refresh: "Refresh",

    hubList: "Simulated hubs", addHub: "Add a hub", id: "Identifier", name: "Name", status: "State", action: "Action", actor: "User", date: "Date and time", result: "Result", noHubs: "No simulated hubs", noHubsDetail: "Hubs created here exist only in the laboratory backend.", noAudit: "No events for this organization.", unauth: "Enter a laboratory token to access the API.",

    unavailable: "The API is unavailable or returned an unexpected response.", unauthorized: "Token rejected.", forbidden: "Your role does not permit this action.", conflict: "This identifier already exists or the request conflicts.", retry: "Check the details and try again.",

    realDelete: "Delete an empty administrative hub", deleteHint: "Only empty administrative hubs can be deleted. After an error, retry with the same fields.", deleted: "Deletion confirmed or request replayed by the engine.", delete: "Delete", realCreate: "Create an empty engine hub", newRealHub: "New empty engine hub", realHint: "The hub is created without ports or permissions. A signed policy is required to allow access. After a timeout or error, retry without changing the fields to resume the same request.", realCreated: "Engine hub created or request resumed.", newHub: "New simulated hub", reason: "Reason for action", cancel: "Cancel", create: "Create", creating: "CreatingÃ¢â‚¬Â¦", created: "Simulated hub created.", notAvailable: "This section is not implemented yet.", pending: "LoadingÃ¢â‚¬Â¦", close: "Close", language: "Language"

  }

} as const;

type Lang = keyof typeof dictionaries;

type Page = "dashboard" | "servers" | "hubs" | "clients" | "identities" | "policies" | "audit" | "settings";

type Data = { organization: string; hubs: Hub[]; audit: Audit[]; engine: EngineSnapshot | null; capabilities: Capabilities };

const nav: { id: Page; icon: typeof Server }[] = [

  { id: "dashboard", icon: LayoutDashboard }, { id: "servers", icon: Server }, { id: "hubs", icon: Boxes }, { id: "clients", icon: Monitor },

  { id: "identities", icon: KeyRound }, { id: "policies", icon: ShieldCheck }, { id: "audit", icon: ClipboardList }, { id: "settings", icon: Settings }

];



function Panel({ title, icon, actions, children }: { title: string; icon: ReactNode; actions?: ReactNode; children: ReactNode }) {

  return <section className="panel"><div className="panel-heading"><h2>{icon}{title}</h2>{actions}</div>{children}</section>;

}



export default function App() {
  const mockUi = isMockUi();

  const [language, setLanguage] = useState<Lang>("fr");

  const [page, setPage] = useState<Page>("dashboard");

  const [tokenInput, setTokenInput] = useState(mockUi ? mockTokens.admin : "");

  const [token, setToken] = useState("");

  const [data, setData] = useState<Data | null>(null);

  const [error, setError] = useState("");

  const [notice, setNotice] = useState("");

  const [busy, setBusy] = useState(false);

  const [showForm, setShowForm] = useState(false);
  const [sessionTarget, setSessionTarget] = useState<SessionTarget | null>(null);
  const [realForm, setRealForm] = useState(false);
  const [deleteForm, setDeleteForm] = useState(false);
  const operationKey = useRef("");

  const modalRef = useRef<HTMLElement>(null);

  const t = dictionaries[language];

  const formatError = (key: string) => key === "unauthorized" ? t.unauthorized : key === "forbidden" ? t.forbidden : key === "conflict" ? t.conflict : t.unavailable;



  useEffect(() => {

    if (!showForm) return;

    const previous = document.activeElement as HTMLElement | null;

    const modal = modalRef.current;

    const focusable = () => Array.from(modal?.querySelectorAll<HTMLElement>("button:not([disabled]), input:not([disabled])") ?? []);

    modal?.querySelector<HTMLInputElement>("input")?.focus();

    function onKey(event: KeyboardEvent) {

      if (event.key === "Escape") { setShowForm(false); return; }

      if (event.key !== "Tab") return;

      const items = focusable();

      if (event.shiftKey && document.activeElement === items[0]) { event.preventDefault(); items.at(-1)?.focus(); }

      else if (!event.shiftKey && document.activeElement === items.at(-1)) { event.preventDefault(); items[0]?.focus(); }

    }

    document.addEventListener("keydown", onKey);

    return () => { document.removeEventListener("keydown", onKey); previous?.focus(); };

  }, [showForm]);



  async function refresh(activeToken: string) {

    setBusy(true); setError("");

    try { const next = await loadDashboard(activeToken); setData(next); setToken(activeToken); setTokenInput(""); }

    catch (e) { setError(e instanceof Error ? e.message : "unavailable"); setData(null); setToken(""); }

    finally { setBusy(false); }

  }

  async function submitHub(event: FormEvent<HTMLFormElement>) {

    event.preventDefault();

    const permission = sessionTarget ? "engine.session.disconnect" : deleteForm ? "engine.hub.delete" : realForm ? "engine.hub.create" : "simulate.hub.create";
    if (!canUse(data?.capabilities, permission, !!sessionTarget || realForm)) { setError("forbidden"); return; }
    const values = new FormData(event.currentTarget);

    setBusy(true); setError(""); setNotice("");

    try {

      if (sessionTarget) await disconnectSession(token, sessionTarget, String(values.get("reason")), operationKey.current);
      else if (deleteForm) await deleteEngineHub(token, String(values.get("id")), String(values.get("reason")), operationKey.current);
      else if (realForm) await createEngineHub(token, String(values.get("id")), String(values.get("name")), String(values.get("reason")), operationKey.current);
      else await createHub(token, String(values.get("id")), String(values.get("name")), String(values.get("reason")));

      setShowForm(false); setNotice(sessionTarget ? "clientClosed" : deleteForm ? "deleted" : realForm ? "realCreated" : "created"); setSessionTarget(null);

      const next = await loadDashboard(token); setData(next);

    } catch (e) { setError(e instanceof Error ? e.message : "unavailable"); }

    finally { setBusy(false); }

  }

  async function chooseSession(hubId: string, portId: number) {
    if (!data || !canUse(data.capabilities, "engine.session.disconnect", true)) return;
    setBusy(true); setError("");
    try {
      const target = (await sessionTargets(token, data.organization)).find(s => s.hubId === hubId && s.portId === portId);
      if (!target) throw new Error("conflict");
      operationKey.current = crypto.randomUUID(); setSessionTarget(target); setShowForm(true);
    } catch (e) { setError(e instanceof Error ? e.message : "unavailable"); }
    finally { setBusy(false); }
  }
  function disconnect() { setToken(""); setTokenInput(""); setData(null); setError(""); setNotice(""); setShowForm(false); setSessionTarget(null); }

  const heading = page === "dashboard" ? t.title : t[page];



  return <div className="app">

    <header className="topbar"><div className="brand-mark"><ShieldCheck size={24} strokeWidth={2.6}/></div><strong>Kermaria VPN</strong><span className="lab-pill">{mockUi ? "UI-MOCK â”¬Ã€ DONNâ”œÃ«ES FICTIVES" : t.lab}</span></header>

    <div className="shell"><aside className="sidebar"><nav aria-label={t.title}>{nav.map(({ id, icon: Icon }) => <button key={id} className={page === id ? "nav-item active" : "nav-item"} onClick={() => setPage(id)} aria-label={t[id]} aria-current={page === id ? "page" : undefined}><Icon size={20} aria-hidden="true"/><span>{t[id]}</span></button>)}</nav><div className="sidebar-foot">Kermaria VPN<br/><span>LAB_ONLY Ã‚Â· 0.1</span></div></aside>

      <div className="workspace"><div className="utility"><label>{t.language} <select value={language} onChange={e => { const next = e.target.value as Lang; setLanguage(next); document.documentElement.lang = next; }}><option value="fr">FranÃƒÂ§ais</option><option value="en">English</option></select></label><span className="utility-divider"/><span>{t.organization} : <strong>{data?.organization ?? "Ã¢â‚¬â€"}</strong></span><span>{t.role} : <strong>{data?.capabilities.role ?? "Ã¢â‚¬â€"}</strong></span>{token && <button className="link-button" onClick={disconnect}><LogOut size={16}/>{t.disconnect}</button>}</div>

        <main><div className="page-title"><div><h1>{heading}</h1><p>{t.subtitle}</p></div><span className="mode-label">{t.lab}</span></div>

          {mockUi && <div role="status" className="message success"><strong>MODE Dâ”œÃ«MO LOCAL</strong><span> Ã”Ã‡Ã¶ Donnâ”œÂ®es fictives en mâ”œÂ®moire. Aucun appel API, serveur VPN ou pilote.</span></div>}
          {error && <div className="message error" role="alert"><CircleAlert size={18}/><span>{formatError(error)} {t.retry}</span><button aria-label={t.close} onClick={() => setError("")}><X size={16}/></button></div>}

          {notice && <div className="message success" role="status">{notice === "clientClosed" ? t.clientClosed : notice === "deleted" ? t.deleted : notice === "realCreated" ? t.realCreated : t.created}</div>}

          {mockUi && !token && <div className="message success"><span>Choisir un compte fictif : </span><button type="button" className="secondary" onClick={() => setTokenInput(mockTokens.admin)}>Admin dâ”œÂ®mo</button><button type="button" className="secondary" onClick={() => setTokenInput(mockTokens.auditor)}>Auditeur dâ”œÂ®mo</button></div>}
          {!token && <form className="login-bar" onSubmit={e => { e.preventDefault(); void refresh(tokenInput); }}><div className="login-intro"><LockKeyhole size={22}/><div><strong>{t.login}</strong><p>{t.tokenHint}</p></div></div><label className="token-field"><span>{t.token}</span><input type="password" value={tokenInput} onChange={e => setTokenInput(e.target.value)} autoComplete="off" required minLength={32}/></label><button className="primary" disabled={busy}>{busy ? t.pending : t.connect}</button></form>}

          {page === "dashboard" && <section className="status-panel"><div className="status-head"><div className="status-icon">{data?.engine ? <Activity size={31}/> : <CloudOff size={31}/>}</div><div><h2>{data?.engine ? t.engineAvailable : t.engine}</h2><p>{data?.engine ? t.engineAvailableText : t.engineText}</p></div>{token && <button className="secondary refresh" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button>}</div><div className="status-details"><dl><div><dt>{t.organization}</dt><dd>{data?.organization ?? "Ã¢â‚¬â€"}</dd></div><div><dt>{t.api}</dt><dd>{token ? t.apiOnline : t.apiOffline}</dd></div><div><dt>{t.status}</dt><dd>{data?.engine ? t.engineAvailable : t.engine}</dd></div></dl><dl><div><dt>{t.sessions}</dt><dd>{data?.engine ? data.engine.sessions.length : "Ã¢â‚¬â€"}</dd></div><div><dt>{t.connected}</dt><dd>Ã¢â‚¬â€</dd></div><div><dt>{t.result}</dt><dd>{t.notMeasured}</dd></div></dl></div></section>}

          {(page === "dashboard" || page === "hubs") && data?.engine && <Panel title={t.realHubs} icon={<Server size={21}/>} actions={<div className="actions"><button className="secondary" disabled={busy || !canUse(data?.capabilities, "engine.hub.delete", true)} onClick={() => { setSessionTarget(null); setDeleteForm(true); setRealForm(true); operationKey.current = crypto.randomUUID(); setShowForm(true); }}>{t.realDelete}</button><button className="primary" disabled={busy || !canUse(data?.capabilities, "engine.hub.create", true)} onClick={() => { setSessionTarget(null); setDeleteForm(false); setRealForm(true); operationKey.current = crypto.randomUUID(); setShowForm(true); }}><Plus size={17}/>{t.realCreate}</button></div>}><div className="table-wrap"><table><thead><tr><th>{t.id}</th><th>{t.ports}</th><th>{t.trafficCounters}</th></tr></thead><tbody>{data.engine.hubs.map(hub => <tr key={hub.id}><td>{hub.id}</td><td>{hub.ports.map(port => `${port.id}: ${port.state === "connected" ? t.portConnected : port.state === "disconnected" ? t.portDisconnected : t.portUnknown}`).join(", ") || "Ã¢â‚¬â€"}</td><td>{hub.counters.received} ({hub.counters.receivedBytes}) / {hub.counters.forwarded} ({hub.counters.forwardedBytes}) / {hub.counters.dropped}</td></tr>)}</tbody></table></div></Panel>}

          {(page === "dashboard" || page === "clients") && data?.engine && <Panel title={t.observedSessions} icon={<Monitor size={21}/>}><div className="table-wrap"><table><thead><tr><th>Hub</th><th>{t.port}</th><th>{t.status}</th><th>{t.action}</th></tr></thead><tbody>{data.engine.sessions.length ? data.engine.sessions.map(session => <tr key={`${session.hubId}/${session.portId}`}><td>{session.hubId}</td><td>{session.portId}</td><td>{t.portConnected}</td><td><button className="secondary" disabled={busy || !canUse(data?.capabilities, "engine.session.disconnect", true)} onClick={() => void chooseSession(session.hubId, session.portId)}>{t.closeClient}</button></td></tr>) : <tr><td colSpan={4}>{t.noSessions}</td></tr>}</tbody></table></div></Panel>}

          {(page === "dashboard" || page === "hubs") && <Panel title={t.hubList} icon={<Server size={21}/>} actions={<div className="actions"><span className="mini-label">{t.simulated}</span><button className="primary" disabled={busy || !canUse(data?.capabilities, "simulate.hub.create")} onClick={() => { setSessionTarget(null); setDeleteForm(false); setRealForm(false); setShowForm(true); }}><Plus size={17}/>{t.addHub}</button>{token && <button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button>}</div>}>

            {!token ? <div className="empty">{t.unauth}</div> : data && data.hubs.length === 0 ? <div className="empty"><Boxes size={28}/><strong>{t.noHubs}</strong><span>{t.noHubsDetail}</span></div> : <div className="table-wrap"><table><thead><tr><th>{t.name}</th><th>{t.id}</th><th>{t.organization}</th><th>{t.status}</th></tr></thead><tbody>{data?.hubs.map(hub => <tr key={hub.id}><td>{hub.name}</td><td>{hub.id}</td><td>{hub.organization}</td><td>{t.simulated}</td></tr>)}</tbody></table></div>}

          </Panel>}

          {(page === "dashboard" || page === "audit") && <Panel title={t.audit} icon={<ClipboardList size={21}/>} actions={token ? <button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button> : undefined}>

            {!token ? <div className="empty">{t.unauth}</div> : !data?.audit.length ? <div className="empty"><ClipboardList size={28}/><span>{t.noAudit}</span></div> : <div className="table-wrap"><table><thead><tr><th>{t.date}</th><th>{t.actor}</th><th>{t.action}</th><th>{t.result}</th></tr></thead><tbody>{data.audit.slice(0, 12).map((entry, index) => <tr key={entry.At + index}><td>{new Date(entry.At).toLocaleString(language)}</td><td>{entry.Actor}</td><td>{entry.Action}</td><td>{entry.Result}</td></tr>)}</tbody></table></div>}

          </Panel>}

          {page === "clients" && !data?.engine && <Panel title={t.observedSessions} icon={<CloudOff size={21}/>}><div className="empty">{t.engineText}</div></Panel>}

          {!["dashboard", "hubs", "audit", "clients"].includes(page) && <Panel title={heading} icon={<Activity size={21}/>}><div className="empty"><CircleAlert size={26}/>{t.notAvailable}</div></Panel>}

        </main></div></div>

    {showForm && <div className="modal-backdrop"><section ref={modalRef} className="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title"><div className="modal-title"><h2 id="modal-title">{sessionTarget ? t.closeClientTitle : deleteForm ? t.realDelete : realForm ? t.newRealHub : t.newHub}</h2><button aria-label={t.close} onClick={() => setShowForm(false)}><X size={19}/></button></div>{error && <div className="message error" role="alert">{formatError(error)}</div>}{sessionTarget ? <p>{sessionTarget.hubId} / {sessionTarget.portId} / {sessionTarget.generation} Ã¢â‚¬â€ {t.closeClientHint}</p> : realForm && <p>{deleteForm ? t.deleteHint : t.realHint}</p>}<form onSubmit={e => void submitHub(e)}>{!sessionTarget && <label>{t.id}<input name="id" required pattern="[A-Za-z0-9_\-]{1,64}" maxLength={64}/></label>}{!sessionTarget && !deleteForm && <label>{t.name}<input name="name" required maxLength={128}/></label>}<label>{t.reason}<input name="reason" required minLength={3} maxLength={200}/></label><div className="modal-actions"><button type="button" className="secondary" onClick={() => setShowForm(false)}>{t.cancel}</button><button className="primary" disabled={busy}>{busy ? t.pending : sessionTarget ? t.closeClient : deleteForm ? t.delete : t.create}</button></div></form></section></div>}

  </div>;

}
