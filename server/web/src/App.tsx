import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";

import { Activity, Boxes, CircleAlert, ClipboardList, CloudOff, KeyRound, LayoutDashboard, LockKeyhole, LogOut, Monitor, Plus, RefreshCw, Server, Settings, ShieldCheck, X } from "lucide-react";
import { ProviderConnectForm } from "./ProviderConnectForm";
import { ProviderPlanForm } from "./ProviderPlanForm";
import { ProviderRuntimePanel } from "./ProviderRuntimePanel";
import { UpdateSection } from "./UpdateSection";
import { NetworkAccessSection } from "./NetworkAccessSection";
import { ListenersSection } from "./ListenersSection";
import { PortChangesSection } from "./PortChangesSection";
import { ManagedAdaptersSection } from "./ManagedAdaptersSection";
import { ProviderConnectAttempt } from "./api";
import { deploymentLabel, deploymentSubtitle, loadDeploymentInfo, type DeploymentInfo } from "./deploymentMode";

import { loginAdmin, loginWindowsAdmin, restoreAdminSession, logoutAdmin, enrollClient, parseEnrollmentAcl, listEnrollments, listEffectiveSessions, readEffectiveL3, validatePublicCa, publicManifest, type Enrollment, type EnrollmentList, type EffectiveSessionList, type EffectiveL3Summary, type EffectiveSession, createEngineHub, deleteEngineHub, createHub, loadDashboard, sessionTargets, disconnectSession, canUse, type Capabilities, type SessionTarget, type Audit, type Hub, type EngineSnapshot, type ProviderInventory } from "./api";



const dictionaries = {

  fr: {
    planTitle: "Planification consultative", planHint: "Sélection explicite en lecture seule ; aucune route, règle DNS ou session n’est modifiée. Aucun repli automatique.", planProvider: "Identifiant du provider", planProtocol: "Protocole", planLayer: "Couche", planRoutes: "Préfixes IPv4 (séparés par des virgules)", planDns: "Suffixes DNS (séparés par des virgules)", planSubmit: "Demander une planification", planUnavailable: "Planification indisponible : les droits signés ou le planificateur ne sont pas raccordés.", planError: "La réponse de planification est indisponible ou a été refusée.",
    providers: "Protocoles du moteur", providerHint: "Capacités implémentées, sans preuve de configuration ni de connexion. Disponibilité QUIC non vérifiée ; aucun repli automatique.", providerUnavailable: "Inventaire des protocoles indisponible.", unsupported: "Non pris en charge", readinessUnknown: "Disponibilité non vérifiée", quicObserved: "Sessions QUIC admises observées", yes: "Oui", no: "Non",
    workstation: "Poste", gateway: "Passerelle", closeClient: "Déconnecter", closeClientTitle: "Déconnecter cette session", closeClientHint: "Cette action ferme la session observée. En cas d'erreur, réessayez avec le même motif ; une nouvelle connexion ne sera pas fermée.", clientClosed: "Déconnexion confirmée ou demande déjà traitée.",
    realDelete: "Supprimer un hub administratif vide", deleteHint: "Seuls les hubs administratifs vides peuvent être supprimés. Après une erreur, réessayez avec les mêmes champs.", deleted: "Suppression confirmée ou demande reprise par le moteur.", delete: "Supprimer",

    updates: "Mises à jour", dashboard: "Tableau de bord", servers: "Serveurs et HA", hubs: "Hubs", portsPage: "Ports", listeners: "Listeners VPN", diagnostics: "Diagnostics", clients: "Clients", identities: "Identités", policies: "Politiques", audit: "Journal", settings: "Paramètres",
    observedPorts: "Ports observés", noPorts: "Aucun port observé dans cet instantané.", diagnosticsHint: "État de l’API et du moteur à la dernière actualisation. Aucune mesure de connectivité ou de route Windows.", configured: "Configuré", notConfigured: "Non configuré", engineRead: "Lecture moteur", engineControl: "Contrôle moteur", hubCount: "Hubs observés", portCount: "Ports observés", sessionCount: "Sessions observées", noEngineSnapshot: "Instantané moteur indisponible ; les nombres de ports et sessions ne sont pas connus.",
    effectiveSessions: "Sessions authentifiées du moteur", policyRevision: "Révision appliquée", inspectGrant: "Lire le droit L3", noGrant: "Aucun droit L3 démontré pour cette session.", noEffectiveSessions: "Aucune session authentifiée observée.", policyHint: "Lecture seule du droit issu de la politique appliquée par le moteur. Une route affichée ne prouve pas sa présence dans Windows.", signedRoutes: "Routes autorisées", splitDns: "DNS split tunnel autorisé", policyHash: "Empreinte de politique", noSignedRoutes: "Aucune route autorisée", noSplitDns: "Aucun DNS autorisé",

    title: "Console d’administration", subtitle: "Supervision et configuration de Kermaria VPN en laboratoire.", lab: "LAB uniquement", simulated: "Données simulées",

    engineAvailable: "Moteur disponible", engineAvailableText: "État observé du moteur de laboratoire.", realHubs: "Hubs observés", trafficCounters: "Depuis reconstruction : trames reçues (octets) / livraisons décidées (octets) / rejets du switch", observedSessions: "Sessions observées", noSessions: "Aucune session active dans cet instantané.", port: "Port", ports: "Ports", portConnected: "Connecté", portDisconnected: "Déconnecté", portUnknown: "Inconnu", engine: "Moteur indisponible", engineText: "Le moteur ne répond pas ou son état ne peut pas être vérifié.", organization: "Organisation", role: "Rôle", api: "API d’administration", apiOnline: "Disponible", apiOffline: "Non authentifiée", sessions: "Sessions actives", connected: "Clients connectés", notMeasured: "Non mesuré",

    login: "Accéder à l’API de laboratoire", token: "Jeton d’accès", tokenHint: "Le jeton sert uniquement à ouvrir une session d’administration de 15 minutes.", connect: "Ouvrir la session", disconnect: "Fermer la session", refresh: "Actualiser",

    hubList: "Hubs simulés", addHub: "Ajouter un hub", id: "Identifiant", name: "Nom", status: "État", action: "Action", actor: "Utilisateur", date: "Date et heure", result: "Résultat", noHubs: "Aucun hub simulé", noHubsDetail: "Les hubs créés ici existent uniquement dans le backend de laboratoire.", noAudit: "Aucun événement pour cette organisation.", unauth: "Renseignez un jeton de laboratoire pour lire l’API.",

    unavailable: "L’API ne répond pas ou sa réponse est inattendue.", unauthorized: "Jeton refusé.", forbidden: "Cette action n’est pas autorisée pour votre rôle.", conflict: "Cet identifiant existe déjà ou la demande est en conflit.", retry: "Réessayez après vérification.",

    realCreate: "Créer un hub moteur vide", newRealHub: "Nouveau hub moteur vide", realHint: "Le hub est créé sans port ni permission. Une politique signée est nécessaire pour autoriser un accès. Après un délai ou une erreur, réessayez sans modifier les champs pour reprendre la même demande.", realCreated: "Hub moteur créé ou demande reprise.", newHub: "Nouveau hub simulé", reason: "Motif de l’action", cancel: "Annuler", create: "Créer", creating: "Création…", created: "Hub simulé créé.", notAvailable: "Cette section n’est pas encore développée.", pending: "Chargement…", close: "Fermer", language: "Langue"

  },

  en: {
    planTitle: "Advisory planning", planHint: "Explicit read-only selection; no route, DNS rule or session is changed. No automatic fallback.", planProvider: "Provider ID", planProtocol: "Protocol", planLayer: "Layer", planRoutes: "IPv4 prefixes (comma separated)", planDns: "DNS suffixes (comma separated)", planSubmit: "Request a plan", planUnavailable: "Planning unavailable: signed grants or the planner are not connected.", planError: "The planning response is unavailable or was rejected.",
    providers: "Engine protocols", providerHint: "Implemented capabilities do not prove configuration or connectivity. QUIC readiness is unverified; no automatic fallback.", providerUnavailable: "Protocol inventory unavailable.", unsupported: "Unsupported", readinessUnknown: "Availability unverified", quicObserved: "Observed admitted QUIC sessions", yes: "Yes", no: "No",

    workstation: "Device", gateway: "Gateway", closeClient: "Disconnect", closeClientTitle: "Disconnect this session", closeClientHint: "This closes the observed session. If an error occurs, retry with the same reason; a new connection will not be closed.", clientClosed: "Disconnection confirmed or request already processed.",
    updates: "Updates", dashboard: "Dashboard", servers: "Servers and HA", hubs: "Hubs", portsPage: "Ports", listeners: "Listeners VPN", diagnostics: "Diagnostics", clients: "Clients", identities: "Identities", policies: "Policies", audit: "Audit log", settings: "Settings",
    observedPorts: "Observed ports", noPorts: "No ports observed in this snapshot.", diagnosticsHint: "API and engine state at the last refresh. This is not a Windows route or connectivity measurement.", configured: "Configured", notConfigured: "Not configured", engineRead: "Engine read", engineControl: "Engine control", hubCount: "Observed hubs", portCount: "Observed ports", sessionCount: "Observed sessions", noEngineSnapshot: "Engine snapshot unavailable; port and session counts are unknown.",
    effectiveSessions: "Authenticated engine sessions", policyRevision: "Applied revision", inspectGrant: "Read L3 grant", noGrant: "No L3 grant demonstrated for this session.", noEffectiveSessions: "No authenticated sessions observed.", policyHint: "Read-only grant from the policy applied by the engine. A displayed route does not prove its presence in Windows.", signedRoutes: "Authorized routes", splitDns: "Authorized split DNS", policyHash: "Policy fingerprint", noSignedRoutes: "No authorized routes", noSplitDns: "No authorized DNS",

    title: "Administration console", subtitle: "Monitor and configure Kermaria VPN in a laboratory.", lab: "LAB only", simulated: "Simulated data",

    engineAvailable: "Engine available", engineAvailableText: "Observed laboratory engine state.", realHubs: "Observed hubs", trafficCounters: "Since rebuild: received frames (bytes) / forwarding decisions (bytes) / switch rejections", observedSessions: "Observed sessions", noSessions: "No active sessions in this snapshot.", port: "Port", ports: "Ports", portConnected: "Connected", portDisconnected: "Disconnected", portUnknown: "Unknown", engine: "Engine unavailable", engineText: "The engine is not responding or its state cannot be verified.", organization: "Organization", role: "Role", api: "Administration API", apiOnline: "Available", apiOffline: "Not authenticated", sessions: "Active sessions", connected: "Connected clients", notMeasured: "Not measured",

    login: "Access the laboratory API", token: "Access token", tokenHint: "The token opens a 15-minute administration session.", connect: "Open session", disconnect: "Close session", refresh: "Refresh",

    hubList: "Simulated hubs", addHub: "Add a hub", id: "Identifier", name: "Name", status: "State", action: "Action", actor: "User", date: "Date and time", result: "Result", noHubs: "No simulated hubs", noHubsDetail: "Hubs created here exist only in the laboratory backend.", noAudit: "No events for this organization.", unauth: "Enter a laboratory token to access the API.",

    unavailable: "The API is unavailable or returned an unexpected response.", unauthorized: "Token rejected.", forbidden: "Your role does not permit this action.", conflict: "This identifier already exists or the request conflicts.", retry: "Check the details and try again.",

    realDelete: "Delete an empty administrative hub", deleteHint: "Only empty administrative hubs can be deleted. After an error, retry with the same fields.", deleted: "Deletion confirmed or request replayed by the engine.", delete: "Delete", realCreate: "Create an empty engine hub", newRealHub: "New empty engine hub", realHint: "The hub is created without ports or permissions. A signed policy is required to allow access. After a timeout or error, retry without changing the fields to resume the same request.", realCreated: "Engine hub created or request resumed.", newHub: "New simulated hub", reason: "Reason for action", cancel: "Cancel", create: "Create", creating: "Creating…", created: "Simulated hub created.", notAvailable: "This section is not implemented yet.", pending: "Loading…", close: "Close", language: "Language"

  }

} as const;

type Lang = keyof typeof dictionaries;

type Page = "updates" | "dashboard" | "servers" | "hubs" | "portsPage" | "listeners" | "diagnostics" | "clients" | "identities" | "policies" | "audit" | "settings";

type Data = { organization: string; hubs: Hub[]; audit: Audit[]; engine: EngineSnapshot | null; providers: ProviderInventory | null; capabilities: Capabilities };

const nav: { id: Page; icon: typeof Server }[] = [

  { id: "dashboard", icon: LayoutDashboard }, { id: "servers", icon: Server }, { id: "hubs", icon: Boxes }, { id: "portsPage", icon: Activity }, { id: "listeners", icon: Server }, { id: "clients", icon: Monitor },

  { id: "updates", icon: RefreshCw }, { id: "identities", icon: KeyRound }, { id: "policies", icon: ShieldCheck }, { id: "diagnostics", icon: CircleAlert }, { id: "audit", icon: ClipboardList }, { id: "settings", icon: Settings }

];



function Panel({ title, icon, actions, children }: { title: string; icon: ReactNode; actions?: ReactNode; children: ReactNode }) {

  return <section className="panel"><div className="panel-heading"><h2>{icon}{title}</h2>{actions}</div>{children}</section>;

}



export default function App() {

  const [language, setLanguage] = useState<Lang>("fr");
  const providerConnectAttempt = useRef(new ProviderConnectAttempt());

  const [page, setPage] = useState<Page>("dashboard");

  const [tokenInput, setTokenInput] = useState("");

  const [token, setToken] = useState("");

  const [data, setData] = useState<Data | null>(null);
  const [deployment, setDeployment] = useState<DeploymentInfo | null>(null);

  const [error, setError] = useState("");

  const [notice, setNotice] = useState("");

  const [busy, setBusy] = useState(false);

  const [showForm, setShowForm] = useState(false);
  const [sessionTarget, setSessionTarget] = useState<SessionTarget | null>(null);
  const [realForm, setRealForm] = useState(false);
  const [enrollmentNotice, setEnrollmentNotice] = useState("");
  const [isolatedFirstPort, setIsolatedFirstPort] = useState(false);
  const [enrollmentList, setEnrollmentList] = useState<EnrollmentList | null>(null);
  const [listError, setListError] = useState(false);
  const [effectiveSessions, setEffectiveSessions] = useState<EffectiveSessionList | null>(null);
  const [effectiveGrant, setEffectiveGrant] = useState<EffectiveL3Summary | null>(null);
  const [selectedGrantKey, setSelectedGrantKey] = useState("");
  const [policyError, setPolicyError] = useState(false);
  const [policyBusy, setPolicyBusy] = useState(false);
  const enrollmentKey = useRef("");
  const [pendingEnrollment, setPendingEnrollment] = useState<{ input: Enrollment; reason: string; key: string; organization: string } | null>(null);
  const [confirmedRevision, setConfirmedRevision] = useState<number | null>(null);
  const [deleteForm, setDeleteForm] = useState(false);
  const operationKey = useRef("");

  const modalRef = useRef<HTMLElement>(null);

  const mode = data?.capabilities.mode ?? deployment?.mode;
  const modeLabel = deploymentLabel(mode, language);
  const base = dictionaries[language];
  const t = { ...base,
    subtitle: deploymentSubtitle(mode, language),
    login: language === "fr" ? "Connexion à l’administration" : "Administration sign-in",
    tokenHint: deployment?.windowsAuthentication ? (language === "fr" ? "Utilisez votre compte Windows autorisé." : "Use your authorized Windows account.") : base.tokenHint,
    unauth: language === "fr" ? "Connectez-vous pour consulter les données disponibles." : "Sign in to view available data.",
    unauthorized: language === "fr" ? "Authentification refusée." : "Authentication refused.",
    engineAvailableText: language === "fr" ? "État observé du moteur." : "Observed engine state."
  };

  const formatError = (key: string) => key === "unauthorized" ? t.unauthorized : key === "forbidden" ? t.forbidden : key === "conflict" ? t.conflict : key === "invalid_manifest" ? "Paramètres de profil ou certificat CA invalides." : key === "invalid_acl" ? "Saisissez des ACL valides ou choisissez le premier port isolé." : t.unavailable;

  useEffect(() => { let active = true; void restoreAdminSession().then(csrf => { if (active) void refresh(csrf); }).catch(() => {}); return () => { active = false; }; }, []);
  useEffect(() => { let active = true; void loadDeploymentInfo().then(value => { if (active) setDeployment(value); }).catch(() => {}); return () => { active = false; }; }, []);

  useEffect(() => {
    let active = true;
    setEnrollmentList(null); setListError(false);
    if (token && data?.organization) listEnrollments(token, data.organization).then(value => { if (active) setEnrollmentList(value); }).catch(() => { if (active) setListError(true); });
    return () => { active = false; };
  }, [token, data]);
  useEffect(() => {
    let active = true;
    setEffectiveSessions(null); setEffectiveGrant(null); setSelectedGrantKey(""); setPolicyError(false);
    if (page === "policies" && token && data?.organization && data.capabilities.role === "admin")
      listEffectiveSessions(data.organization).then(value => { if (active) setEffectiveSessions(value); })
        .catch(() => { if (active) setPolicyError(true); });
    return () => { active = false; };
  }, [page, token, data]);

  async function chooseGrant(session: EffectiveSession) {
    if (!data || !effectiveSessions || policyBusy) return;
    setPolicyBusy(true); setPolicyError(false); setEffectiveGrant(null);
    setSelectedGrantKey(`${session.hubId}/${session.portId}`);
    try { setEffectiveGrant(await readEffectiveL3(data.organization, effectiveSessions.revision, session)); }
    catch { setPolicyError(true); }
    finally { setPolicyBusy(false); }
  }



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

  async function submitEnrollment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!data || !canUse(data.capabilities, "engine.enrollment.create", true)) { setError("forbidden"); return; }
    const form = new FormData(event.currentTarget);
    let rules: Enrollment["acl"];
    try { rules = parseEnrollmentAcl(String(form.get("acl") ?? ""), isolatedFirstPort); }
    catch { setError("invalid_acl"); return; }
    setBusy(true); setError(""); setEnrollmentNotice(""); setConfirmedRevision(null);
    try {
      const input: Enrollment = { hubId: String(form.get("hubId")), portId: Number(form.get("portId")), vlanId: Number(form.get("vlanId")), clientId: String(form.get("clientId")), mac: String(form.get("mac")), certificateThumbprint: String(form.get("thumbprint")), certificateDerBase64: String(form.get("certificate")).trim(), acl: rules };
      const reason = String(form.get("reason"));
      const key = enrollmentKey.current || (enrollmentKey.current = crypto.randomUUID());
      const result = await enrollClient(token, data.organization, input, reason, key);
      setPendingEnrollment({ input, reason, key, organization: data.organization });
      setConfirmedRevision(null);
      setEnrollmentNotice(`État confirmé : ${result.state} · révision ${result.revision}. La connexion est observée séparément.`);
      enrollmentKey.current = "";
      setData(await loadDashboard(token));
    } catch (e) { setError(e instanceof Error ? e.message : "unavailable"); }
    finally { setBusy(false); }
  }
  async function confirmEnrollment() {
    if (!pendingEnrollment || !data || data.organization !== pendingEnrollment.organization) return;
    setBusy(true); setError(""); setConfirmedRevision(null);
    try {
      const result = await enrollClient(token, pendingEnrollment.organization, pendingEnrollment.input, pendingEnrollment.reason, pendingEnrollment.key, true);
      setConfirmedRevision(result.revision); setEnrollmentNotice(`Politique appliquée confirmée : révision ${result.revision}. La connexion est observée séparément.`);
      setData(await loadDashboard(token));
    } catch (e) { setError(e instanceof Error ? e.message : "unavailable"); }
    finally { setBusy(false); }
  }
  async function exportManifest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!pendingEnrollment || !confirmedRevision || !data || data.organization !== pendingEnrollment.organization) return;
    const form = new FormData(event.currentTarget);
    setBusy(true); setError("");
    try {
      const ca = String(form.get("ca")).trim();
      const root = await validatePublicCa(token, ca);
      const confirmation = await enrollClient(token, pendingEnrollment.organization, pendingEnrollment.input, pendingEnrollment.reason, pendingEnrollment.key, true);
      if (confirmation.revision !== confirmedRevision) { setConfirmedRevision(null); throw new Error("conflict"); }
      const manifest = publicManifest(pendingEnrollment.organization, pendingEnrollment.input, confirmation.revision, {profileId:String(form.get("profileId")), displayName:String(form.get("displayName")), sid:String(form.get("sid")), localIp:String(form.get("localIp")), remoteIp:String(form.get("remoteIp")), remotePort:String(form.get("remotePort")), luid:String(form.get("luid")), instanceId:String(form.get("instanceId")), serverName:String(form.get("serverName")), ca, l3Required:form.get("l3Required") === "on"}, root);
      const url = URL.createObjectURL(new Blob([JSON.stringify(manifest, null, 2)], {type:"application/json"}));
      const anchor = document.createElement("a"); anchor.href = url; anchor.download = "kermaria-profil-public.json"; anchor.click(); URL.revokeObjectURL(url);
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
  async function disconnect() { try { await logoutAdmin(token); setToken(""); setTokenInput(""); setData(null); setError(""); setNotice(""); setEnrollmentNotice(""); setPendingEnrollment(null); setConfirmedRevision(null); setShowForm(false); setSessionTarget(null); } catch { setError("unavailable"); } }
  async function login() { const secret = tokenInput; setTokenInput(""); setBusy(true); setError(""); try { const csrf = await loginAdmin(secret); await refresh(csrf); } catch (e) { setError(e instanceof Error ? e.message : "unavailable"); setBusy(false); } }

  async function loginWindows() { setBusy(true); setError(""); try { const csrf = await loginWindowsAdmin(); await refresh(csrf); } catch (e) { setError(e instanceof Error ? e.message : "unavailable"); setBusy(false); } }
  const heading = page === "dashboard" ? t.title : t[page];
  const localPortKeys = new Set((data?.engine?.localPorts ?? []).map(port => `${port.hubId}/${port.portId}`));
  const observedPorts = data?.engine?.hubs.flatMap(hub => hub.ports.map(port => ({ hubId: hub.id, ...port }))) ?? [];



  return <div className="app">

    <header className="topbar"><div className="brand-mark"><ShieldCheck size={24} strokeWidth={2.6}/></div><strong>Kermaria VPN</strong><span className="lab-pill">{modeLabel}</span></header>

    <div className="shell"><aside className="sidebar"><nav aria-label={t.title}>{nav.map(({ id, icon: Icon }) => <button key={id} className={page === id ? "nav-item active" : "nav-item"} onClick={() => setPage(id)} aria-label={t[id]} aria-current={page === id ? "page" : undefined}><Icon size={20} aria-hidden="true"/><span>{t[id]}</span></button>)}</nav><div className="sidebar-foot">Kermaria VPN<br/><span>{modeLabel}</span></div></aside>

      <div className="workspace"><div className="utility"><label>{t.language} <select value={language} onChange={e => { const next = e.target.value as Lang; setLanguage(next); document.documentElement.lang = next; }}><option value="fr">Français</option><option value="en">English</option></select></label><span className="utility-divider"/><span>{t.organization} : <strong>{data?.organization ?? "—"}</strong></span><span>{t.role} : <strong>{data?.capabilities.role ?? "—"}</strong></span>{token && <button className="link-button" onClick={() => void disconnect()}><LogOut size={16}/>{t.disconnect}</button>}</div>

        <main><div className="page-title"><div><h1>{heading}</h1><p>{t.subtitle}</p></div><span className="mode-label">{modeLabel}</span></div>

          {error && <div className="message error" role="alert"><CircleAlert size={18}/><span>{formatError(error)} {t.retry}</span><button aria-label={t.close} onClick={() => setError("")}><X size={16}/></button></div>}

          {notice && <div className="message success" role="status">{notice === "clientClosed" ? t.clientClosed : notice === "deleted" ? t.deleted : notice === "realCreated" ? t.realCreated : t.created}</div>}

          {!token && <form className="login-bar" onSubmit={e => { e.preventDefault(); void login(); }}><div className="login-intro"><LockKeyhole size={22}/><div><strong>{t.login}</strong><p>{t.tokenHint}</p></div></div>{deployment?.windowsAuthentication !== false && <button type="button" className="primary" disabled={busy} onClick={() => void loginWindows()}>{language === "fr" ? "Connexion Windows" : "Windows sign-in"}</button>}{!deployment?.windowsAuthentication && <><label className="token-field"><span>{t.token}</span><input type="password" value={tokenInput} onChange={e => setTokenInput(e.target.value)} autoComplete="off" required minLength={32}/></label><button className="primary" disabled={busy}>{busy ? t.pending : t.connect}</button></>}</form>}

          {page === "listeners" && token && data && <ListenersSection key={`${data.organization}:${token}`} csrf={token} organization={data.organization} canRead={data.capabilities.role === "admin" && canUse(data.capabilities, "engine.listeners.read")} canWrite={data.capabilities.role === "admin" && canUse(data.capabilities, "engine.listeners.write")} />}
          {page === "listeners" && !token && <Panel title={t.listeners} icon={<Server size={21}/>}><div className="empty">{t.unauth}</div></Panel>}
          {page === "clients" && token && data && canUse(data.capabilities, "managed.adapter.observe") &&
            <ManagedAdaptersSection key={data.organization + ":" + token} csrf={token} organization={data.organization}
              canConfigure={canUse(data.capabilities, "managed.adapter.configuration")}
              canOperate={canUse(data.capabilities, "managed.adapter.operation")}
              canEnroll={canUse(data.capabilities, "managed.adapter.enrollment")} canOverride={canUse(data.capabilities, "managed.adapter.override")} />}
          {page === "policies" && token && data && <NetworkAccessSection csrf={token} canManage={data.capabilities.role === "admin"} />}
          {page === "updates" && token && data && <UpdateSection csrf={token} organization={data.organization} canManage={data.capabilities.role === "admin"} />}
          {page === "updates" && !token && <Panel title={t.updates} icon={<RefreshCw size={21}/>}><div className="empty">{t.unauth}</div></Panel>}
          {page === "dashboard" && <section className="status-panel"><div className="status-head"><div className="status-icon">{data?.engine ? <Activity size={31}/> : <CloudOff size={31}/>}</div><div><h2>{data?.engine ? t.engineAvailable : t.engine}</h2><p>{data?.engine ? t.engineAvailableText : t.engineText}</p></div>{token && <button className="secondary refresh" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button>}</div><div className="status-details"><dl><div><dt>{t.organization}</dt><dd>{data?.organization ?? "—"}</dd></div><div><dt>{t.api}</dt><dd>{token ? t.apiOnline : t.apiOffline}</dd></div><div><dt>{t.status}</dt><dd>{data?.engine ? t.engineAvailable : t.engine}</dd></div></dl><dl><div><dt>{t.sessions}</dt><dd>{data?.engine ? data.engine.sessions.length : "—"}</dd></div><div><dt>{t.connected}</dt><dd>{data?.engine?.connectedClients ?? "—"}</dd></div><div><dt>{t.result}</dt><dd>{t.notMeasured}</dd></div></dl></div></section>}

          {page === "hubs" && data?.engine && <p className="panel-note">
            {language === "fr" ?
              "Un hub ne choisit pas son protocole : les protocoles VPN sont globaux. Chaque connexion cliente sélectionne un seul protocole. La liste des moteurs opérationnels et les profils clients sont vérifiés séparément." :
              "A hub does not choose a protocol: VPN protocols are global. Each client connection selects exactly one protocol. Engine readiness and client access profiles are checked separately."}
          </p>}          {(page === "dashboard" || page === "hubs") && data?.engine && <Panel title={t.realHubs} icon={<Server size={21}/>} actions={<div className="actions"><button className="secondary" disabled={busy || !canUse(data?.capabilities, "engine.hub.delete", true)} onClick={() => { setSessionTarget(null); setDeleteForm(true); setRealForm(true); operationKey.current = crypto.randomUUID(); setShowForm(true); }}>{t.realDelete}</button><button className="primary" disabled={busy || !canUse(data?.capabilities, "engine.hub.create", true)} onClick={() => { setSessionTarget(null); setDeleteForm(false); setRealForm(true); operationKey.current = crypto.randomUUID(); setShowForm(true); }}><Plus size={17}/>{t.realCreate}</button></div>}><div className="table-wrap"><table><thead><tr><th>{t.id}</th><th>{t.ports}</th><th>{t.trafficCounters}</th></tr></thead><tbody>{data.engine.hubs.map(hub => <tr key={hub.id}><td>{hub.id}</td><td>{hub.ports.map(port => `${port.id}: ${port.state === "connected" ? t.portConnected : port.state === "disconnected" ? t.portDisconnected : t.portUnknown}`).join(", ") || "—"}</td><td>{hub.counters.received} ({hub.counters.receivedBytes}) / {hub.counters.forwarded} ({hub.counters.forwardedBytes}) / {hub.counters.dropped}</td></tr>)}</tbody></table></div></Panel>}

          {(page === "dashboard" || page === "clients") && data?.engine && <Panel title={t.observedSessions} icon={<Monitor size={21}/>}><div className="table-wrap"><table><thead><tr><th>{t.workstation}</th><th>Hub</th><th>{t.port}</th><th>{t.status}</th><th>Transport</th><th>Listener</th><th>{t.action}</th></tr></thead><tbody>{data.engine.sessions.length ? data.engine.sessions.map(session => <tr key={`${session.hubId}/${session.portId}`}><td>{session.clientId || "—"}{session.role === "gateway" && <> · {t.gateway}</>}</td><td>{session.hubId}</td><td>{session.portId}</td><td>{t.portConnected}</td><td>{session.transport ?? (language === "fr" ? "Indisponible" : "Unavailable")}</td><td>{session.listenerId ?? (language === "fr" ? "Indisponible" : "Unavailable")}</td><td><button className="secondary" disabled={busy || session.role === "gateway" || !canUse(data?.capabilities, "engine.session.disconnect", true)} onClick={() => void chooseSession(session.hubId, session.portId)}>{t.closeClient}</button></td></tr>) : <tr><td colSpan={7}>{t.noSessions}</td></tr>}</tbody></table></div></Panel>}

          {page === "policies" && <Panel title={t.effectiveSessions} icon={<ShieldCheck size={21}/>} actions={token ? <button className="secondary" onClick={() => void refresh(token)} disabled={busy || policyBusy}><RefreshCw size={16}/>{t.refresh}</button> : undefined}>
            {!token ? <div className="empty">{t.unauth}</div> : data?.capabilities.role !== "admin" ? <div className="empty">{t.forbidden}</div> : <>
              <p className="panel-note">{t.policyHint}</p>
              {policyError && <p className="panel-note" role="alert">{t.unavailable}</p>}
              {!effectiveSessions ? <div className="empty">{policyError ? t.unavailable : t.pending}</div> : <>
                <p className="panel-note">{t.policyRevision} : {effectiveSessions.revision}</p>
                <div className="table-wrap"><table><thead><tr><th>Hub</th><th>{t.port}</th><th>{t.status}</th><th>{t.action}</th></tr></thead><tbody>
                  {effectiveSessions.sessions.length ? effectiveSessions.sessions.map(session => <tr key={`${session.hubId}/${session.portId}`}><td>{session.hubId}</td><td>{session.portId}</td><td>{t.portConnected}</td><td><button className="secondary" disabled={policyBusy || !session.certificateThumbprint} onClick={() => void chooseGrant(session)}>{t.inspectGrant}</button></td></tr>) : <tr><td colSpan={4}>{t.noEffectiveSessions}</td></tr>}
                </tbody></table></div>
                {selectedGrantKey && <div className="policy-grant"><h3>{selectedGrantKey}</h3>{policyBusy ? <p>{t.pending}</p> : effectiveGrant ? <>
                  <p>{t.policyHash} : <code>{effectiveGrant.policySha256}</code></p>
                  <h4>{t.signedRoutes}</h4>{effectiveGrant.routes.length ? <ul>{effectiveGrant.routes.map(route => <li key={route.prefix}>{route.prefix} → {route.nextHop}</li>)}</ul> : <p>{t.noSignedRoutes}</p>}
                  <h4>{t.splitDns}</h4>{effectiveGrant.dns.length ? <ul>{effectiveGrant.dns.map(rule => <li key={rule.suffix}>{rule.suffix} → {rule.servers.join(", ")}</li>)}</ul> : <p>{t.noSplitDns}</p>}
                </> : !policyError && <p>{t.noGrant}</p>}</div>}
              </>}
            </>}
          </Panel>}

          {page === "portsPage" && <Panel title={t.observedPorts} icon={<Activity size={21}/>} actions={token ? <button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button> : undefined}>
            {!token ? <div className="empty">{t.unauth}</div> : !data?.engine ? <div className="empty">{t.noEngineSnapshot}</div> : <div className="table-wrap"><table><thead><tr><th>Hub</th><th>{t.port}</th><th>{t.status}</th></tr></thead><tbody>{observedPorts.length ? observedPorts.map(port => <tr key={`${port.hubId}/${port.id}`}><td>{port.hubId}</td><td>{port.id}</td><td>{port.state === "connected" ? t.portConnected : port.state === "disconnected" ? t.portDisconnected : t.portUnknown}{localPortKeys.has(`${port.hubId}/${port.id}`) && <> · {language === "fr" ? "Port local Wintun" : "Local Wintun port"}</>}</td></tr>) : <tr><td colSpan={3}>{t.noPorts}</td></tr>}</tbody></table></div>}
          </Panel>}

          {page === "portsPage" && token && data && <PortChangesSection key={`${data.organization}:${token}`} csrf={token} organization={data.organization} allowed={data.capabilities.mode === "LAB_ONLY" && data.capabilities.role === "admin" && canUse(data.capabilities, "engine.port.change", true)} />}

          {page === "diagnostics" && <Panel title={t.diagnostics} icon={<CircleAlert size={21}/>} actions={token ? <button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button> : undefined}>
            {!token ? <div className="empty">{t.unauth}</div> : !data ? <div className="empty">{t.pending}</div> : <><p className="panel-note">{t.diagnosticsHint}</p><div className="table-wrap"><table><tbody>
              <tr><th scope="row">{t.organization}</th><td>{data.organization}</td></tr>
              <tr><th scope="row">{t.role}</th><td>{data.capabilities.role}</td></tr>
              <tr><th scope="row">{t.engineRead}</th><td>{data.capabilities.engineReadConfigured ? t.configured : t.notConfigured}</td></tr>
              <tr><th scope="row">{t.engineControl}</th><td>{data.capabilities.engineControlConfigured ? t.configured : t.notConfigured}</td></tr>
              <tr><th scope="row">{t.status}</th><td>{data.engine ? t.engineAvailable : t.engine}</td></tr>
              <tr><th scope="row">{t.hubCount}</th><td>{data.engine ? data.engine.hubs.length : "—"}</td></tr>
              <tr><th scope="row">{t.portCount}</th><td>{data.engine ? observedPorts.length : "—"}</td></tr>
              <tr><th scope="row">{t.sessionCount}</th><td>{data.engine ? data.engine.sessions.length : "—"}</td></tr>
            </tbody></table></div>{!data.engine && <p className="panel-note">{t.noEngineSnapshot}</p>}</>}
          </Panel>}

          {page === "diagnostics" && token && <Panel title={t.providers} icon={<Server size={21}/>}>
            {!data?.providers ? <div className="empty">{t.providerUnavailable}</div> : <><p className="panel-note">{t.providerHint}</p><p>{t.quicObserved} : {data.providers.quicObservedSessions}</p><div className="table-wrap"><table><thead><tr><th>Protocole</th><th>{t.status}</th><th>L2</th><th>L3</th></tr></thead><tbody>{data.providers.providers.map(provider => <tr key={provider.id}><td>{provider.id.toUpperCase()}</td><td>{provider.state === "unsupported" ? t.unsupported : t.readinessUnknown}</td><td>{provider.l2 ? t.yes : t.no}</td><td>{provider.l3 ? t.yes : t.no}</td></tr>)}</tbody></table></div></>}
          </Panel>}

          {page === "diagnostics" && token && data && <ProviderRuntimePanel organization={data.organization} capabilities={data.capabilities} session={token} refreshing={busy} language={language} />}

          {page === "diagnostics" && token && <Panel title={language === "fr" ? "Connexion fournisseur" : "Provider connection"} icon={<ShieldCheck size={21}/>}>
            {data ? <ProviderConnectForm language={language} csrf={token} organization={data.organization} capabilities={data.capabilities} inventory={data.providers} disabled={busy} attempt={providerConnectAttempt.current} /> : <div className="empty">{t.providerUnavailable}</div>}
          </Panel>}

          {page === "diagnostics" && token && canUse(data?.capabilities, "engine.provider.plan") && <Panel title={t.planTitle} icon={<ShieldCheck size={21}/>}>
            {data && <ProviderPlanForm language={language} csrf={token} organization={data.organization} capabilities={data.capabilities} inventory={data.providers} disabled={busy} />}
          </Panel>}

          {(page === "dashboard" || page === "hubs") && mode !== "LAB_ONLY" && !data?.engine && <Panel title={t.realHubs} icon={<Server size={21}/>}><div className="empty">{t.noEngineSnapshot}</div></Panel>}

          {(page === "dashboard" || page === "hubs") && mode === "LAB_ONLY" && new URLSearchParams(window.location.search).get("ui_mock") === "LAB_ONLY" && <Panel title={t.hubList} icon={<Server size={21}/>} actions={<div className="actions"><span className="mini-label">{t.simulated}</span><button className="primary" disabled={busy || !canUse(data?.capabilities, "simulate.hub.create")} onClick={() => { setSessionTarget(null); setDeleteForm(false); setRealForm(false); setShowForm(true); }}><Plus size={17}/>{t.addHub}</button>{token && <button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button>}</div>}>

            {!token ? <div className="empty">{t.unauth}</div> : data && data.hubs.length === 0 ? <div className="empty"><Boxes size={28}/><strong>{t.noHubs}</strong><span>{t.noHubsDetail}</span></div> : <div className="table-wrap"><table><thead><tr><th>{t.name}</th><th>{t.id}</th><th>{t.organization}</th><th>{t.status}</th></tr></thead><tbody>{data?.hubs.map(hub => <tr key={hub.id}><td>{hub.name}</td><td>{hub.id}</td><td>{hub.organization}</td><td>{t.simulated}</td></tr>)}</tbody></table></div>}

          </Panel>}

          {(page === "dashboard" || page === "audit") && <Panel title={t.audit} icon={<ClipboardList size={21}/>} actions={token ? <button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>{t.refresh}</button> : undefined}>

            {!token ? <div className="empty">{t.unauth}</div> : !data?.audit.length ? <div className="empty"><ClipboardList size={28}/><span>{t.noAudit}</span></div> : <div className="table-wrap"><table><thead><tr><th>{t.date}</th><th>{t.actor}</th><th>{t.action}</th><th>{t.result}</th></tr></thead><tbody>{data.audit.slice(0, 12).map((entry, index) => <tr key={entry.At + index}><td>{new Date(entry.At).toLocaleString(language)}</td><td>{entry.Actor}</td><td>{entry.Action}</td><td>{entry.Result}</td></tr>)}</tbody></table></div>}

          </Panel>}

          {page === "clients" && token && <Panel title="Enrôlements" icon={<Monitor size={21}/>} actions={<button className="secondary" onClick={() => void refresh(token)} disabled={busy}><RefreshCw size={16}/>Actualiser</button>}>
            <p>La dernière réponse confirmée est historique. La connexion du client est attribuée uniquement après vérification de son identité et de la génération de session par le moteur.</p>
            {listError ? <p role="alert">Liste indisponible.</p> : !enrollmentList ? <p>Chargement…</p> : <><p>Moteur : {enrollmentList.engineState === "available" ? "disponible" : "indisponible"}</p><div className="table-wrap"><table><thead><tr><th>Client</th><th>Hub / port</th><th>Dernier état confirmé</th><th>Révision</th><th>Session du port</th><th>Session du client</th></tr></thead><tbody>{enrollmentList.enrollments.length ? enrollmentList.enrollments.map((entry, i) => <tr key={i}><td>{entry.clientId}</td><td>{entry.hubId} / {entry.portId}</td><td>{entry.lastConfirmedState === "requested" ? "Demandé" : entry.lastConfirmedState === "signed" ? "Signé" : "Appliqué"} · {new Date(entry.updatedAt).toLocaleString(language)}</td><td>{entry.revision}</td><td>{entry.portSession === "connected" ? "Session connectée observée" : entry.portSession === "not_observed" ? "Aucune session observée" : "Indisponible"}</td><td>{entry.clientSession === "connected" ? "Connecté" : entry.clientSession === "not_observed" ? "Non observé" : "Indisponible"}</td></tr>) : <tr><td colSpan={6}>Aucun enrôlement enregistré.</td></tr>}</tbody></table></div></>}
          </Panel>}
          {page === "clients" && token && mode === "LAB_ONLY" && <Panel title="Enrôler un client de laboratoire" icon={<KeyRound size={21}/> }>
            <p>Certificat public DER en Base64 uniquement. ACL directionnelles : port source:port destination, séparées par des virgules. Une politique signée doit être appliquée par le moteur.</p>
            <p>En cas de délai ou erreur, conservez les mêmes champs pour reprendre la demande ; rechargez la page pour une nouvelle demande.</p>
            {enrollmentNotice && <p role="status">{enrollmentNotice}</p>}
            <p>La demande ci-dessous peut être revérifiée après signature tant que cet onglet reste ouvert.</p>
            <button type="button" className="secondary" disabled={busy || !pendingEnrollment} onClick={() => void confirmEnrollment()}>Vérifier la politique appliquée</button>
            {confirmedRevision !== null && <form className="enrollment-form" onSubmit={e => void exportManifest(e)}>
              <p>Profil public : vérifiez les coordonnées et la CA du serveur auprès de l’administrateur du laboratoire. La clé privée du client reste sur sa machine.</p>
              <label>Identifiant du profil <input name="profileId" required /></label><label>Nom affiché <input name="displayName" required maxLength={80}/></label>
              <label>SID utilisateur autorisé <input name="sid" required placeholder="S-1-5-21-…" /></label>
              <label>IP locale LAB_ONLY <input name="localIp" required /></label><label>IP du serveur LAB_ONLY <input name="remoteIp" required /></label>
              <label>Port UDP du serveur <input name="remotePort" required /></label><label>LUID de l’adaptateur <input name="luid" required /></label>
              <label>Identifiant miniport (32 chiffres hexadécimaux) <input name="instanceId" required /></label><label>Nom TLS du serveur <input name="serverName" required /></label>
              <label>Certificat CA public DER (Base64) <textarea name="ca" required maxLength={6000}/></label>
              <label><input type="checkbox" name="l3Required" /> Exiger une autorisation réseau L3 signée pour ce profil</label>
              <p>Cette exigence ne crée aucun droit réseau. Sans autorisation L3 effective et canal mTLS disponible, le service refusera la connexion de ce profil.</p>
              <button className="primary" disabled={busy}>Vérifier et exporter le profil public</button>
            </form>}
            <form className="enrollment-form" onSubmit={e => void submitEnrollment(e)}>
              <label>Hub <input name="hubId" pattern="[A-Za-z0-9_\-]{1,64}" required /></label>
              <label>Port <input name="portId" type="number" min="1" max="4294967295" required /></label>
              <label>VLAN du port <input name="vlanId" type="number" min="1" max="4094" required /></label>
              <label>Identifiant client <input name="clientId" pattern="[A-Za-z0-9_\-]{1,64}" required /></label>
              <label>Adresse MAC <input name="mac" pattern="([0-9a-f]{2}:){5}[0-9a-f]{2}" placeholder="02:00:00:00:00:01" required /></label>
              <label>Empreinte SHA-256 du certificat <input name="thumbprint" pattern="[0-9a-f]{64}" required /></label>
              <label>Certificat public DER (Base64) <textarea name="certificate" maxLength={6000} required /></label>
              <label><input type="checkbox" checked={isolatedFirstPort} onChange={e => setIsolatedFirstPort(e.target.checked)} /> Premier port isolé, aucune ACL</label>
              <p>Pour un hub administratif vide uniquement. Aucune communication n’est autorisée par défaut ; le moteur vérifie le hub et le VLAN.</p>
              <label>ACL directionnelles <input name="acl" placeholder="1:2, 2:1" disabled={isolatedFirstPort} required={!isolatedFirstPort} /></label>
              <label>Motif <input name="reason" minLength={3} maxLength={200} required /></label>
              <button className="primary" disabled={busy || !data?.engine || !canUse(data?.capabilities, "engine.enrollment.create", true)}>Demander l’enrôlement</button>
            </form>
          </Panel>}
          {page === "clients" && !data?.engine && <Panel title={t.observedSessions} icon={<CloudOff size={21}/>}><div className="empty">{t.engineText}</div></Panel>}

          {!["dashboard", "hubs", "portsPage", "listeners", "policies", "diagnostics", "audit", "clients", "updates"].includes(page) && <Panel title={heading} icon={<Activity size={21}/>}><div className="empty"><CircleAlert size={26}/>{t.notAvailable}</div></Panel>}

        </main></div></div>

    {showForm && <div className="modal-backdrop"><section ref={modalRef} className="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title"><div className="modal-title"><h2 id="modal-title">{sessionTarget ? t.closeClientTitle : deleteForm ? t.realDelete : realForm ? t.newRealHub : t.newHub}</h2><button aria-label={t.close} onClick={() => setShowForm(false)}><X size={19}/></button></div>{error && <div className="message error" role="alert">{formatError(error)}</div>}{sessionTarget ? <p>{sessionTarget.hubId} / {sessionTarget.portId} / {sessionTarget.generation} — {t.closeClientHint}</p> : realForm && <p>{deleteForm ? t.deleteHint : t.realHint}</p>}<form onSubmit={e => void submitHub(e)}>{!sessionTarget && <label>{t.id}<input name="id" required pattern="[A-Za-z0-9_\-]{1,64}" maxLength={64}/></label>}{!sessionTarget && !deleteForm && <label>{t.name}<input name="name" required maxLength={128}/></label>}<label>{t.reason}<input name="reason" required minLength={3} maxLength={200}/></label><div className="modal-actions"><button type="button" className="secondary" onClick={() => setShowForm(false)}>{t.cancel}</button><button className="primary" disabled={busy}>{busy ? t.pending : sessionTarget ? t.closeClient : deleteForm ? t.delete : t.create}</button></div></form></section></div>}

  </div>;

}
