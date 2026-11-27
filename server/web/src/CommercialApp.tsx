import { lazy, Suspense, useEffect, useRef, useState, type FormEvent } from "react";
import { Activity, ArrowDownToLine, ClipboardList, LayoutDashboard, Network, Settings, ShieldCheck, RefreshCw, Server, Stethoscope, Radio, Route, GitMerge, FileCheck, SlidersHorizontal, Laptop } from "lucide-react";
import { auditHeaders } from "./auditReason";
import ServerManager, { type ManagerPage } from "./ServerManager";
import SecurityCenter from "./SecurityCenter";
import ObservedConnections from "./ObservedConnections";
import ModuleManifestPicker from "./ModuleManifestPicker";
import { editableConfiguration } from "./ConfigurationEditor";
import { useLanguage } from "./i18n";
import CommercialOperations from "./CommercialOperations";
import WindowsHaPanel from "./WindowsHaPanel";
import BridgeStatus from "./BridgeStatus";
import CommercialUpdates from "./CommercialUpdates";
import { parseCommercialSession, type CommercialSession } from "./commercialSession";
import CommercialOverview from "./CommercialOverview";

const PolicyAuthoringPanel = lazy(() => import("./PolicyAuthoringPanel"));
const SiteToSiteSection = lazy(() => import("./SiteToSiteSection"));
const IngressVipHaPanel = lazy(() => import("./IngressVipHaPanel"));
const ConfigurationHaPanel = lazy(() => import("./ConfigurationHaPanel"));
const IngressRuntimePanel = lazy(() => import("./IngressRuntimePanel"));
const IngressPreferencePanel = lazy(() => import("./IngressPreferencePanel"));
const EngineAdmissionMaintenancePanel = lazy(() => import("./EngineAdmissionMaintenancePanel"));
const CommercialConfigurationAudit = lazy(() => import("./CommercialConfigurationAudit"));

type Configuration = { schemaVersion: number; revision: number; organizations: {id:string;name:string}[]; hubs: {id:string;name?:string;organizationId:string;layer:string}[]; addressPools: {id:string;organizationId:string;prefix:string;name?:string}[]; routes: unknown[]; acl: unknown[]; transports: unknown[]; modules: {id:string;version:string;enabled:boolean}[]; pkiProviders: unknown[]; trustAnchors: unknown[] };
type Product = { productName:string;configured:boolean;administratorConfigured:boolean;authenticationMode:"password"|"legacy_token"|"unconfigured";dataAdmission:string;networkObjectsCreatedAutomatically:boolean;standaloneIpsec?:boolean };
type Module = {id:string;version:string;configured:boolean;state:string};
type ConfigurationSave = { input: string; key?: string; leaderLocal?: boolean };
type Page = "overview" | ManagerPage | "connections" | "clients" | "security" | "logs" | "policies" | "site-to-site" | "bridges" | "protocols" | "ha" | "diagnostics" | "updates";
type NavigationItem = { id: Page; fr: string; en: string; icon: typeof Activity };
const serverNavigation: NavigationItem[] = [
  { id: "overview", fr: "Vue d’ensemble", en: "Overview", icon: LayoutDashboard },
  { id: "networks", fr: "Hubs virtuels", en: "Virtual hubs", icon: Network },
  { id: "incoming", fr: "Connexions entrantes", en: "Incoming connections", icon: ArrowDownToLine },
  { id: "protocols", fr: "Protocoles VPN", en: "VPN protocols", icon: Radio },
  { id: "site-to-site", fr: "VPN site-à-site", en: "Site-to-site VPN", icon: Network },
  { id: "bridges", fr: "Ponts réseau", en: "Network bridges", icon: GitMerge },
  { id: "network", fr: "Routage", en: "Routing", icon: Route },
  { id: "ha", fr: "Haute disponibilité", en: "High availability", icon: Server },
];
const maintenanceNavigation: NavigationItem[] = [
  { id: "security", fr: "Certificats serveur", en: "Server certificates", icon: ShieldCheck },
  { id: "logs", fr: "Journaux", en: "Logs", icon: ClipboardList },
  { id: "diagnostics", fr: "Diagnostics", en: "Diagnostics", icon: Stethoscope },
  { id: "updates", fr: "Mises à jour", en: "Updates", icon: RefreshCw },
  { id: "settings", fr: "Paramètres", en: "Settings", icon: Settings },
];
const advancedNavigation: NavigationItem[] = [
  { id: "policies", fr: "Politiques signées", en: "Signed policies", icon: FileCheck },
];
const auxiliaryPages: NavigationItem[] = [
  { id: "connections", fr: "Sessions actives", en: "Active sessions", icon: Activity },
  { id: "clients", fr: "Clients", en: "Clients", icon: Laptop },
];
const navigation = [...serverNavigation, ...maintenanceNavigation, ...advancedNavigation, ...auxiliaryPages];
export default function CommercialApp() {
  const {language,setLanguage,t} = useLanguage();
  const [page,setPage] = useState<Page>("overview");
  const [firstSetupRequested, setFirstSetupRequested] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [ipsecPolicyScope,setIpsecPolicyScope] = useState<{organizationId:string;tunnelId?:string}>();
  const [product,setProduct] = useState<Product|null>(null);
  const [username,setUsername] = useState(""), [password,setPassword] = useState("");
  const [legacyInput,setLegacyInput] = useState(""), [legacyToken,setLegacyToken] = useState("");
  const [adminSession, setAdminSession] = useState<CommercialSession | null>(null);
  const administrator = adminSession?.administratorId ?? "";
  const haAdministrationMode = adminSession ? adminSession.haAdministrationMode ?? "windows-engine" : "unavailable";
  const [haView, setHaView] = useState<"configuration" | "vip" | "admission" | "preference" | "runtime">("configuration");
  const vipEnabled = haAdministrationMode === "configuration-history" && adminSession?.ingressVipAdministrationEnabled === true;
  const admissionEnabled = (haAdministrationMode === "configuration-history" || haAdministrationMode === "windows-engine") && adminSession?.engineAdmissionMaintenanceEnabled === true;
  const preferenceEnabled = (haAdministrationMode === "configuration-history" || haAdministrationMode === "windows-engine") && adminSession?.ingressPreferenceAdministrationEnabled === true;
  const runtimeEnabled = (haAdministrationMode === "configuration-history" || haAdministrationMode === "windows-engine") && adminSession?.ingressRuntimeObservationEnabled === true;
  const [config,setConfig] = useState<Configuration|null>(null), [editor,setEditor] = useState("");
  const pendingSave = useRef<ConfigurationSave | null>(null);
  const [notice,setNotice] = useState(""), [busy,setBusy] = useState(false), [formOpen,setFormOpen] = useState(false);
  const [modulesAvailable,setModulesAvailable] = useState(false), [modules,setModules] = useState<Module[]>([]);
  const [catalog,setCatalog] = useState<{id:string;version:string}[]>([]);
  const [catalogAvailable,setCatalogAvailable] = useState(false);
  const [securityOpen,setSecurityOpen] = useState(false);
  const [pickerEditing,setPickerEditing] = useState(false);
  const savedEditor = config ? JSON.stringify(editableConfiguration(config),null,2) : "";
  const dirty = !!config && editor !== savedEditor;
  const navigationLocked = busy || formOpen || pickerEditing || securityOpen;
  const engineSetupAllowed = !!administrator && haAdministrationMode === "windows-engine" && product?.standaloneIpsec !== true;
  function navigate(next: Page) {
    if (next === page) return;
    if (next !== "networks") setFirstSetupRequested(false);
    if (next === "policies") setAdvancedOpen(true);
    setIpsecPolicyScope(undefined);
    setNotice("");
    setPage(next);
  }
  function reviewIpsecPolicy(organizationId:string, tunnelId?:string) {
    if (navigationLocked || dirty || !administrator || !config?.organizations.some(org => org.id === organizationId)) return;
    setAdvancedOpen(true); setIpsecPolicyScope({organizationId,tunnelId}); setPage("policies");
  }
  async function request(path:string,method="GET",body?:unknown,token=legacyToken,reason=t("Action depuis la console administrateur","Action from administrator console"),save?: ConfigurationSave) {
    const response = await fetch(path,{method,cache:"no-store",credentials:"same-origin",headers:{"Content-Type":"application/json",...(token?{Authorization:`Bearer ${token}`}:{ }),...(config && method === "PUT"?{"If-Match":String(config.revision)}:{}),...(save?.key?{"Idempotency-Key":save.key}:{}),...auditHeaders(reason)},...(body!==undefined?{body:JSON.stringify(body)}:{})});
    if (!response.ok) {
      let code="";try { const error=await response.json();if(typeof error?.error==="string")code=error.error; } catch { /* A refused request may have no JSON body. */ }
      const detail=response.status===401?t("Authentification administrateur requise.","Administrator authentication required."):response.status===403?t("Accès ou origine de la requête refusé.","Access or request origin refused."):response.status===429?t("Trop de tentatives ou de sessions. Réessayez plus tard.","Too many attempts or sessions. Try again later."):response.status===409?t("La révision ou l’état du module a changé. Rechargez la configuration avant de réessayer.","The revision or module state has changed. Reload configuration before retrying."):code==="configuration_forwarding_unconfirmed"?t("L’écriture sur le titulaire reste à confirmer. Réessayez avec le même brouillon.","The write on the leader is unconfirmed. Retry with the same draft."):code==="invalid_audit_reason"?t("Impossible de journaliser cette opération.","Unable to audit this operation."):code==="bounded_configuration_required"?t("La taille de la configuration est refusée.","Configuration size refused."):code==="invalid_administrator_configuration"?t("Les valeurs ou la persistance de la configuration ont été refusées.","Configuration values or persistence were refused."):t("La requête a été refusée par le serveur.","The server refused the request.");
      throw new Error(`${detail} (HTTP ${response.status})`);
    }
    if (save) save.leaderLocal = response.headers.get("X-Configuration-Durability") === "leader-local";
    return response.json();
  }
  useEffect(() => { let active=true;void fetch("/api/v1/product",{cache:"no-store"}).then(async r=>{if(!r.ok)throw new Error();const p:unknown=await r.json();if(!p||typeof p!=="object"||typeof (p as Product).configured!=="boolean"||typeof (p as Product).administratorConfigured!=="boolean"||!["password","legacy_token","unconfigured"].includes((p as Product).authenticationMode))throw new Error();return p as Product;}).then(p=>{if(active){setProduct(p);if(p.standaloneIpsec)setPage("site-to-site");}}).catch(()=>{if(active)setProduct(null);});return()=>{active=false;}; },[]);
  useEffect(() => {
    if(!dirty)return;
    const warn=(event:BeforeUnloadEvent)=>{event.preventDefault();};
    window.addEventListener("beforeunload",warn);return()=>window.removeEventListener("beforeunload",warn);
  },[dirty]);
  async function loadConfiguration(token=legacyToken) {
    setAdminSession(null);
    let session;
    try {session=parseCommercialSession(await request("/api/v1/admin/session","GET",undefined,token),token?"legacy_token":"password");}
    catch {throw new Error(t("Impossible de vérifier la session administrateur.","Unable to verify the administrator session."));}
    const current=await request("/api/v1/configuration","GET",undefined,token) as Configuration;
    setAdminSession(session);setConfig(current);setEditor(JSON.stringify(editableConfiguration(current),null,2));
    if (product?.standaloneIpsec) return;
    try { setModules(await request("/api/v1/modules","GET",undefined,token));setModulesAvailable(true); }
    catch { setModules([]);setModulesAvailable(false); }
    try { setCatalog(await request("/api/v1/modules/catalog","GET",undefined,token));setCatalogAvailable(true); } catch { setCatalog([]);setCatalogAvailable(false); }
  }
  async function load(event:FormEvent) {
    event.preventDefault();setBusy(true);setNotice("");
    try { await request("/api/v1/admin/login","POST",{username,password});setPassword("");await loadConfiguration();setNotice(t("Configuration enregistrée chargée.","Saved configuration loaded.")); }
    catch(e){setNotice((e as Error).message);}finally{setBusy(false);}
  }
  async function loadLegacy(event:FormEvent) {
    event.preventDefault();setBusy(true);setNotice("");
    try { await loadConfiguration(legacyInput);setLegacyToken(legacyInput);setLegacyInput("");setNotice(t("Configuration enregistrée chargée.","Saved configuration loaded.")); }
    catch(e){setNotice((e as Error).message);}finally{setBusy(false);}
  }
  async function reload() {
    if(dirty&&!window.confirm(t("Recharger la configuration enregistrée et abandonner le brouillon ?","Reload saved configuration and discard the draft?")))return;
    setBusy(true);try{await loadConfiguration();setNotice(t("Configuration actualisée depuis le serveur.","Configuration refreshed from server."));}catch(e){setNotice((e as Error).message);}finally{setBusy(false);}
  }
  async function logout() {
    if((dirty||formOpen)&&!window.confirm(t("Fermer la session et abandonner les modifications non enregistrées ?","Sign out and discard unsaved changes?")))return;
    setBusy(true);
    try { if(product?.authenticationMode==="password")await request("/api/v1/admin/logout","POST");pendingSave.current=null;setLegacyToken("");setLegacyInput("");setAdminSession(null);setConfig(null);setEditor("");setModules([]);setCatalog([]);setModulesAvailable(false);setPassword("");setFirstSetupRequested(false);setPage(product?.standaloneIpsec?"site-to-site":"overview");setNotice(t("Session fermée.","Signed out.")); }
    catch(e){setNotice((e as Error).message);}finally{setBusy(false);}
  }
  async function save(reasonOverride?:string,valueOverride?:string) {
    if(!config||busy)return null;
    setBusy(true);setNotice("");
    try {
      const configuration = editableConfiguration(JSON.parse(valueOverride ?? editor));
      const reason = reasonOverride ?? t("Enregistrement de la configuration depuis la console", "Save configuration from console");
      const input = JSON.stringify([config.revision, reason, configuration]);
      const attempt: ConfigurationSave = pendingSave.current?.input === input
        ? pendingSave.current : { input, key: globalThis.crypto?.randomUUID?.() };
      pendingSave.current = attempt;
      const updated = await request("/api/v1/configuration", "PUT", configuration, legacyToken, reason, attempt) as Configuration;
      pendingSave.current = null;
      setConfig(updated);setProduct(p=>p?{...p,configured:true}:p);setEditor(JSON.stringify(editableConfiguration(updated),null,2));
      setNotice(attempt.leaderLocal
        ? t("Modifications enregistrées sur le serveur actif. Réplication en attente.", "Changes saved on the active server. Replication pending.")
        : t("Modifications enregistrées.", "Changes saved."));
      try { setModules(await request("/api/v1/modules"));setModulesAvailable(true); } catch { setModulesAvailable(false); }
      try { setCatalog(await request("/api/v1/modules/catalog"));setCatalogAvailable(true); } catch { setCatalog([]);setCatalogAvailable(false); }
      return updated.revision;
    } catch(e){setNotice((e as Error).message);return null;}finally{setBusy(false);}
  }
  async function moduleOperation(id:string,operation:"activate"|"deactivate") {
    if(busy||formOpen||dirty)return;
    if(!window.confirm(t(`${operation==="activate"?"Activer":"Désactiver"} le module ${id} ? Cette action modifie son état effectif.`,`${operation==="activate"?"Activate":"Deactivate"} module ${id}? This action changes its effective state.`)))return;
    setBusy(true);try{await request(`/api/v1/modules/${encodeURIComponent(id)}/${operation}`,"POST");setModules(await request("/api/v1/modules"));setModulesAvailable(true);setNotice(t("État du module actualisé depuis le service.","Module state refreshed from service."));}catch(e){setModulesAvailable(false);setNotice((e as Error).message);}finally{setBusy(false);}
  }
  const managerPage = ["networks", "incoming", "network", "settings"].includes(page) ? page as ManagerPage : null;
  const currentPage = navigation.find(item => item.id === page) ?? serverNavigation[0];
  function navigationLinks(items: NavigationItem[]) {
    return items.map(({ id, fr, en, icon: Icon }) => <button key={id} type="button"
      aria-current={page === id || (id === "incoming" && (page === "connections" || page === "clients")) ? "page" : undefined}
      disabled={navigationLocked} onClick={() => navigate(id)}><Icon size={17} aria-hidden="true"/><span>{t(fr, en)}</span></button>);
  }
  return <div className="app commercial-app">
    <a className="skip-link" href="#commercial-content">{t("Aller au contenu", "Skip to content")}</a>
    <div className="commercial-layout">
      <aside className="commercial-sidebar">
        <div className="commercial-brand"><ShieldCheck size={22} aria-hidden="true"/><strong>Kermaria VPN</strong></div>
        {config && <nav aria-label={t("Navigation principale", "Main navigation")}>
          {product?.standaloneIpsec ? navigationLinks(serverNavigation.filter(item => item.id === "site-to-site")) : <>
            <div className="commercial-nav-group"><p>{t("Serveur", "Server")}</p>{navigationLinks(serverNavigation)}</div>
            <div className="commercial-nav-group"><p>{t("Maintenance", "Maintenance")}</p>{navigationLinks(maintenanceNavigation)}</div>
            <details open={advancedOpen} onToggle={event => setAdvancedOpen(event.currentTarget.open)}>
              <summary><SlidersHorizontal size={17} aria-hidden="true"/>{t("Avancé", "Advanced")}</summary>
              {navigationLinks(advancedNavigation)}
            </details>
          </>}
        </nav>}
      </aside>
      <div className="commercial-workspace">
        <header className="topbar">
          <span>{t("Administration du serveur", "Server administration")}</span>
          <div className="commercial-toolbar">
            <label className="commercial-language"><span className="commercial-language-label">{t("Langue", "Language")}</span>
              <select value={language} onChange={event => setLanguage(event.target.value as "fr" | "en")}><option value="fr">Français</option><option value="en">English</option></select>
            </label>
            {config && <>
              <button type="button" className="secondary commercial-refresh" aria-label={t("Actualiser la configuration", "Refresh configuration")} title={t("Actualiser la configuration", "Refresh configuration")} disabled={navigationLocked} onClick={() => void reload()}><RefreshCw size={16} aria-hidden="true"/></button>
              <button type="button" className="secondary" disabled={navigationLocked} onClick={() => void logout()}>{t("Se déconnecter", "Sign out")}</button>
            </>}
          </div>
        </header>
        <main id="commercial-content" className="commercial-main">
          {(page !== "networks" || !config) && <div className="page-title"><h1>{t(currentPage.fr, currentPage.en)}</h1></div>}
      {notice&&<p className="message" role="status">{notice}</p>}
      {!config&&<section className="panel"><div className="panel-heading"><h2>{t("Administration","Administration")}</h2></div>{!product?<p className="panel-note" role="status">{t("État du service indisponible. Rechargez la page pour réessayer.","Service state unavailable. Reload the page to retry.")}</p>:product.authenticationMode==="password"?<form className="login-bar" onSubmit={e=>void load(e)}><label>{t("Nom d’utilisateur","Username")}<input autoComplete="username" value={username} onChange={e=>setUsername(e.target.value)} required maxLength={128}/></label><label>{t("Mot de passe","Password")}<input type="password" autoComplete="current-password" value={password} onChange={e=>setPassword(e.target.value)} required maxLength={128}/></label><button className="primary" disabled={busy}>{t("Se connecter","Sign in")}</button></form>:product.authenticationMode==="legacy_token"?<><p className="panel-note">{t("L’accès existant utilise un jeton. L’assistant d’installation permet de choisir explicitement un accès par mot de passe.","Existing access uses a token. The installation wizard allows explicitly selecting password access.")}</p><details className="commercial-details"><summary>{t("Connexion avancée avec le jeton existant","Advanced sign-in with existing token")}</summary><form className="login-bar" onSubmit={e=>void loadLegacy(e)}><label>{t("Jeton administrateur","Administrator token")}<input type="password" autoComplete="off" value={legacyInput} onChange={e=>setLegacyInput(e.target.value)} required/></label><button className="primary" disabled={busy}>{t("Se connecter","Sign in")}</button></form></details></>:<p className="panel-note">{t("Configurez le premier administrateur avec l’assistant d’installation local.","Configure the first administrator using the local installation wizard.")}</p>}</section>}
      {config && page === "overview" && <>
        <section className="panel">
          <div className="panel-heading"><h2>{t("Configuration du serveur", "Server configuration")}</h2></div>
          <dl className="commercial-facts">
            <div><dt>{t("Organisations", "Organizations")}</dt><dd>{config.organizations.length}</dd></div>
            <div><dt>{t("Hubs virtuels", "Virtual hubs")}</dt><dd>{config.hubs.length}</dd></div>
            <div><dt>{t("Points d’écoute configurés", "Configured listeners")}</dt><dd>{config.transports.length}</dd></div>
          </dl>
          {config.hubs.length === 0 && <div className="commercial-panel-action">
            <button type="button" className="primary" disabled={navigationLocked || dirty} onClick={() => {
              setFirstSetupRequested(engineSetupAllowed);
              navigate("networks");
            }}>{engineSetupAllowed ? t("Configurer mon premier VPN", "Set up my first VPN")
              : t("Ouvrir les hubs virtuels", "Open virtual hubs")}</button>
          </div>}
        </section>
        <CommercialOverview organizations={config.organizations} token={legacyToken}/>
      </>}
      {!config&&page!=="overview"&&<p className="panel-note">{t("Connectez-vous pour administrer cette section.","Sign in to administer this section.")}</p>}
      {config && (page === "incoming" || page === "connections" || page === "clients") && <div className="commercial-subnav" role="group" aria-label={t("Connexions entrantes", "Incoming connections")}>
        <button type="button" aria-pressed={page === "incoming"} disabled={navigationLocked} onClick={() => navigate("incoming")}>{t("Ports d’écoute", "Listening ports")}</button>
        <button type="button" aria-pressed={page === "connections"} disabled={navigationLocked} onClick={() => navigate("connections")}>{t("Sessions actives", "Active sessions")}</button>
        <button type="button" aria-pressed={page === "clients"} disabled={navigationLocked} onClick={() => navigate("clients")}>{t("Clients", "Clients")}</button>
      </div>}
      {config&&managerPage&&<ServerManager key={managerPage} page={managerPage} value={editor} onChange={setEditor} baseline={config} disabled={busy||pickerEditing} onEditingChange={setFormOpen} onCommit={save} token={legacyToken} availableModules={catalog} catalogAvailable={catalogAvailable} administrator={administrator}
        startFirstSetup={firstSetupRequested} engineSetupAllowed={engineSetupAllowed} />}
      {config&&page==="settings"&&<ModuleManifestPicker revision={config.revision} token={legacyToken} disabled={busy||formOpen||dirty} onEditingChange={setPickerEditing} onAvailable={module=>{setCatalog(current=>[...current.filter(item=>item.id!==module.id),module]);setCatalogAvailable(true);}}/>}
      {config&&page==="connections"&&<ObservedConnections hubs={config.hubs} organizations={config.organizations} token={legacyToken}/>}
      {config&&page==="bridges"&&<section className="panel"><BridgeStatus token={legacyToken}/></section>}
      {config && (page === "protocols" || page === "diagnostics" || page === "network" || page === "incoming" || page === "clients") &&
        <CommercialOperations key={page} featureId={page === "incoming" ? "ports" : page} token={legacyToken} navigate={navigate}/>}
      {config && page === "ha" && (
        haAdministrationMode === "windows-engine" || haAdministrationMode === "configuration-history" ? (
          <>
          {vipEnabled || admissionEnabled || preferenceEnabled || runtimeEnabled ? <div role="group" aria-label={t("Vue HA", "HA view")}><button type="button" disabled={navigationLocked} aria-pressed={haView === "configuration" || (haView === "vip" && !vipEnabled) || (haView === "admission" && !admissionEnabled) || (haView === "preference" && !preferenceEnabled) || (haView === "runtime" && !runtimeEnabled)} onClick={() => setHaView("configuration")}>{t("Configuration", "Configuration")}</button>{vipEnabled && <button type="button" disabled={navigationLocked} aria-pressed={haView === "vip"} onClick={() => setHaView("vip")}>{t("VIP d’entrée", "Ingress VIP")}</button>}{admissionEnabled && <button type="button" disabled={navigationLocked} aria-pressed={haView === "admission"} onClick={() => setHaView("admission")}>{t("Admission du moteur", "Engine admission")}</button>}{preferenceEnabled && <button type="button" disabled={navigationLocked} aria-pressed={haView === "preference"} onClick={() => setHaView("preference")}>{t("Préférence du frontal", "Frontend preference")}</button>}{runtimeEnabled && <button type="button" disabled={navigationLocked} aria-pressed={haView === "runtime"} onClick={() => setHaView("runtime")}>{t("État du frontal", "Frontend status")}</button>}</div> : null}
          <Suspense fallback={<p role="status">{t("Lecture de l’état de haute disponibilité…", "Reading high availability status…")}</p>}>
            {runtimeEnabled && haView === "runtime" ? <IngressRuntimePanel token={legacyToken} preferenceEnabled={preferenceEnabled}/> : preferenceEnabled && haView === "preference" ? <IngressPreferencePanel token={legacyToken} disabled={busy || dirty} onBusyChange={setFormOpen}/> : admissionEnabled && haView === "admission" ? <EngineAdmissionMaintenancePanel token={legacyToken} disabled={busy || dirty} onBusyChange={setFormOpen}/> : vipEnabled && haView === "vip" ? <IngressVipHaPanel token={legacyToken} disabled={busy || dirty} onBusyChange={setFormOpen}/> : haAdministrationMode === "windows-engine" ? <WindowsHaPanel token={legacyToken}/> : <ConfigurationHaPanel token={legacyToken} disabled={busy || dirty} onBusyChange={setFormOpen}
              onConfigurationChanged={async () => {
                const latest = await request("/api/v1/configuration") as Configuration;
                setConfig(latest);
                setEditor(JSON.stringify(editableConfiguration(latest), null, 2));
              }}/>}
          </Suspense>
          </>
        ) : <p role="status">{t("L’administration HA est indisponible dans ce mode.", "HA administration is unavailable in this mode.")}</p>
      )}
      {config&&page==="updates"&&<CommercialUpdates organizations={config.organizations} revision={config.revision} token={legacyToken} disabled={busy||dirty||formOpen}/>}
      {config&&administrator&&page==="site-to-site"&&<Suspense fallback={<p role="status">{t("Chargement des tunnels…", "Loading tunnels…")}</p>}>
        <SiteToSiteSection token={legacyToken} organizations={config.organizations} networks={config.addressPools}
          disabled={busy||dirty} onEditingChange={setFormOpen} onReview={product?.standaloneIpsec?undefined:reviewIpsecPolicy}/>
      </Suspense>}
      {config && page === "policies" && (administrator ?
        <Suspense fallback={<p role="status">{t("Chargement des politiques signées…", "Loading signed policies…")}</p>}>
          <PolicyAuthoringPanel key={JSON.stringify([administrator, ipsecPolicyScope])} organizations={config.organizations}
            hubs={config.hubs} token={legacyToken} disabled={busy || dirty || formOpen}
            administrator={administrator} ipsecPolicyScope={ipsecPolicyScope}/>
        </Suspense> : <p role="alert">{t("Session administrateur non vérifiée : rechargez la configuration.", "Administrator session not verified: reload the configuration.")}</p>)}
      {config&&page==="security"&&<section className="panel"><div className="panel-heading"><h2>{t("Certificats et sécurité","Certificates and security")}</h2><button type="button" className="primary" disabled={busy||dirty} onClick={()=>setSecurityOpen(true)}>{t("Ouvrir la gestion des certificats","Open certificate management")}</button></div><p className="panel-note">{t("Consultez les certificats du profil du moteur et les méthodes de gestion disponibles. Les capacités non implémentées restent indisponibles.","Review engine profile certificates and available management methods. Unimplemented capabilities remain unavailable.")}</p>{dirty&&<p className="panel-note">{t("Enregistrez ou rechargez le brouillon avant d’ouvrir les actions de sécurité.","Save or reload the draft before opening security actions.")}</p>}</section>}
      {config && page === "logs" && <Suspense fallback={<p role="status">{t("Chargement des journaux…", "Loading logs…")}</p>}><CommercialConfigurationAudit token={legacyToken}/></Suspense>}
      {config&&page==="settings"&&<section className="panel"><div className="panel-heading"><h2>{t("État des modules","Module states")}</h2></div>{!modulesAvailable?<p className="empty">{t("État des modules indisponible.","Module states unavailable.")}</p>:modules.length===0?<p className="empty">{t("Aucun module configuré. Choisissez les capacités et leurs dépendances explicitement.","No module configured. Explicitly choose capabilities and dependencies.")}</p>:modules.map(module=><div className="commercial-module" key={module.id}><span>{module.id} · {module.version} · {module.state}</span><button className="secondary" disabled={navigationLocked||dirty||!module.configured} onClick={()=>void moduleOperation(module.id,"activate")}>{t("Activer","Activate")}</button><button className="secondary" disabled={navigationLocked||dirty} onClick={()=>void moduleOperation(module.id,"deactivate")}>{t("Désactiver","Deactivate")}</button></div>)}</section>}
      {config && dirty && !formOpen && <footer className="commercial-draft">
        <strong>{t("Modifications non enregistrées", "Unsaved changes")}</strong>
        <div className="sm-actions">
          <button type="button" className="secondary" disabled={navigationLocked} onClick={() => void reload()}>{t("Annuler les modifications", "Discard changes")}</button>
          <button type="button" className="primary" disabled={navigationLocked} onClick={() => void save()}>{t("Enregistrer", "Save")}</button>
        </div>
      </footer>}
      {config&&securityOpen&&<SecurityCenter organizations={config.organizations} token={legacyToken} onClose={()=>setSecurityOpen(false)}/>}
    </main></div>
  </div></div>;
}
