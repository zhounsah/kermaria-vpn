import { lazy, Suspense, useCallback, useEffect, useState, type FormEvent } from "react";
import ConfigurationEditor, { editableConfiguration } from "./ConfigurationEditor";
import HubAccessManager from "./HubAccessManager";
import HubPasswordNetwork from "./HubPasswordNetwork";
import BridgeStatus from "./BridgeStatus";
import ADDirectorySettings from "./ADDirectorySettings";
import { createConfigurationId } from "./configurationIds";
import { useLanguage } from "./i18n";
import type { LocalHubScope } from "./localHubAccountApi";
import "./ServerManager.css";

const PolicyAuthoringPanel = lazy(() => import("./PolicyAuthoringPanel"));
const LocalCurrentRightsReview = lazy(() => import("./LocalCurrentRightsReview"));
const ManagedAttachmentsPanel = lazy(() => import("./ManagedAttachmentsPanel"));

type Row = Record<string, unknown>;
type Draft = Record<string, unknown>;
export type ManagerPage = "networks" | "access" | "incoming" | "settings";
type Props = { value: string; onChange: (value: string) => void; baseline: unknown; disabled: boolean; token?: string; onEditingChange: (editing: boolean) => void; onCommit: (reason: string, valueOverride?: string) => Promise<boolean>; page?: ManagerPage; availableModules?: {id:string;version:string}[]; catalogAvailable?: boolean;
  administrator?: string };
type EditorTarget = { advanced?: boolean; section: string; title: string; focusId?: string; scope?: { hubId?: string; organizationId?: string } };
function parseDraft(value: string): Draft | null {
  try {
    const draft: unknown = JSON.parse(value);
    if (!draft || typeof draft !== "object" || Array.isArray(draft)) return null;
    if (!["organizations", "hubs", "transports", "acl"].every(key => Array.isArray((draft as Draft)[key]) && ((draft as Draft)[key] as unknown[]).every(row => !!row && typeof row === "object" && !Array.isArray(row)))) return null;
    return draft as Draft;
  } catch { return null; }
}
function text(value: unknown): string { return typeof value === "string" || typeof value === "number" ? String(value) : "—"; }
function display(row?: Row): string { return text(row?.name || row?.description || row?.id); }

export default function ServerManager({ value, onChange, baseline, disabled, token, onEditingChange, onCommit, page = "networks", availableModules = [], catalogAvailable = true, administrator = "" }: Props) {
  const { t } = useLanguage();
  const [localReview, setLocalReview] = useState<LocalHubScope>();
  const [localReviewBusy, setLocalReviewBusy] = useState(false);
  const [accessRefresh, setAccessRefresh] = useState(0);
  const [attachmentRefresh, setAttachmentRefresh] = useState(0);
  const [pendingAdHub, setPendingAdHub] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [detailsId, setDetailsId] = useState("");
  const [creating, setCreating] = useState(false);
  const [hubName, setHubName] = useState("");
  const [organizationId, setOrganizationId] = useState("");
  const [newOrganization, setNewOrganization] = useState(false);
  const [organizationName, setOrganizationName] = useState("");
  const [error, setError] = useState("");
  const [target, setTarget] = useState<EditorTarget | null>(null);
  const [pendingBeforeEditor, setPendingBeforeEditor] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [editorEditing, setEditorEditing] = useState(false);
  const [accessEditing, setAccessEditing] = useState(false);
  const [attachmentEditing, setAttachmentEditing] = useState(false);
  const [passwordNetworkEditing, setPasswordNetworkEditing] = useState(false);
  const [adEditing,setAdEditing]=useState(false);
  const reportEditorEditing = useCallback((editing: boolean) => setEditorEditing(editing), []);
  useEffect(() => { onEditingChange(creating || target !== null || committing || accessEditing || attachmentEditing || passwordNetworkEditing || adEditing || !!localReview); return () => onEditingChange(false); }, [creating, target !== null, committing, accessEditing, attachmentEditing, passwordNetworkEditing, adEditing, !!localReview, onEditingChange]);
  const draft = parseDraft(value);
  if (!draft) return <div className="server-manager"><p role="alert">{t("Le brouillon est invalide. Corrigez le document avancé avant de poursuivre.", "The draft is invalid. Correct the advanced document before continuing.")}</p><textarea aria-label={t("Réparer la configuration avancée", "Repair advanced configuration")} rows={20} value={value} disabled={disabled} onChange={e => onChange(e.target.value)} /></div>;
  const organizations = draft.organizations as Row[];
  const hubs = draft.hubs as Row[];
  const transports = draft.transports as Row[];
  const selected = hubs.find(hub => hub.id === selectedId);
  const detail = hubs.find(hub => hub.id === detailsId);
  const accessHub = page === "access" ? selected : detail;
  const dirty = value !== JSON.stringify(editableConfiguration(baseline), null, 2);
  const locked = disabled || committing || creating || accessEditing || attachmentEditing || passwordNetworkEditing || adEditing || !!localReview;
  const organizationLabel = (id: unknown) => {
    const org = organizations.find(row => row.id === id);
    return org ? display(org) + (organizations.filter(row => display(row) === display(org)).length > 1 ? ` (${text(id)})` : "") : text(id);
  };
  const networkLabel = (hub: Row) => `${display(hub)} · ${organizationLabel(hub.organizationId)}` + (hubs.filter(row => display(row) === display(hub) && row.organizationId === hub.organizationId).length > 1 ? ` (${text(hub.id)})` : "");
  function resetCreation() { setCreating(false); setError(""); setHubName(""); setOrganizationId(""); setNewOrganization(false); setOrganizationName(""); }
  function cancelCreation() {
    if ((hubName || organizationName) && !window.confirm(t("Abandonner le formulaire de création du réseau VPN ?", "Discard the VPN network creation form?"))) return;
    resetCreation();
  }
  async function createHub(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || committing) return;
    const name = hubName.trim(), orgName = organizationName.trim();
    if (!name || name.length > 256 || (newOrganization ? !orgName || orgName.length > 256 : !organizations.some(org => org.id === organizationId))) { setError(t("Indiquez le nom du réseau et choisissez ou nommez son organisation.", "Enter the network name and select or name its organization.")); return; }
    if (dirty && !window.confirm(t("La création enregistrera aussi les autres modifications du brouillon. Continuer ?", "Creating this network will also save the other draft changes. Continue?"))) return;
    try {
      const id = createConfigurationId("hub", hubs);
      const orgId = newOrganization ? createConfigurationId("org", organizations) : organizationId;
      const next = JSON.stringify({ ...draft, organizations: newOrganization ? [...organizations, { id: orgId, name: orgName }] : organizations, hubs: [...hubs, { id, name, organizationId: orgId, layer: "client_selected" }] }, null, 2);
      setCommitting(true);
      if (!await onCommit(t("Création du réseau VPN", "Create VPN network"), next)) { setError(t("Création refusée. Le formulaire est conservé ; vérifiez les valeurs ou rechargez après un conflit de révision.", "Creation refused. The form is preserved; check the values or reload after a revision conflict.")); return; }
      setSelectedId(id); resetCreation();
    } catch { setError(t("Impossible de créer un identifiant unique. Réessayez dans un contexte sécurisé HTTPS ou local.", "Unable to create a unique identifier. Retry in a secure HTTPS or local context.")); }
    finally { setCommitting(false); }
  }
  function openEditor(next: EditorTarget) { setPendingBeforeEditor(dirty); setTarget(next); setEditorEditing(Boolean(next.focusId)); }
  function closeEditor() {
    if (committing || editorEditing && !window.confirm(t("Abandonner le formulaire ouvert ? Les changements déjà appliqués au brouillon seront conservés.", "Discard the open form? Changes already applied to the draft will be preserved."))) return;
    setTarget(null); setEditorEditing(false);
  }
  async function commitEditor() {
    if (!target || disabled || committing || editorEditing) return;
    if (pendingBeforeEditor && !window.confirm(t("L’enregistrement inclut toutes les modifications déjà présentes dans le brouillon. Continuer ?", "Saving includes all changes already present in the draft. Continue?"))) return;
    setCommitting(true);
    try { if (await onCommit(t("Modification : ", "Edit: ") + target.title)) setTarget(null); } finally { setCommitting(false); }
  }
  async function removeSelectedHub() {
    if (!selected || locked) return;
    if ((draft!.acl as Row[]).some(rule => rule.hubId === selected.id)) { setError(t("Retirez ou réattribuez d’abord les règles d’accès de ce réseau.", "Remove or reassign this network’s access rules first.")); return; }
    if (!window.confirm(`${networkLabel(selected)} [${text(selected.id)}]\n${t("Supprimer ce réseau VPN et enregistrer le brouillon complet ? Aucun autre objet ne sera retiré automatiquement.", "Delete this VPN network and save the entire draft? No other object will be removed automatically.")}`)) return;
    setCommitting(true);
    try { if (await onCommit(t("Suppression du réseau VPN", "Delete VPN network"), JSON.stringify({ ...draft, hubs: hubs.filter(h => h.id !== selected.id) }, null, 2))) { setSelectedId(""); setDetailsId(""); } } finally { setCommitting(false); }
  }
  const networkActions = accessHub && <>
    <div className="sm-section-heading"><div><h3>{display(accessHub)}</h3><p>{organizationLabel(accessHub.organizationId)} · {t("Mode L2/L3 choisi par le client", "L2/L3 mode selected by the client")}</p></div></div>
    <div className="sm-tiles">
      <button type="button" disabled={locked} onClick={() => openEditor({ section: "hubs", title: t("Propriétés du réseau VPN", "VPN network properties"), focusId: text(accessHub.id), scope: { hubId: text(accessHub.id) } })}><strong>{t("Propriétés du réseau", "Network properties")}</strong><span>{t("Nom et organisation ; mode L2/L3 choisi à la connexion.", "Name and organization; L2/L3 mode selected when connecting.")}</span></button>
      <button type="button" disabled={locked} onClick={() => openEditor({ section: "acl", title: t("Règles d’accès", "Access rules"), scope: { hubId: text(accessHub.id), organizationId: text(accessHub.organizationId) } })}><strong>{t("Règles de trafic", "Traffic rules")}</strong><span>{t("Choisir une règle et vérifier sa portée.", "Choose a rule and review its scope.")}</span></button>
      <button type="button" disabled={locked} onClick={() => openEditor({ section: "addressPools", title: t("Adresses IP et DNS", "IP addresses and DNS"), scope: { organizationId: text(accessHub.organizationId) } })}><strong>{t("Adresses IP et DNS", "IP addresses and DNS")}</strong><span>{t("Configurer explicitement les plages de l’organisation.", "Explicitly configure organization address ranges.")}</span></button>
    </div>
    <ADDirectorySettings key={`ad:${accessHub.organizationId}`} organizationId={text(accessHub.organizationId)} token={token} disabled={disabled || committing || dirty || accessEditing || attachmentEditing || passwordNetworkEditing || !!localReview} onEditingChange={setAdEditing} />
    <HubAccessManager key={`${accessHub.organizationId}:${accessHub.id}:${accessRefresh}`} organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)}
      disabled={disabled || committing || dirty || adEditing || attachmentEditing || passwordNetworkEditing || !!localReview} token={token} onEditingChange={setAccessEditing}
      onUsersChanged={() => setAttachmentRefresh(current => current + 1)}
      onCreateAdAttachment={administrator ? () => setPendingAdHub(JSON.stringify([accessHub.organizationId, accessHub.id])) : undefined}
      onReviewPolicy={administrator ? scope => { if (!dirty && !disabled && !committing && !adEditing && !attachmentEditing && scope.organizationId === accessHub.organizationId && scope.hubId === accessHub.id) setLocalReview(scope); } : undefined} />
    {administrator && <HubPasswordNetwork key={`password-network:${accessHub.organizationId}:${accessHub.id}`}
      organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)} token={token ?? ""}
      disabled={disabled || committing || dirty || adEditing || accessEditing || attachmentEditing || !!localReview}
      onEditingChange={setPasswordNetworkEditing}/>}
    {administrator && <Suspense fallback={<p role="status">{t("Chargement des liaisons…", "Loading attachments…")}</p>}>
      <ManagedAttachmentsPanel key={`attachments:${accessHub.organizationId}:${accessHub.id}:${accessRefresh}:${attachmentRefresh}`}
        organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)} token={token ?? ""}
        disabled={disabled || committing || dirty || adEditing || accessEditing || passwordNetworkEditing || !!localReview} onEditingChange={setAttachmentEditing}
        startAdAttachment={pendingAdHub === JSON.stringify([accessHub.organizationId, accessHub.id])}
        onAdAttachmentOpened={() => setPendingAdHub("")}
        onReviewPolicy={scope => { if (!dirty && !disabled && !committing && !adEditing && !accessEditing &&
          scope.organizationId === accessHub.organizationId && scope.hubId === accessHub.id) setLocalReview(scope); }}/>
    </Suspense>}
    {localReview && <section className="panel" aria-label={t("Revue des droits locaux du hub", "Hub local rights review")}>
      <div className="panel-heading"><h3>{t("Revue des droits locaux", "Local rights review")} · {display(accessHub)}</h3><button type="button" className="secondary" disabled={localReviewBusy} onClick={() => { if (window.confirm(t("Fermer la revue et abandonner sa saisie en cours ?", "Close the review and discard its current input?"))) { setLocalReview(undefined); setAccessRefresh(value => value + 1); } }}>{t("Fermer la revue", "Close review")}</button></div>
      <Suspense fallback={<p role="status">{t("Chargement de la revue…", "Loading review…")}</p>}>
        <LocalCurrentRightsReview key={JSON.stringify(localReview)} scope={localReview} token={token ?? ""} disabled={disabled || committing || dirty} onBusyChange={setLocalReviewBusy} />
        <details><summary>{t("Parcours avancé : initialisation et liaisons", "Advanced: initialization and bindings")}</summary><PolicyAuthoringPanel key={JSON.stringify(localReview)} organizations={organizations.map(o => ({ id: text(o.id), name: text(o.name) }))} hubs={hubs.map(h => ({ id: text(h.id), organizationId: text(h.organizationId), name: text(h.name) }))} token={token ?? ""} disabled={disabled || committing || dirty} administrator={administrator} localHubScope={localReview} /></details>
      </Suspense>
    </section>}
    <BridgeStatus token={token} organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)} />
    <details className="sm-other-functions"><summary>{t("Détails avancés", "Advanced details")}</summary><p>{t("Identifiant technique stable", "Stable technical identifier")} : <code>{text(accessHub.id)}</code></p></details>
  </>;
  return <div className="server-manager">
    {page === "networks" && <>
      {detail ? <section className="sm-section"><div className="sm-section-heading"><button type="button" className="secondary" disabled={accessEditing||attachmentEditing||passwordNetworkEditing||adEditing||!!localReview} onClick={() => setDetailsId("")}>{t("Retour aux réseaux VPN", "Back to VPN networks")}</button></div>{networkActions}</section> : <section className="sm-section">
        <div className="sm-section-heading"><div><h2>{t("Réseaux VPN", "VPN networks")}</h2><p>{t("Un réseau VPN regroupe les accès d’une organisation.", "A VPN network groups access for an organization.")}</p></div><button type="button" className="primary" disabled={locked} onClick={() => { setNewOrganization(organizations.length === 0); setOrganizationId(organizations.length === 1 ? String(organizations[0].id) : ""); setCreating(true); setError(""); }}>{t("Créer un réseau VPN", "Create a VPN network")}</button></div>
        {creating && <form className="sm-create" onSubmit={createHub}><fieldset disabled={disabled || committing}><legend>{t("Nouveau réseau VPN", "New VPN network")}</legend><div className="sm-form-grid">
          <label>{t("Nom du réseau VPN", "VPN network name")}<input required maxLength={256} value={hubName} onChange={e => setHubName(e.target.value)} /><small>{t("Un nom lisible, indépendant de la référence technique.", "A readable name, independent of the technical reference.")}</small></label>
          <label>{t("Organisation", "Organization")}<select value={newOrganization ? "new" : "existing"} onChange={e => setNewOrganization(e.target.value === "new")}><option value="existing">{t("Choisir une organisation", "Choose an organization")}</option><option value="new">{t("Créer une organisation", "Create an organization")}</option></select></label>
          {newOrganization ? <label>{t("Nom de l’organisation", "Organization name")}<input required maxLength={256} value={organizationName} onChange={e => setOrganizationName(e.target.value)} /></label> : <label>{t("Organisation existante", "Existing organization")}<select required value={organizationId} onChange={e => setOrganizationId(e.target.value)}><option value="">{t("Choisir…", "Choose…")}</option>{organizations.map(org => <option key={text(org.id)} value={text(org.id)}>{display(org)}{organizations.filter(other => other.name === org.name).length > 1 ? ` (${text(org.id)})` : ""}</option>)}</select>{organizations.length === 0 && <small>{t("Aucune organisation enregistrée : choisissez sa création explicite.", "No saved organization: choose to create one explicitly.")}</small>}</label>}
          <p className="panel-note">{t("Le client choisit Ethernet (L2) ou Routé (L3) à la connexion. Les droits explicites restent vérifiés pour le mode demandé.","The client chooses Ethernet (L2) or Routed (L3) when connecting. Explicit rights are checked for the requested mode.")}</p>
        </div>{error && <p role="alert">{error}</p>}<div className="sm-actions"><button className="primary" type="submit">{t("Créer et enregistrer sur le serveur", "Create and save on server")}</button><button type="button" className="secondary" onClick={cancelCreation}>{t("Annuler", "Cancel")}</button></div></fieldset></form>}
        <div className="table-wrap"><table><thead><tr><th>{t("Réseau VPN", "VPN network")}</th><th>{t("Organisation", "Organization")}</th><th>{t("Type", "Type")}</th><th>{t("Sessions observées", "Observed sessions")}</th></tr></thead><tbody>{hubs.map(hub => <tr key={text(hub.id)} className={selectedId === hub.id ? "sm-selected" : ""}><td><button type="button" className="sm-row-button" disabled={locked} onClick={() => { setSelectedId(text(hub.id)); setDetailsId(text(hub.id)); }}>{networkLabel(hub)}</button></td><td>{organizationLabel(hub.organizationId)}</td><td>{t("Choix du client", "Client choice")}</td><td>{t("Non vérifiable", "Unverifiable")}</td></tr>)}</tbody></table>{hubs.length === 0 && <p className="sm-empty">{t("Aucun réseau VPN configuré. Créez uniquement les réseaux dont vous avez besoin.", "No VPN network configured. Create only the networks you need.")}</p>}</div>
        <div className="sm-settings"><label>{t("Réseau à supprimer", "Network to delete")}<select value={selectedId} disabled={locked} onChange={e => setSelectedId(e.target.value)}><option value="">{t("Choisir…", "Choose…")}</option>{hubs.map(hub => <option key={text(hub.id)} value={text(hub.id)}>{networkLabel(hub)} [{text(hub.id)}]</option>)}</select></label><button type="button" className="secondary" disabled={locked || !selected} onClick={() => void removeSelectedHub()}>{t("Supprimer le réseau sélectionné", "Delete selected network")}</button>{!creating && error && <p role="alert">{error}</p>}</div>
      </section>}
    </>}
    {page === "access" && <section className="sm-section"><div className="sm-section-heading"><div><h2>{t("Utilisateurs et accès", "Users and access")}</h2><p>{t("Choisissez le réseau pour gérer ses identités et ses règles.", "Choose a network to manage its identities and rules.")}</p></div><label>{t("Réseau VPN", "VPN network")}<select disabled={accessEditing || attachmentEditing || passwordNetworkEditing || adEditing || disabled || !!localReview} value={selectedId} onChange={e => setSelectedId(e.target.value)}><option value="">{t("Choisir…", "Choose…")}</option>{hubs.map(hub => <option key={text(hub.id)} value={text(hub.id)}>{networkLabel(hub)}</option>)}</select></label></div>{accessHub ? networkActions : <p className="sm-empty">{t("Sélectionnez un réseau VPN. Sa création reste une action explicite dans Réseaux VPN.", "Select a VPN network. Creating one remains an explicit action under VPN networks.")}</p>}</section>}
    {page === "incoming" && <section className="sm-section"><div className="sm-section-heading"><div><h2>{t("Connexions entrantes", "Incoming connections")}</h2><p>{t("Points d’écoute enregistrés ; leur présence dans le brouillon ne prouve pas une écoute effective.", "Saved listeners; their presence in the draft does not prove an active listener.")}</p></div><button type="button" className="primary" disabled={locked} onClick={() => openEditor({ section: "transports", title: t("Configurer les connexions entrantes", "Configure incoming connections") })}>{t("Configurer", "Configure")}</button></div><div className="table-wrap"><table><thead><tr><th>{t("Nom", "Name")}</th><th>{t("Module", "Module")}</th><th>{t("Adresse", "Address")}</th><th>{t("Port", "Port")}</th><th>{t("Activation souhaitée", "Desired activation")}</th></tr></thead><tbody>{transports.map(transport => <tr key={text(transport.id)}><td>{display(transport)}</td><td>{text(transport.moduleId)}</td><td>{text(transport.address)}</td><td>{text(transport.port)}</td><td>{transport.enabled === true ? t("Oui", "Yes") : t("Non", "No")}</td></tr>)}</tbody></table>{transports.length === 0 && <p className="sm-empty">{t("Aucune connexion entrante configurée.", "No incoming connection configured.")}</p>}</div></section>}
    {page === "settings" && <section className="sm-section"><div className="sm-section-heading"><div><h2>{t("Configuration du serveur", "Server configuration")}</h2><p>{t("Chaque objet est créé par une action explicite de l’administrateur.", "Each object is created by an explicit administrator action.")}</p></div></div><div className="sm-settings">{[{ section: "organizations", title: t("Organisations", "Organizations") }, { section: "routes", title: t("Routes réseau", "Network routes") }, { section: "modules", title: t("Modules disponibles", "Available modules") }].map(setting => <button type="button" className="secondary" key={setting.section} disabled={locked} onClick={() => openEditor(setting)}>{setting.title}</button>)}</div><details className="sm-advanced-settings"><summary>{t("Mode expert", "Expert mode")}</summary><p>{t("Les déclarations de fournisseurs PKI personnalisés ne raccordent pas le moteur. Les identifiants et références existants sont conservés.", "Custom PKI provider declarations do not connect the engine. Existing identifiers and references are preserved.")}</p><div className="sm-settings">{[{ section: "pkiProviders", title: t("Fournisseurs personnalisés", "Custom providers") }, { section: "trustAnchors", title: t("Ancrages de confiance", "Trust anchors") }, { section: "organizations", title: t("Document de configuration", "Configuration document") }].map(setting => <button type="button" className="secondary" key={setting.section} disabled={locked} onClick={() => openEditor({ ...setting, advanced: true })}>{setting.title}</button>)}</div></details></section>}
    {target && <div className="sm-overlay"><div className="sm-modal" role="dialog" aria-modal="true" aria-labelledby="sm-modal-title"><div className="sm-modal-heading"><div><h2 id="sm-modal-title">{target.title}</h2><p>{t("1. Appliquer le formulaire au brouillon. 2. Enregistrer le brouillon sur le serveur.", "1. Apply the form to the draft. 2. Save the draft on the server.")}</p></div><button type="button" className="secondary" onClick={closeEditor}>{t("Fermer", "Close")}</button></div><ConfigurationEditor key={`${target.section}:${target.focusId ?? ""}`} value={value} onChange={onChange} baseline={baseline} disabled={disabled || committing} onEditingChange={reportEditorEditing} initialSection={target.section} focusId={target.focusId} scope={target.scope} compact={!target.advanced} availableModules={availableModules} catalogAvailable={catalogAvailable} /><div className="sm-save-footer"><button type="button" className="primary" disabled={disabled || committing || editorEditing || !dirty} onClick={() => void commitEditor()}>{t("Enregistrer le brouillon sur le serveur", "Save draft on server")}</button><span>{editorEditing ? t("Appliquez d’abord le formulaire au brouillon.", "Apply the form to the draft first.") : t("Enregistre le brouillon complet avec contrôle de révision et journalisation.", "Saves the entire draft with revision checking and auditing.")}</span></div></div></div>}
  </div>;
}
