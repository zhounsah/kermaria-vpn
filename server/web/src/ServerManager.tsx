import { lazy, Suspense, useCallback, useEffect, useState, type FormEvent } from "react";
import ConfigurationEditor, { editableConfiguration } from "./ConfigurationEditor";
import HubAccessManager from "./HubAccessManager";
import HubPasswordNetwork from "./HubPasswordNetwork";
import HubTrafficRulesStatus, { readHubTrafficRulesStatus } from "./HubTrafficRulesStatus";
import BridgeStatus from "./BridgeStatus";
import ADDirectorySettings from "./ADDirectorySettings";
import RadiusSettings from "./RadiusSettings";
import { createConfigurationId } from "./configurationIds";
import { useLanguage } from "./i18n";
import { isObject, localHubAccountsPath, readLocalHubAccounts, type LocalHubScope } from "./localHubAccountApi";
import { localRightsPreview } from "./LocalRightsPublicationReview";
import { applyPublishedPolicy, confirmReviewedLocalRights, readTransitionRecovery } from "./policyTransition";
import { auditHeaders } from "./auditReason";
import "./ServerManager.css";

const PolicyAuthoringPanel = lazy(() => import("./PolicyAuthoringPanel"));
const LocalCurrentRightsReview = lazy(() => import("./LocalCurrentRightsReview"));
const ManagedAttachmentsPanel = lazy(() => import("./ManagedAttachmentsPanel"));
const EngineConfigurationWizard = lazy(() => import("./EngineConfigurationWizard"));

type Row = Record<string, unknown>;
type Draft = Record<string, unknown>;
export type ManagerPage = "networks" | "incoming" | "network" | "settings";
type Props = { value: string; onChange: (value: string) => void; baseline: unknown; disabled: boolean; token?: string; onEditingChange: (editing: boolean) => void; onCommit: (reason: string, valueOverride?: string) => Promise<number | null>; page?: ManagerPage; availableModules?: {id:string;version:string}[]; catalogAvailable?: boolean;
  administrator?: string; startFirstSetup?: boolean; engineSetupAllowed?: boolean };
type EditorTarget = { advanced?: boolean; section: string; title: string; focusId?: string; scope?: { hubId?: string; organizationId?: string } };
const hubSections = [
  ["users", "Utilisateurs", "Users"],
  ["groups", "Groupes et accès", "Groups and access"],
  ["sessions", "Sessions", "Sessions"],
  ["authentication", "Authentification", "Authentication"],
  ["acl", "Règles de trafic", "Traffic rules"],
  ["ethernet", "Réseau et VLAN", "Network and VLANs"],
  ["properties", "Paramètres du hub", "Hub settings"],
] as const;
type HubSection = typeof hubSections[number][0];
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

export default function ServerManager({ value, onChange, baseline, disabled, token, onEditingChange, onCommit, page = "networks", availableModules = [], catalogAvailable = true, administrator = "",
  startFirstSetup = false, engineSetupAllowed = false }: Props) {
  const { t } = useLanguage();
  const draft = parseDraft(value);
  const firstSetup = startFirstSetup && engineSetupAllowed && page === "networks" &&
    (draft?.hubs as Row[] | undefined)?.length === 0;
  const initialOrganizations = draft?.organizations as Row[] | undefined;
  const [localReview, setLocalReview] = useState<LocalHubScope>();
  const [localReviewBusy, setLocalReviewBusy] = useState(false);
  const [accessRefresh, setAccessRefresh] = useState(0);
  const [attachmentRefresh, setAttachmentRefresh] = useState(0);
  const [pendingAdHub, setPendingAdHub] = useState("");
  const [detailsId, setDetailsId] = useState("");
  const [hubSection, setHubSection] = useState<HubSection>("users");
  const [trafficNotice, setTrafficNotice] = useState("");
  const [trafficRefresh, setTrafficRefresh] = useState(0);
  const [creating, setCreating] = useState(firstSetup);
  const [guidedCreation, setGuidedCreation] = useState(firstSetup);
  const [hubName, setHubName] = useState("");
  const [organizationId, setOrganizationId] = useState(() =>
    firstSetup && initialOrganizations?.length === 1 ? String(initialOrganizations[0].id) : "");
  const [newOrganization, setNewOrganization] = useState(() => firstSetup && initialOrganizations?.length === 0);
  const [organizationName, setOrganizationName] = useState("");
  const [setupHubId, setSetupHubId] = useState("");
  const [engineSetupOpen, setEngineSetupOpen] = useState(false);
  const [error, setError] = useState("");
  const [target, setTarget] = useState<EditorTarget | null>(null);
  const [pendingBeforeEditor, setPendingBeforeEditor] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [editorEditing, setEditorEditing] = useState(false);
  const [accessEditing, setAccessEditing] = useState(false);
  const [attachmentEditing, setAttachmentEditing] = useState(false);
  const [passwordNetworkEditing, setPasswordNetworkEditing] = useState(false);
  const [bridgeEditing, setBridgeEditing] = useState(false);
  const [adEditing,setAdEditing]=useState(false);
  const [radiusEditing,setRadiusEditing]=useState(false);
  const reportEditorEditing = useCallback((editing: boolean) => setEditorEditing(editing), []);
  useEffect(() => { onEditingChange(creating || engineSetupOpen || target !== null || committing || accessEditing || attachmentEditing || passwordNetworkEditing || bridgeEditing || adEditing || radiusEditing || !!localReview); return () => onEditingChange(false); }, [creating, engineSetupOpen, target !== null, committing, accessEditing, attachmentEditing, passwordNetworkEditing, bridgeEditing, adEditing, radiusEditing, !!localReview, onEditingChange]);
  if (!draft) return <div className="server-manager"><p role="alert">{t("Le brouillon est invalide. Corrigez le document avancé avant de poursuivre.", "The draft is invalid. Correct the advanced document before continuing.")}</p><textarea aria-label={t("Réparer la configuration avancée", "Repair advanced configuration")} rows={20} value={value} disabled={disabled} onChange={e => onChange(e.target.value)} /></div>;
  const organizations = draft.organizations as Row[];
  const hubs = draft.hubs as Row[];
  const transports = draft.transports as Row[];
  const detail = hubs.find(hub => hub.id === detailsId);
  const accessHub = detail;
  const dirty = value !== JSON.stringify(editableConfiguration(baseline), null, 2);
  const locked = disabled || committing || creating || engineSetupOpen || accessEditing || attachmentEditing || passwordNetworkEditing || bridgeEditing || adEditing || radiusEditing || !!localReview;
  const guided = !!detail && detail.id === setupHubId;
  const organizationLabel = (id: unknown) => {
    const org = organizations.find(row => row.id === id);
    return org ? display(org) + (organizations.filter(row => display(row) === display(org)).length > 1 ? ` (${text(id)})` : "") : text(id);
  };
  const networkLabel = (hub: Row) => `${display(hub)} · ${organizationLabel(hub.organizationId)}` + (hubs.filter(row => display(row) === display(hub) && row.organizationId === hub.organizationId).length > 1 ? ` (${text(hub.id)})` : "");
  function resetCreation() { setCreating(false); setGuidedCreation(false); setError(""); setHubName(""); setOrganizationId(""); setNewOrganization(false); setOrganizationName(""); }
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
      setDetailsId(id); setHubSection("users");
      if (guidedCreation && engineSetupAllowed) {
        setSetupHubId(id);
        setEngineSetupOpen(true);
      }
      resetCreation();
    } catch { setError(t("Impossible de créer un identifiant unique. Réessayez dans un contexte sécurisé HTTPS ou local.", "Unable to create a unique identifier. Retry in a secure HTTPS or local context.")); }
    finally { setCommitting(false); }
  }
  function openEditor(next: EditorTarget) { setPendingBeforeEditor(dirty); setTarget(next); setEditorEditing(Boolean(next.focusId)); }
  function closeEditor() {
    if (committing || editorEditing && !window.confirm(t("Abandonner le formulaire ouvert ? Les changements déjà appliqués au brouillon seront conservés.", "Discard the open form? Changes already applied to the draft will be preserved."))) return;
    setTarget(null); setEditorEditing(false);
  }
  async function commitEditor(next?: string) {
    if (!target || disabled || committing || (next === undefined && editorEditing)) return false;
    if (pendingBeforeEditor && !window.confirm(t("Enregistrer aussi les autres modifications en cours ?", "Save the other pending changes too?"))) return false;
    setCommitting(true);
    try {
      const saved = await onCommit(target.title, next);
      if (saved && next === undefined) setTarget(null);
      return saved !== null;
    } finally { setCommitting(false); }
  }
  async function removeSelectedHub() {
    if (!detail || locked || dirty) return;
    if ((draft!.acl as Row[]).some(rule => rule.hubId === detail.id)) { setError(t("Retirez ou réattribuez d’abord les règles d’accès de ce hub.", "Remove or reassign this hub’s access rules first.")); return; }
    if (!window.confirm(t(`Supprimer le hub « ${networkLabel(detail)} » ?`, `Delete the hub “${networkLabel(detail)}”?`))) return;
    setCommitting(true);
    try { if (await onCommit(t("Suppression du hub", "Delete hub"), JSON.stringify({ ...draft, hubs: hubs.filter(h => h.id !== detail.id) }, null, 2))) setDetailsId(""); } finally { setCommitting(false); }
  }
  async function saveTrafficRules(next: string) {
    if (disabled || dirty || committing || !accessHub) return false;
    const organizationId = text(accessHub.organizationId), hubId = text(accessHub.id), credential = token ?? "";
    const reason = t("Modification des règles de trafic du hub", "Change hub traffic rules");
    setCommitting(true); setTrafficNotice("");
    try {
      const revision = await onCommit(reason, next);
      if (revision === null) return false;
      if (!administrator || !Number.isSafeInteger(revision)) return true;
      try {
        const status = await readHubTrafficRulesStatus(organizationId, hubId, credential);
        if (status.revision !== String(revision)) throw new Error("acl_configuration_changed");
        if (status.state !== "pending" || status.reason !== "engine_rules_differ") return true;
        const [accounts, recovery] = await Promise.all([
          readLocalHubAccounts(localHubAccountsPath(organizationId, hubId), credential), readTransitionRecovery(credential),
        ]);
        if (recovery.manualReviewRequired) throw new Error("policy_transition_recovery_required");
        async function post(path: string, body: unknown) {
          const response = await fetch(`/api/v1/policy-authoring/${path}`, {
            method: "POST", credentials: "same-origin", cache: "no-store",
            headers: { "Content-Type": "application/json", ...auditHeaders(reason),
              ...(credential ? { Authorization: `Bearer ${credential}` } : {}) },
            body: JSON.stringify(body),
          });
          if (!response.ok) throw new Error("acl_application_refused");
          return response.json();
        }
        const prepared: unknown = await post("local-rights/prepare-current", {
          organizationId, hubId, accountRevision: accounts.revision, aclConfigurationRevision: revision,
        });
        if (!isObject(prepared) || typeof prepared.baseRevision !== "number") throw new Error("acl_review_invalid");
        const review = localRightsPreview(prepared, hubId, accounts.revision, prepared.baseRevision);
        if (!review.review || !review.review.authorityId || !review.review.trustSha256 || !review.managedChanges?.ipAclChanged ||
            review.changes.length || review.blockers.length || review.addedBindings.length || review.addedRules.length || review.removedRules.length ||
            review.managedChanges.bindingsChanged || review.managedChanges.bindingsRemoved || review.managedChanges.vlanSegmentsChanged || review.bridgeChanged)
          throw new Error("acl_review_outside_scope");
        if (!window.confirm(t("Appliquer toutes les règles enregistrées de ce hub ? Le service peut redémarrer et interrompre les sessions actives.",
          "Apply all saved rules for this hub? The service may restart and interrupt active sessions."))) return true;
        const queued = await confirmReviewedLocalRights(review.review.confirmationSha256, review.review.policySha256, post, true);
        const application = queued ? null : await applyPublishedPolicy({ organizationId, authorityId: review.review.authorityId, revision: review.review.revision,
          policySha256: review.review.policySha256, trustSha256: review.review.trustSha256 }, credential, reason, post, false, true);
        if (queued || application?.applicationState === "pending") setTrafficNotice(t("Règles enregistrées. Leur application au moteur est en attente.", "Rules saved. Engine application is pending."));
      } catch {
        setTrafficNotice(t("Règles enregistrées. Leur application reste à vérifier dans les diagnostics du moteur.",
          "Rules saved. Their application remains to be verified in engine diagnostics."));
      }
      return true;
    } finally { setCommitting(false); setTrafficRefresh(value => value + 1); }
  }
  const networkActions = accessHub && <>
    <div className="sm-section-heading sm-hub-heading"><div><h2>{display(accessHub)}</h2><p>{organizationLabel(accessHub.organizationId)}</p></div>
      <div className="sm-actions">
        {engineSetupAllowed && !guided && <button type="button" className="secondary" disabled={locked || dirty}
          onClick={() => setSetupHubId(text(accessHub.id))}>{t("Mise en service", "VPN setup")}</button>}
        <button type="button" className="secondary" disabled={locked} onClick={() => { setDetailsId(""); setSetupHubId(""); setError(""); setTrafficNotice(""); }}>{t("Tous les hubs", "All hubs")}</button>
      </div>
    </div>
    {guided && engineSetupAllowed && <section className="sm-setup" aria-labelledby="sm-setup-title">
      <h3 id="sm-setup-title">{t("Mise en service du VPN", "VPN setup")}</h3>
      <div className="sm-actions">
        <button type="button" className="secondary" disabled={locked || dirty} onClick={() => setEngineSetupOpen(true)}>
          {t("Configurer le moteur et les écoutes", "Configure the engine and listeners")}
        </button>
        <button type="button" className="secondary" disabled={locked} onClick={() => setHubSection("ethernet")}>
          {t("Régler l’accès Ethernet et le pont", "Set up Ethernet access and bridging")}
        </button>
        <button type="button" className="secondary" disabled={locked} onClick={() => setHubSection("users")}>
          {t("Préparer les comptes du hub", "Set up hub accounts")}
        </button>
        <button type="button" className="secondary" disabled={locked} onClick={() => setSetupHubId("")}>
          {t("Fermer le parcours", "Close setup guide")}
        </button>
      </div>
    </section>}
    <div className="commercial-subnav sm-hub-subnav" role="group" aria-label={t("Administration du hub", "Hub administration")}>
      {hubSections.map(([id, fr, en]) => <button type="button" key={id} aria-pressed={hubSection === id} disabled={locked} onClick={() => { setHubSection(id); setError(""); }}>{t(fr, en)}</button>)}
    </div>
    <div className="sm-hub-content">
    {hubSection === "authentication" && <>
      <ADDirectorySettings key={`ad:${accessHub.organizationId}`} organizationId={text(accessHub.organizationId)} token={token}
        disabled={disabled || dirty || radiusEditing || !!localReview} onEditingChange={setAdEditing} />
      <RadiusSettings key={`radius:${accessHub.organizationId}:${accessHub.id}`} organizationId={text(accessHub.organizationId)}
        hubId={text(accessHub.id)} token={token} disabled={disabled || dirty || adEditing || !!localReview} onEditingChange={setRadiusEditing}/>
    </>}
    {(hubSection === "users" || hubSection === "groups" || hubSection === "sessions") && <HubAccessManager key={`${accessHub.organizationId}:${accessHub.id}:${accessRefresh}:${hubSection}`} organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)} view={hubSection}
      disabled={disabled || committing || dirty || adEditing || attachmentEditing || passwordNetworkEditing || !!localReview} token={token} onEditingChange={setAccessEditing}
      onUsersChanged={() => setAttachmentRefresh(current => current + 1)}
      onCreateAdAttachment={administrator ? () => { setPendingAdHub(JSON.stringify([accessHub.organizationId, accessHub.id])); setHubSection("groups"); } : undefined}
      onReviewPolicy={administrator ? scope => { if (!dirty && !disabled && !committing && !adEditing && !attachmentEditing && scope.organizationId === accessHub.organizationId && scope.hubId === accessHub.id) setLocalReview(scope); } : undefined} />}
    {hubSection === "acl" && <>{trafficNotice && <p role="status">{trafficNotice}</p>}<HubTrafficRulesStatus key={trafficRefresh} organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)}
      revision={text((baseline as Draft).revision)} token={token ?? ""}/>
    <ConfigurationEditor value={value} onChange={onChange} baseline={baseline} disabled={disabled || committing || dirty}
      onEditingChange={setAccessEditing} initialSection="acl" scope={{ hubId: text(accessHub.id), organizationId: text(accessHub.organizationId) }} compact
      onSave={saveTrafficRules} /></>}
    {hubSection === "ethernet" && <><div className="sm-settings"><button type="button" className="secondary" disabled={locked} onClick={() => openEditor({ section: "addressPools", title: t("Adresses IP et DNS", "IP addresses and DNS"), scope: { organizationId: text(accessHub.organizationId) } })}>{t("Adresses IP et DNS", "IP addresses and DNS")}</button></div>
    {administrator && <HubPasswordNetwork key={`password-network:${accessHub.organizationId}:${accessHub.id}:${guided}`}
      organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)} token={token ?? ""} initiallyOpen={guided}
      disabled={disabled || committing || dirty || adEditing || accessEditing || attachmentEditing || bridgeEditing || !!localReview}
      onEditingChange={setPasswordNetworkEditing}/>}
    <BridgeStatus token={token} organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)}
      disabled={!administrator || disabled || committing || dirty || adEditing || accessEditing || attachmentEditing || passwordNetworkEditing || !!localReview}
      onEditingChange={setBridgeEditing}/>
    </>}
    {hubSection === "groups" && administrator && <Suspense fallback={<p role="status">{t("Chargement des accès…", "Loading access…")}</p>}>
      <ManagedAttachmentsPanel key={`attachments:${accessHub.organizationId}:${accessHub.id}:${accessRefresh}:${attachmentRefresh}`}
        organizationId={text(accessHub.organizationId)} hubId={text(accessHub.id)} token={token ?? ""}
        disabled={disabled || committing || dirty || adEditing || accessEditing || passwordNetworkEditing || !!localReview} onEditingChange={setAttachmentEditing}
        startAdAttachment={pendingAdHub === JSON.stringify([accessHub.organizationId, accessHub.id])}
        onAdAttachmentOpened={() => setPendingAdHub("")}
        onReviewPolicy={scope => { if (!dirty && !disabled && !committing && !adEditing && !accessEditing &&
          scope.organizationId === accessHub.organizationId && scope.hubId === accessHub.id) setLocalReview(scope); }}/>
    </Suspense>}
    {hubSection === "properties" && <>
      <div className="sm-settings">
        <button type="button" className="secondary" disabled={locked} onClick={() => openEditor({ section: "hubs", title: t("Modifier le hub", "Edit hub"), focusId: text(accessHub.id), scope: { hubId: text(accessHub.id) } })}>{t("Modifier le hub", "Edit hub")}</button>
        <button type="button" className="secondary sm-danger" disabled={locked || dirty} onClick={() => void removeSelectedHub()}>{t("Supprimer le hub", "Delete hub")}</button>
      </div>
      {error && <p role="alert">{error}</p>}
      <details className="sm-other-functions"><summary>{t("Détails avancés", "Advanced details")}</summary><p>{t("Identifiant du hub", "Hub identifier")} <code>{text(accessHub.id)}</code></p></details>
    </>}
    {localReview && <section className="panel" aria-label={t("Revue des droits locaux du hub", "Hub local rights review")}>
      <div className="panel-heading"><h3>{t("Revue des droits locaux", "Local rights review")} · {display(accessHub)}</h3><button type="button" className="secondary" disabled={localReviewBusy} onClick={() => { if (window.confirm(t("Fermer la revue et abandonner sa saisie en cours ?", "Close the review and discard its current input?"))) { setLocalReview(undefined); setAccessRefresh(value => value + 1); } }}>{t("Fermer la revue", "Close review")}</button></div>
      <Suspense fallback={<p role="status">{t("Chargement de la revue…", "Loading review…")}</p>}>
        <LocalCurrentRightsReview key={JSON.stringify(localReview)} scope={localReview} token={token ?? ""} disabled={disabled || committing || dirty} onBusyChange={setLocalReviewBusy} />
        <details><summary>{t("Parcours avancé : initialisation et liaisons", "Advanced: initialization and bindings")}</summary><PolicyAuthoringPanel key={JSON.stringify(localReview)} organizations={organizations.map(o => ({ id: text(o.id), name: text(o.name) }))} hubs={hubs.map(h => ({ id: text(h.id), organizationId: text(h.organizationId), name: text(h.name) }))} token={token ?? ""} disabled={disabled || committing || dirty} administrator={administrator} localHubScope={localReview} /></details>
      </Suspense>
    </section>}
    </div>
  </>;
  return <div className="server-manager">
    {page === "networks" && <>
      <div className="page-title sm-list-title"><h1>{t("Hubs virtuels", "Virtual hubs")}</h1>
        {!detail && <button type="button" className="primary" disabled={locked} onClick={() => { setNewOrganization(organizations.length === 0); setOrganizationId(organizations.length === 1 ? String(organizations[0].id) : ""); setCreating(true); setError(""); }}>{t("Créer un hub", "Create hub")}</button>}
      </div>
      {detail ? <section className="sm-section" inert={engineSetupOpen || undefined}>{networkActions}</section> : <section className="sm-section sm-hub-list" aria-label={t("Hubs configurés", "Configured hubs")}>
        {creating && <div className="sm-overlay"><div className="sm-modal sm-modal-short" role="dialog" aria-modal="true" aria-labelledby="sm-create-title"><div className="sm-modal-heading"><h2 id="sm-create-title">{t("Créer un hub", "Create hub")}</h2></div><form className="sm-create" onSubmit={createHub}><fieldset disabled={disabled || committing}><div className="sm-form-grid">
          <label>{t("Nom du hub", "Hub name")}<input autoFocus required maxLength={256} value={hubName} onChange={e => setHubName(e.target.value)} /></label>
          <label>{t("Organisation", "Organization")}<select value={newOrganization ? "new" : "existing"} onChange={e => setNewOrganization(e.target.value === "new")}><option value="existing">{t("Choisir une organisation", "Choose an organization")}</option><option value="new">{t("Créer une organisation", "Create an organization")}</option></select></label>
          {newOrganization ? <label>{t("Nom de l’organisation", "Organization name")}<input required maxLength={256} value={organizationName} onChange={e => setOrganizationName(e.target.value)} /></label> : <label>{t("Organisation existante", "Existing organization")}<select required value={organizationId} onChange={e => setOrganizationId(e.target.value)}><option value="">{t("Choisir…", "Choose…")}</option>{organizations.map(org => <option key={text(org.id)} value={text(org.id)}>{display(org)}{organizations.filter(other => other.name === org.name).length > 1 ? ` (${text(org.id)})` : ""}</option>)}</select>{organizations.length === 0 && <small>{t("Aucune organisation enregistrée : choisissez sa création explicite.", "No saved organization: choose to create one explicitly.")}</small>}</label>}
        </div>{error && <p role="alert">{error}</p>}<div className="sm-actions"><button className="primary" type="submit">{t("Créer", "Create")}</button><button type="button" className="secondary" onClick={cancelCreation}>{t("Annuler", "Cancel")}</button></div></fieldset></form></div></div>}
        {hubs.length === 0 ? <p className="sm-empty">{t("Aucun hub configuré.", "No hubs configured.")}</p> :
          <div className="table-wrap"><table><thead><tr><th>{t("Nom", "Name")}</th><th>{t("Organisation", "Organization")}</th><th>{t("Actions", "Actions")}</th></tr></thead>
            <tbody>{hubs.map(hub => <tr key={text(hub.id)}><th scope="row">{display(hub)}</th><td>{organizationLabel(hub.organizationId)}</td>
              <td><button type="button" className="sm-row-button" aria-label={t(`Gérer ${display(hub)}`, `Manage ${display(hub)}`)} disabled={locked} onClick={() => { setDetailsId(text(hub.id)); setHubSection("users"); }}>{t("Gérer", "Manage")}</button></td></tr>)}</tbody>
          </table></div>}
      </section>}
    </>}
    {page === "network" && <section className="sm-section"><div className="sm-section-heading"><h2>{t("Routes configurées", "Configured routes")}</h2><button type="button" className="primary" disabled={locked} onClick={() => openEditor({ section: "routes", title: t("Configurer les routes", "Configure routes") })}>{t("Configurer", "Configure")}</button></div></section>}
    {page === "incoming" && <section className="sm-section"><div className="sm-section-heading"><div><h2>{t("Connexions entrantes", "Incoming connections")}</h2><p>{t("Points d’écoute enregistrés ; leur présence dans le brouillon ne prouve pas une écoute effective.", "Saved listeners; their presence in the draft does not prove an active listener.")}</p></div><button type="button" className="primary" disabled={locked} onClick={() => openEditor({ section: "transports", title: t("Configurer les connexions entrantes", "Configure incoming connections") })}>{t("Configurer", "Configure")}</button></div><div className="table-wrap"><table><thead><tr><th>{t("Nom", "Name")}</th><th>{t("Module", "Module")}</th><th>{t("Adresse", "Address")}</th><th>{t("Port", "Port")}</th><th>{t("Activation souhaitée", "Desired activation")}</th></tr></thead><tbody>{transports.map(transport => <tr key={text(transport.id)}><td>{display(transport)}</td><td>{text(transport.moduleId)}</td><td>{text(transport.address)}</td><td>{text(transport.port)}</td><td>{transport.enabled === true ? t("Oui", "Yes") : t("Non", "No")}</td></tr>)}</tbody></table>{transports.length === 0 && <p className="sm-empty">{t("Aucune connexion entrante configurée.", "No incoming connection configured.")}</p>}</div></section>}
    {page === "settings" && <section className="sm-section"><div className="sm-section-heading"><h2>{t("Configuration du serveur", "Server configuration")}</h2></div><div className="sm-settings">{[{ section: "organizations", title: t("Organisations", "Organizations") }, { section: "modules", title: t("Modules disponibles", "Available modules") }].map(setting => <button type="button" className="secondary" key={setting.section} disabled={locked} onClick={() => openEditor(setting)}>{setting.title}</button>)}</div><details className="sm-advanced-settings"><summary>{t("Éditeur de configuration avancé", "Advanced configuration editor")}</summary><div className="sm-settings">{[{ section: "pkiProviders", title: t("Fournisseurs personnalisés", "Custom providers") }, { section: "trustAnchors", title: t("Ancrages de confiance", "Trust anchors") }, { section: "organizations", title: t("Document de configuration", "Configuration document") }].map(setting => <button type="button" className="secondary" key={setting.section} disabled={locked} onClick={() => openEditor({ ...setting, advanced: true })}>{setting.title}</button>)}</div></details></section>}
    {target && <div className="sm-overlay"><div className="sm-modal" role="dialog" aria-modal="true" aria-labelledby="sm-modal-title">
      <div className="sm-modal-heading"><h2 id="sm-modal-title">{target.title}</h2><button type="button" className="secondary" disabled={committing} onClick={closeEditor}>{t("Fermer", "Close")}</button></div>
      <ConfigurationEditor key={`${target.section}:${target.focusId ?? ""}`} value={value} onChange={onChange} baseline={baseline} disabled={disabled || committing}
        onEditingChange={reportEditorEditing} initialSection={target.section} focusId={target.focusId} scope={target.scope} compact={!target.advanced}
        onSave={target.advanced ? undefined : commitEditor} availableModules={availableModules} catalogAvailable={catalogAvailable} />
      {target.advanced && <div className="sm-save-footer"><button type="button" className="primary" disabled={disabled || committing || editorEditing || !dirty} onClick={() => void commitEditor()}>{t("Enregistrer le brouillon", "Save draft")}</button></div>}
    </div></div>}
    {engineSetupOpen && detail && engineSetupAllowed && <Suspense fallback={<p role="status">{t("Ouverture de la configuration du moteur…", "Opening engine configuration…")}</p>}>
      <EngineConfigurationWizard organizationId={text(detail.organizationId)} token={token} disabled={disabled || committing || dirty}
        onClose={() => setEngineSetupOpen(false)} onContinue={() => { setHubSection("ethernet"); setEngineSetupOpen(false); }} />
    </Suspense>}
  </div>;
}
