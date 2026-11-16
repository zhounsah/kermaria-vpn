import { useCallback, useEffect, useState, type FormEvent } from "react";
import ConfigurationEditor, { editableConfiguration } from "./ConfigurationEditor";
import HubAccessManager from "./HubAccessManager";
import SecurityCenter from "./SecurityCenter";
import "./ServerManager.css";

type Row = Record<string, unknown>;
type Draft = Record<string, unknown>;
type Props = { value: string; onChange: (value: string) => void; baseline: unknown; disabled: boolean; token?:string; onEditingChange: (editing: boolean) => void; onCommit:(reason:string,valueOverride?:string)=>Promise<boolean> };
type EditorTarget = { advanced?:boolean; section: string; title: string; focusId?: string; scope?: { hubId?: string; organizationId?: string } };

const settings: EditorTarget[] = [
  { section: "transports", title: "Points d’écoute" },
  { section: "routes", title: "Routes réseau" },
  { section: "organizations", title: "Organisations" },
];
const advancedSettings: EditorTarget[] = [
  { section: "modules", title: "Modules" },
  { section: "pkiProviders", title: "Extensions de fournisseurs PKI" },
  { section: "trustAnchors", title: "Ancrages de confiance" },
];
function parseDraft(value: string): Draft | null {
  try {
    const data: unknown = JSON.parse(value);
    if (!data || typeof data !== "object" || Array.isArray(data)) return null;
    const draft = data as Draft;
    if (!["organizations", "hubs", "transports"].every(key => Array.isArray(draft[key]) && (draft[key] as unknown[]).every(row => row !== null && typeof row === "object" && !Array.isArray(row)))) return null;
    return draft;
  } catch { return null; }
}
function text(value: unknown): string { return typeof value === "string" || typeof value === "number" ? String(value) : "—"; }

export default function ServerManager({ value, onChange, baseline, disabled, token, onEditingChange, onCommit }: Props) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detailsId, setDetailsId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [hubId, setHubId] = useState("");
  const [organizationId, setOrganizationId] = useState("");
  const [newOrganization, setNewOrganization] = useState(false);
  const [newOrganizationId, setNewOrganizationId] = useState("");
  const [organizationName, setOrganizationName] = useState("");
  const [layer, setLayer] = useState("");
  const [error, setError] = useState("");
  const [target, setTarget] = useState<EditorTarget | null>(null);
  const [pendingBeforeEditor,setPendingBeforeEditor]=useState(false);
  const [commitReason,setCommitReason]=useState("");
  const [committing,setCommitting]=useState(false);
  const [editorEditing, setEditorEditing] = useState(false);
  const [accessEditing,setAccessEditing]=useState(false);
  const [securityOpen,setSecurityOpen]=useState(false);
  const reportEditorEditing = useCallback((editing: boolean) => setEditorEditing(editing), []);
  useEffect(() => { onEditingChange(creating || target!==null || committing || accessEditing || securityOpen); return () => onEditingChange(false); }, [creating, target!==null, committing, accessEditing, securityOpen, onEditingChange]);

  const draft = parseDraft(value);
  if (!draft) return <div className="server-manager"><p role="alert">Le brouillon est invalide. Corrigez le document avancé ; rien ne sera enregistré automatiquement.</p><textarea aria-label="Réparer la configuration avancée" rows={20} style={{width:"100%"}} value={value} disabled={disabled} onChange={e=>onChange(e.target.value)}/></div>;
  const organizations = draft.organizations as Row[];
  const hubs = draft.hubs as Row[];
  const transports = draft.transports as Row[];
  const savedOrganizations = baseline && typeof baseline === "object" && Array.isArray((baseline as Draft).organizations) ? (baseline as Draft).organizations as unknown[] : [];
  const securityOrganizations = savedOrganizations.filter((org): org is { id: string; name: string } => !!org && typeof org === "object" && typeof (org as Row).id === "string" && typeof (org as Row).name === "string").map(org => ({ id: org.id, name: org.name }));
  const selected = hubs.find(hub => hub.id === selectedId);
  const detail = hubs.find(hub => hub.id === detailsId);
  const detailOrg = typeof detail?.organizationId === "string" ? detail.organizationId : "";

  function cancelCreation() {
    if ((hubId || organizationId || newOrganizationId || organizationName || layer) && !window.confirm("Abandonner le formulaire de création du hub ?")) return;
    setCreating(false); setError(""); setHubId(""); setOrganizationId(""); setNewOrganization(false); setNewOrganizationId(""); setOrganizationName(""); setLayer("");
  }
  async function createHub(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled) return;
    const id = hubId.trim();
    const orgId = (newOrganization ? newOrganizationId : organizationId).trim();
    const name = organizationName.trim();
    const validId = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
    if (!validId.test(id) || !validId.test(orgId)) { setError("Les identifiants doivent commencer par une lettre ou un chiffre et ne contenir que lettres, chiffres, points, tirets ou underscores (128 caractères maximum)."); return; }
    if (hubs.some(hub => hub.id === id)) { setError("Cet identifiant de hub existe déjà."); return; }
    if (newOrganization ? !name || organizations.some(org => org.id === orgId) : !organizations.some(org => org.id === orgId)) { setError(newOrganization ? "Indiquez un nom et un identifiant d’organisation encore inutilisé." : "Choisissez une organisation existante."); return; }
    if (layer !== "L2" && layer !== "L3") { setError("Choisissez une couche réseau."); return; }
    if(value!==JSON.stringify(editableConfiguration(baseline),null,2)&&!window.confirm("La création enregistrera également les autres modifications du brouillon. Continuer ?"))return;
    const next=JSON.stringify({ ...draft, organizations: newOrganization ? [...organizations, { id: orgId, name }] : organizations, hubs: [...hubs, { id, organizationId: orgId, layer }] }, null, 2);
    setCommitting(true);let saved=false;try{saved=await onCommit("Création du hub "+id,next);}finally{setCommitting(false);}
    if(!saved){setError("Le serveur a refusé la création. Vérifiez les champs ou rechargez la configuration après résolution du conflit.");return;}
    setSelectedId(id); setCreating(false); setError(""); setHubId(""); setOrganizationId(""); setNewOrganization(false); setNewOrganizationId(""); setOrganizationName(""); setLayer("");
  }
  function closeEditor() {
    if (committing) return;
    if (editorEditing && !window.confirm("Abandonner le formulaire ouvert ? Les modifications déjà appliquées au brouillon seront conservées.")) return;
    setTarget(null); setEditorEditing(false);
  }
  function openEditor(next: EditorTarget) { setPendingBeforeEditor(value!==JSON.stringify(editableConfiguration(baseline),null,2));setCommitReason("");setTarget(next); setEditorEditing(Boolean(next.focusId)); }
  async function commitEditor(){
    if(!target)return;
    if(pendingBeforeEditor&&!window.confirm("Le brouillon contenait déjà des modifications avant cette fenêtre. Elles seront toutes enregistrées, y compris celles des autres hubs. Continuer ?"))return;
    setCommitting(true);try{if(await onCommit(commitReason))setTarget(null);}finally{setCommitting(false);}
  }
  async function removeSelectedHub(){
    if(!selected||disabled||committing)return;
    const rules=Array.isArray(draft!.acl)?draft!.acl as Row[]:[];
    if(rules.some(rule=>rule.hubId===selected.id)){setError("Retirez ou réattribuez d’abord les règles d’accès de ce hub.");return;}
    if(!window.confirm("Supprimer ce hub et enregistrer le brouillon courant ? Aucun autre objet ne sera retiré automatiquement."))return;
    setCommitting(true);try{const next=JSON.stringify({...draft,hubs:hubs.filter(h=>h.id!==selected.id)},null,2);if(await onCommit("Suppression du hub "+text(selected.id),next)){setSelectedId(null);setDetailsId(null);}}finally{setCommitting(false);}
  }

  return <div className="server-manager">
    <div className="sm-heading"><div><h2>Gestion du serveur</h2><p>Créez un hub, puis sélectionnez-le pour gérer ses accès et ses paramètres.</p></div></div>
    {detail ? <section className="sm-section" aria-label="Gestion du hub">
      <div className="sm-section-heading"><div><button type="button" className="secondary" disabled={accessEditing} onClick={() => setDetailsId(null)}>← Liste des hubs</button><h3>Gérer le hub {text(detail.id)}</h3><p>Organisation : {text(detail.organizationId)} · Réseau : {detail.layer === "L2" ? "L2 — Ethernet" : detail.layer === "L3" ? "L3 — IP" : text(detail.layer)}</p></div></div>
      <div className="sm-tiles">
        <button type="button" disabled={disabled || accessEditing} onClick={() => openEditor({ section: "hubs", title: "Propriétés du hub", focusId: text(detail.id), scope: { hubId: text(detail.id) } })}><strong>Modifier le hub</strong><span>Organisation et type de réseau.</span></button>
        <button type="button" disabled={disabled || accessEditing} onClick={() => openEditor({ section: "acl", title: "Règles d’accès", scope: { hubId: text(detail.id), organizationId: detailOrg } })}><strong>Configurer les règles d’accès</strong><span>Définir le trafic autorisé ou refusé.</span></button>
        <button type="button" disabled={disabled || accessEditing} onClick={() => openEditor({ section: "addressPools", title: "Adresses IP et DNS", scope: { organizationId: detailOrg } })}><strong>Gérer les adresses IP et DNS</strong><span>Configurer les pools de l’organisation.</span></button>
      </div>
      <HubAccessManager key={`${detailOrg}:${text(detail.id)}`} organizationId={detailOrg} hubId={text(detail.id)} disabled={disabled||committing||value!==JSON.stringify(editableConfiguration(baseline),null,2)} token={token} onEditingChange={setAccessEditing}/>
      <details className="sm-other-functions"><summary>Compatibilité et autres fonctions</summary><p>La configuration du pont réseau et du NAT, ainsi que l’interopérabilité OpenVPN, SSTP et IPsec, ne sont pas disponibles dans cet éditeur.</p></details>
    </section> : <>
      <section className="sm-section" aria-label="Hubs configurés"><div className="sm-section-heading"><div><h3>Hubs virtuels</h3><p>Un hub regroupe les accès d’une organisation. Sélectionnez-le pour le gérer.</p></div><div className="sm-actions"><button type="button" className="primary" disabled={disabled || creating || committing} onClick={() => { setNewOrganization(organizations.length===0);setOrganizationId(organizations.length===1?String(organizations[0].id):"");setLayer("");setCreating(true); setError(""); }}>Créer un hub</button><button type="button" className="secondary" disabled={disabled || !selected || creating || committing} onClick={() => setDetailsId(selectedId)}>Gérer le hub sélectionné</button></div></div>
        {creating && <form className="sm-create" onSubmit={createHub}><fieldset disabled={disabled||committing}><legend>Créer un hub</legend><div className="sm-form-grid">
          <label>Nom du hub (identifiant)<input required maxLength={128} value={hubId} onChange={e => setHubId(e.target.value)} /></label>
          <label>Organisation<select value={newOrganization ? "new" : "existing"} onChange={e => setNewOrganization(e.target.value === "new")}><option value="existing">Choisir une organisation existante</option><option value="new">Créer une organisation</option></select></label>
          {newOrganization ? <><label>Identifiant de l’organisation<input required maxLength={128} value={newOrganizationId} onChange={e => setNewOrganizationId(e.target.value)} /></label><label>Nom de l’organisation<input required maxLength={256} value={organizationName} onChange={e => setOrganizationName(e.target.value)} /></label></> : <label>Organisation existante<select required value={organizationId} onChange={e => setOrganizationId(e.target.value)}><option value="">Choisir…</option>{organizations.map((org, index) => <option key={index} value={text(org.id)}>{text(org.name)} ({text(org.id)})</option>)}</select>{organizations.length === 0 && <small>Aucune organisation : choisissez sa création explicite.</small>}</label>}
          <label>Type de réseau<select required value={layer} onChange={e => setLayer(e.target.value)}><option value="">Choisir…</option><option value="L2">L2 — Ethernet</option><option value="L3">L3 — IP</option></select><small>L2 transporte des trames Ethernet ; L3 transporte des paquets IP.</small></label>
        </div>{error && <p role="alert">{error}</p>}<div className="sm-actions"><button type="submit" className="primary">Créer le hub</button><button type="button" className="secondary" onClick={cancelCreation}>Annuler</button></div></fieldset></form>}
        <div className="table-wrap"><table><thead><tr><th>Hub</th><th>Organisation</th><th>Couche</th><th>Sessions</th></tr></thead><tbody>{hubs.map((hub, index) => <tr key={index} className={selectedId === hub.id ? "sm-selected" : ""} onClick={() => setSelectedId(typeof hub.id === "string" ? hub.id : null)} onDoubleClick={() => { if (!creating && typeof hub.id === "string") { setSelectedId(hub.id); setDetailsId(hub.id); } }}><td><button type="button" className="sm-row-button" onClick={() => setSelectedId(typeof hub.id === "string" ? hub.id : null)}>{text(hub.id)}</button></td><td>{text(hub.organizationId)}</td><td>{text(hub.layer)}</td><td>Indisponible</td></tr>)}</tbody></table>{hubs.length === 0 && <p className="sm-empty">Aucun hub configuré dans le brouillon.</p>}</div>
        {!creating&&<div className="sm-settings"><button type="button" className="secondary" disabled={!selected||disabled||committing} onClick={()=>void removeSelectedHub()}>Supprimer le hub sélectionné</button>{error&&<p role="alert">{error}</p>}</div>}
      </section>
      <section className="sm-section"><div className="sm-section-heading"><div><h3>Points d’écoute configurés</h3><p>Ces valeurs décrivent la configuration ; l’état réseau effectif n’est pas disponible ici.</p></div><button type="button" className="secondary" disabled={disabled || creating || committing} onClick={() => openEditor(settings[0])}>Configurer</button></div><div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Module</th><th>Adresse</th><th>Port</th><th>Activation configurée</th></tr></thead><tbody>{transports.map((transport, index) => <tr key={index}><td>{text(transport.id)}</td><td>{text(transport.moduleId)}</td><td>{text(transport.address)}</td><td>{text(transport.port)}</td><td>{transport.enabled === true ? "Activée" : transport.enabled === false ? "Désactivée" : "Indisponible"}</td></tr>)}</tbody></table>{transports.length === 0 && <p className="sm-empty">Aucun transport configuré dans le brouillon.</p>}</div></section>
      <section className="sm-section"><div className="sm-section-heading"><div><h3>Paramètres du serveur</h3><p>Choisissez ce que vous souhaitez gérer.</p></div></div><div className="sm-settings"><button type="button" className="primary" disabled={disabled || creating || committing} onClick={() => setSecurityOpen(true)}>Consulter les certificats et la sécurité</button>{settings.map(setting => <button type="button" className="secondary" key={setting.section} disabled={disabled || creating || committing} onClick={() => openEditor(setting)}>{setting.title}</button>)}</div><details className="sm-advanced-settings"><summary>Paramètres avancés</summary><p>Les fournisseurs PKI sont une extension générique non raccordée au moteur ; leur déclaration ne configure pas une autorité de certification.</p><div className="sm-settings">{advancedSettings.map(setting => <button type="button" className="secondary" key={setting.section} disabled={disabled || creating || committing} onClick={() => openEditor({ ...setting, advanced: true })}>{setting.title}</button>)}<button type="button" className="secondary" disabled={disabled||creating||committing} onClick={()=>openEditor({section:"organizations",title:"Configuration avancée",advanced:true})}>Toute la configuration</button></div></details></section>
    </>}
    {securityOpen && <SecurityCenter organizations={securityOrganizations} token={token} onClose={() => setSecurityOpen(false)} />}
    {target && <div className="sm-overlay"><div className="sm-modal" role="dialog" aria-modal="true" aria-labelledby="sm-modal-title"><div className="sm-modal-heading"><div><h2 id="sm-modal-title">{target.title}</h2><p>Les modifications appliquées restent dans le brouillon jusqu’à l’enregistrement global.</p></div><button type="button" className="secondary" onClick={closeEditor}>Fermer</button></div><ConfigurationEditor key={`${target.section}:${target.focusId ?? ""}:${target.scope?.hubId ?? ""}:${target.scope?.organizationId ?? ""}`} value={value} onChange={onChange} baseline={baseline} disabled={disabled||committing} onEditingChange={reportEditorEditing} initialSection={target.section} focusId={target.focusId} scope={target.scope} compact={!target.advanced} /><div className="sm-save-footer"><label>Motif de la modification<input value={commitReason} disabled={disabled||committing} maxLength={1024} onChange={e=>setCommitReason(e.target.value)}/></label><button type="button" className="primary" disabled={disabled||committing||editorEditing||!commitReason.trim()} onClick={()=>void commitEditor()}>Enregistrer</button><span>{editorEditing?"Appliquez le formulaire au brouillon avant enregistrement.":"Enregistre le brouillon complet avec contrôle de révision."}</span></div></div></div>}
  </div>;
}
