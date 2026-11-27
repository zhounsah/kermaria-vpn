import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { createConfigurationId } from "./configurationIds";
import { translate, useLanguage } from "./i18n";
import { isObject, localHubAccountsPath, readLocalHubAccounts, validApplication, validLocalHubSnapshot,
  type LocalAccount, type LocalGroup, type LocalHubScope, type LocalHubSnapshot, type LocalMode } from "./localHubAccountApi";
import { localRightsPreview } from "./LocalRightsPublicationReview";
import { applyPublishedPolicy, confirmReviewedLocalRights, readTransitionRecovery } from "./policyTransition";

type Props = {
  organizationId: string;
  hubId: string;
  disabled: boolean;
  token: string;
  onEditingChange: (editing: boolean) => void;
  onSaved?: () => void;
  onReviewPolicy?: (scope: LocalHubScope) => void;
};

type Editor = { group: LocalGroup; existing: boolean };
type GroupDelta = { subjectId: string; previousModes: LocalMode[]; nextModes: LocalMode[] };
type GroupObservation = { revision: string; subjects: string[] };
const allowedModes = (account?: LocalAccount) => account?.enabled
  ? account.effective.filter(mode => mode.allowed).map(mode => mode.mode) : [];
const sameModes = (left: LocalMode[], right: LocalMode[]) => left.length === right.length && left.every(mode => right.includes(mode));

export default function LocalHubAccounts({ organizationId, hubId, disabled, token, onEditingChange, onSaved, onReviewPolicy }: Props) {
  const { t } = useLanguage();
  const [snapshot, setSnapshot] = useState<LocalHubSnapshot | null>(null);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [observation, setObservation] = useState<GroupObservation | null>(null);
  const path = localHubAccountsPath(organizationId, hubId);
  const authorization = token ? { Authorization: `Bearer ${token}` } : undefined;

  useEffect(() => {
    onEditingChange(editor !== null || busy);
    return () => onEditingChange(false);
  }, [busy, editor !== null, onEditingChange]);

  useEffect(() => {
    const controller = new AbortController();
    setSnapshot(null);
    setUncertain(false);
    setError("");
    setObservation(null);
    void readLocalHubAccounts(path, token, controller.signal).then(value => {
      if (!controller.signal.aborted) setSnapshot(value);
    }).catch(() => {
      if (!controller.signal.aborted) setError(translate("Groupes locaux indisponibles. Actualisez pour réessayer.", "Local groups are unavailable. Refresh to try again."));
    });
    return () => controller.abort();
  }, [path, token, refresh]);

  useEffect(() => {
    if (!observation) return;
    const controller = new AbortController();
    let checking = false;
    async function observe() {
      if (checking || document.hidden || !observation) return;
      checking = true;
      try {
        const response = await fetch(`${path}/application`, { credentials: "same-origin", cache: "no-store",
          headers: token ? { Authorization: `Bearer ${token}` } : undefined,
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]) });
        if (!response.ok) return;
        const result: unknown = await response.json();
        if (controller.signal.aborted || !validApplication(result) || result.desiredRevision !== observation.revision ||
          result.policyRevision === null || result.differences.some(change => observation.subjects.includes(change.subjectId))) return;
        setNotice(translate("Le moteur confirme les droits du groupe.", "The engine confirms the group permissions."));
        setError("");
        setObservation(null);
      } catch { /* An unavailable engine leaves the application unconfirmed. */ }
      finally { checking = false; }
    }
    void observe();
    const timer = window.setInterval(() => void observe(), 5000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [observation, path, token]);

  const editingDisabled = disabled || busy || uncertain || !snapshot;
  function begin(group?: LocalGroup) {
    if (editingDisabled || !snapshot) return;
    setError(""); setNotice("");
    try {
      setEditor(group ? { group, existing: true } : {
        existing: false,
        group: { id: createConfigurationId("group", snapshot.groups), name: "", allowModes: [], denyModes: [] },
      });
    } catch {
      setError(t("Impossible de préparer le groupe. Rechargez la console.", "Could not prepare the group. Reload the console."));
    }
  }

  function setMode(mode: LocalMode, permission: string) {
    if (!editor) return;
    const group = editor.group;
    setEditor({ ...editor, group: { ...group,
      allowModes: [...group.allowModes.filter(value => value !== mode), ...(permission === "allow" ? [mode] : [])],
      denyModes: [...group.denyModes.filter(value => value !== mode), ...(permission === "deny" ? [mode] : [])],
    } });
  }

  async function applyGroup(saved: LocalHubSnapshot, group: LocalGroup, changes: GroupDelta[]) {
    if (changes.length === 0) return;
    const choice = { groupId: group.id, accounts: changes };
    const subjects = changes.map(change => change.subjectId);
    const post = async (action: string, body: unknown) => {
      const response = await fetch(`/api/v1/policy-authoring/${action}`, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...authorization }, body: JSON.stringify(body) });
      const result: unknown = await response.json();
      if (!response.ok) throw new Error(isObject(result) && typeof result.error === "string" ? result.error : "group_rights_unavailable");
      return result;
    };
    setNotice(t("Préparation des droits du groupe…", "Preparing group permissions…"));
    try {
      if ((await readTransitionRecovery(token)).manualReviewRequired) throw new Error("engine_recovery_pending");
      const result = await post("local-rights/prepare-current", { organizationId, hubId, accountRevision: saved.revision, group: choice });
      if (!isObject(result) || typeof result.baseRevision !== "number" || !Number.isSafeInteger(result.baseRevision))
        throw new Error("invalid_group_rights_review");
      const preview = localRightsPreview(result, hubId, saved.revision, result.baseRevision);
      if (preview.bridgeChanged || preview.renewalReviewedHubs || preview.managedChanges?.ipAclChanged ||
        preview.blockers.length !== 0 || !preview.changes.every(change => {
          const expected = changes.find(item => item.subjectId === change.subjectId);
          return !!expected && sameModes(change.previousModes, expected.previousModes) && sameModes(change.nextModes, expected.nextModes);
        })) throw new Error("invalid_group_rights_review");
      if (!preview.review) {
        setNotice(t("Vérification des droits du groupe…", "Checking group permissions…"));
        setObservation({ revision: saved.revision, subjects });
        return;
      }
      const review = preview.review;
      if (!review.authorityId || !review.trustSha256 || preview.changes.length === 0) throw new Error("invalid_group_rights_review");
      const physical = preview.physicalBridgeVlans ?? [];
      const impact = t(`Appliquer les droits effectifs enregistrés pour ${preview.changes.length} membre(s) du groupe « ${group.name} » ? Le service peut redémarrer et interrompre les sessions actives.`,
        `Apply the saved effective permissions for ${preview.changes.length} member(s) of “${group.name}”? The service may restart and interrupt active sessions.`);
      const bridge = physical.length > 0
        ? " " + t(`Certains comptes rejoindront les réseaux physiques des VLAN ${physical.join(", ")}.`,
          `Some accounts will join the physical networks on VLANs ${physical.join(", ")}.`) : "";
      if (!window.confirm(impact + bridge)) {
        setNotice(t("Les droits du groupe restent à appliquer.", "Group permissions are still pending."));
        return;
      }
      setObservation({ revision: saved.revision, subjects });
      const queued = await confirmReviewedLocalRights(review.confirmationSha256, review.policySha256, post, true, false, physical.length > 0);
      if (!queued) await applyPublishedPolicy({ organizationId, authorityId: review.authorityId, revision: review.revision,
        policySha256: review.policySha256, trustSha256: review.trustSha256 }, token, "Application des droits d’un groupe local", post, false, true);
      setNotice(t("Vérification des droits du groupe…", "Checking group permissions…"));
      setObservation({ revision: saved.revision, subjects });
    } catch (failure) {
      const code = failure instanceof Error ? failure.message : "";
      setNotice(t("Les droits du groupe restent à appliquer.", "Group permissions are still pending."));
      setError(code === "local_group_network_required" || code === "local_network_signed_segment_unavailable" ?
        t("Vérifiez le VLAN ou la liaison réseau des comptes concernés, puis appliquez à nouveau les droits.",
          "Check the VLAN or network attachment for the affected accounts, then retry applying permissions.") :
        code === "local_group_contains_attachment_change" ?
          t("Une liaison réseau a aussi changé. Appliquez ce changement dans les réglages du réseau avant de reprendre le groupe.",
            "A network attachment also changed. Apply it in the network settings before retrying the group.") :
        t("L’application des droits du groupe reste à confirmer. Vérifiez le moteur et les diagnostics.",
          "Group permission application is unconfirmed. Check the engine and Diagnostics."));
    }
  }

  async function save(groups: LocalGroup[], changedGroup?: LocalGroup) {
    if (editingDisabled || !snapshot) return;
    setBusy(true); setError(""); setNotice(""); setObservation(null);
    const accounts = snapshot.accounts.map(({ username, enabled, groupIds, allowModes, denyModes }) =>
      ({ username, enabled, groupIds, allowModes, denyModes }));
    try {
      const response = await fetch(path, {
        method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", "If-Match": snapshot.revision,
          ...authorization,
          ...auditHeaders("Modification des groupes locaux du hub") },
        body: JSON.stringify({ groups, accounts }),
      });
      if (response.status === 409 || response.status === 412) {
        setUncertain(true);
        setError(t("La configuration a changé. Actualisez les groupes avant de réessayer.", "The configuration changed. Refresh groups before retrying."));
        return;
      }
      if (response.status >= 500) throw new Error("group_write_unconfirmed");
      if (!response.ok) {
        setError(t("Le serveur a refusé la modification. Vérifiez le nom et les droits du groupe.", "The server rejected the change. Check the group name and permissions."));
        return;
      }
      const data: unknown = await response.json();
      if (!validLocalHubSnapshot(data)) throw new Error("group_write_unconfirmed");
      setSnapshot(data); setEditor(null); onSaved?.();
      setNotice(t("Groupe enregistré.", "Group saved."));
      if (changedGroup) {
        const changes = data.accounts.filter(account => account.groupIds.includes(changedGroup.id)).flatMap(account => {
          const previousModes = allowedModes(snapshot.accounts.find(item => item.subjectId === account.subjectId));
          const nextModes = allowedModes(account);
          return sameModes(previousModes, nextModes) ? [] : [{ subjectId: account.subjectId, previousModes, nextModes }];
        });
        await applyGroup(data, changedGroup, changes);
      }
    } catch {
      setUncertain(true);
      setError(t("Résultat non confirmé. Actualisez les groupes avant de réessayer.", "The result is unconfirmed. Refresh groups before retrying."));
    } finally { setBusy(false); }
  }

  async function retryGroup(group: LocalGroup) {
    if (!snapshot || editingDisabled || editor) return;
    setNotice(""); setError(""); setObservation(null); setBusy(true);
    try {
      const response = await fetch(`${path}/application`, { credentials: "same-origin", cache: "no-store", headers: authorization,
        signal: AbortSignal.timeout(8000) });
      if (!response.ok) throw new Error();
      const result: unknown = await response.json();
      if (!validApplication(result) || result.desiredRevision !== snapshot.revision || result.policyRevision === null) throw new Error();
      const changes = snapshot.accounts.filter(account => account.enabled && account.groupIds.includes(group.id)).flatMap(account => {
        const delta = result.differences.filter(change => change.subjectId === account.subjectId);
        const nextModes = allowedModes(account);
        const previousModes = nextModes.filter(mode => !delta.some(change => change.change === "add" && change.mode === mode))
          .concat(delta.filter(change => change.change === "remove").map(change => change.mode));
        return sameModes(previousModes, nextModes) ? [] : [{ subjectId: account.subjectId, previousModes, nextModes }];
      });
      if (changes.length === 0) setNotice(t("Le moteur confirme les droits du groupe.", "The engine confirms the group permissions."));
      else await applyGroup(snapshot, group, changes);
    } catch { setError(t("Les droits du moteur sont indisponibles. Vérifiez le démarrage du moteur, puis réessayez.",
      "Engine permissions are unavailable. Check that the engine is running and retry.")); }
    finally { setBusy(false); }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!snapshot || !editor) return;
    const name = editor.group.name.trim();
    if (!name) { setError(t("Saisissez le nom du groupe.", "Enter a group name.")); return; }
    const group = { ...editor.group, name };
    void save(editor.existing ? snapshot.groups.map(item => item.id === group.id ? group : item) : [...snapshot.groups, group], group);
  }

  function remove(group: LocalGroup) {
    if (!snapshot || editingDisabled || snapshot.accounts.some(account => account.groupIds.includes(group.id))) return;
    if (window.confirm(t(`Supprimer le groupe « ${group.name} » ?`, `Delete the group “${group.name}”?`)))
      void save(snapshot.groups.filter(item => item.id !== group.id));
  }

  return <section className="ham" aria-label={t("Groupes locaux", "Local groups")}>
    <h3>{t("Groupes locaux", "Local groups")}</h3>
    <div className="ham-actions">
      <button type="button" className="primary" disabled={editingDisabled || !!editor} onClick={() => begin()}>{t("Créer un groupe local", "Create local group")}</button>
      <button type="button" className="secondary" disabled={busy || (!!editor && !uncertain)} onClick={() => {
        setNotice(""); setRefresh(value => value + 1);
      }}>{t("Actualiser les groupes", "Refresh groups")}</button>
    </div>
    {notice && <p role="status">{notice}</p>}
    {error && !editor && <p role="alert">{error}</p>}
    {snapshot?.groups.length === 0 && <p>{t("Aucun groupe local dans ce hub.", "No local groups in this hub.")}</p>}
    {!!snapshot?.groups.length && <div className="table-wrap"><table><thead><tr><th>{t("Nom", "Name")}</th><th>{t("Membres", "Members")}</th><th>{t("Actions", "Actions")}</th></tr></thead>
      <tbody>{snapshot.groups.map(group => {
        const members = snapshot.accounts.filter(account => account.groupIds.includes(group.id)).length;
        return <tr key={group.id}><td>{group.name}</td><td>{members}</td><td className="ham-actions">
          <button type="button" className="secondary" disabled={editingDisabled || !!editor} onClick={() => begin(group)}>{t("Modifier", "Edit")}</button>
          {members > 0 && <button type="button" className="secondary" disabled={editingDisabled || !!editor}
            onClick={() => void retryGroup(group)}>{t("Appliquer les droits", "Apply permissions")}</button>}
          <button type="button" className="secondary" disabled={editingDisabled || !!editor || members > 0} onClick={() => remove(group)}>{t("Supprimer", "Delete")}</button>
        </td></tr>;
      })}</tbody>
    </table></div>}
    {editor && <div className="ham-overlay"><div className="ham-dialog" role="dialog" aria-modal="true" aria-labelledby="local-group-title">
      <h3 id="local-group-title">{editor.existing ? t("Modifier le groupe local", "Edit local group") : t("Créer un groupe local", "Create local group")}</h3>
      <form onSubmit={submit}><fieldset disabled={editingDisabled}>
        <label>{t("Nom", "Name")}<input autoFocus required maxLength={128} value={editor.group.name} onChange={event => setEditor({ ...editor, group: { ...editor.group, name: event.target.value } })}/></label>
        {(["l2", "l3"] as const).map(mode => <label key={mode}>{mode === "l2" ? t("Accès Ethernet (L2)", "Ethernet access (L2)") : t("Accès routé (L3)", "Routed access (L3)")}
          <select value={editor.group.allowModes.includes(mode) ? "allow" : editor.group.denyModes.includes(mode) ? "deny" : ""} onChange={event => setMode(mode, event.target.value)}>
            <option value="">{t("Aucune règle de groupe", "No group rule")}</option><option value="allow">{t("Autoriser", "Allow")}</option><option value="deny">{t("Refuser", "Deny")}</option>
          </select>
        </label>)}
        <button type="submit" className="primary">{t("Enregistrer", "Save")}</button>
      </fieldset></form>
      {error && <p role="alert">{error}</p>}
      {uncertain && <button type="button" className="secondary" onClick={() => { setEditor(null); setRefresh(value => value + 1); }}>{t("Fermer et actualiser", "Close and refresh")}</button>}
      <button type="button" className="secondary" disabled={busy} onClick={() => { setEditor(null); setError(""); }}>{t("Annuler", "Cancel")}</button>
    </div></div>}
    {snapshot && onReviewPolicy && <details><summary>{t("Diagnostics des droits locaux", "Local permissions diagnostics")}</summary>
      <button type="button" className="secondary" disabled={editingDisabled || !!editor}
        onClick={() => onReviewPolicy({ organizationId, hubId, revision: snapshot.revision })}>{t("Examiner les droits du moteur", "Review engine permissions")}</button>
    </details>}
  </section>;
}
