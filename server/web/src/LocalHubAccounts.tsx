import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { createConfigurationId } from "./configurationIds";
import { translate, useLanguage } from "./i18n";
import { localHubAccountsPath, readLocalHubAccounts, validLocalHubSnapshot,
  type LocalGroup, type LocalHubScope, type LocalHubSnapshot, type LocalMode } from "./localHubAccountApi";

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

export default function LocalHubAccounts({ organizationId, hubId, disabled, token, onEditingChange, onSaved, onReviewPolicy }: Props) {
  const { t } = useLanguage();
  const [snapshot, setSnapshot] = useState<LocalHubSnapshot | null>(null);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const path = localHubAccountsPath(organizationId, hubId);

  useEffect(() => {
    onEditingChange(editor !== null || busy);
    return () => onEditingChange(false);
  }, [busy, editor !== null, onEditingChange]);

  useEffect(() => {
    const controller = new AbortController();
    setSnapshot(null);
    setUncertain(false);
    setError("");
    void readLocalHubAccounts(path, token, controller.signal).then(value => {
      if (!controller.signal.aborted) setSnapshot(value);
    }).catch(() => {
      if (!controller.signal.aborted) setError(translate("Groupes locaux indisponibles. Actualisez pour réessayer.", "Local groups are unavailable. Refresh to try again."));
    });
    return () => controller.abort();
  }, [path, token, refresh]);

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

  async function save(groups: LocalGroup[]) {
    if (editingDisabled || !snapshot) return;
    setBusy(true); setError(""); setNotice("");
    const accounts = snapshot.accounts.map(({ username, enabled, groupIds, allowModes, denyModes }) =>
      ({ username, enabled, groupIds, allowModes, denyModes }));
    try {
      const response = await fetch(path, {
        method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", "If-Match": snapshot.revision,
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
      setNotice(t("Groupes enregistrés. L’état d’application des droits reste à vérifier.", "Groups saved. Verify the permission application status."));
    } catch {
      setUncertain(true);
      setError(t("Résultat non confirmé. Actualisez les groupes avant de réessayer.", "The result is unconfirmed. Refresh groups before retrying."));
    } finally { setBusy(false); }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!snapshot || !editor) return;
    const name = editor.group.name.trim();
    if (!name) { setError(t("Saisissez le nom du groupe.", "Enter a group name.")); return; }
    const group = { ...editor.group, name };
    void save(editor.existing ? snapshot.groups.map(item => item.id === group.id ? group : item) : [...snapshot.groups, group]);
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
