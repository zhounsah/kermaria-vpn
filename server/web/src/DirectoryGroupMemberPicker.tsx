import { useEffect, useState, type FormEvent } from "react";
import { readDirectoryGroupMembers, type DirectoryGroupMember } from "./adAttachmentSearch";
import { isObject } from "./localHubAccountApi";
import { attachmentPath } from "./managedAttachments";
import { useLanguage } from "./i18n";

export default function DirectoryGroupMemberPicker({ organizationId, hubId, groupSid, groupName, revision, token, disabled, onSelect, onClose }: {
  organizationId: string; hubId: string; groupSid: string; groupName: string; revision: string; token: string; disabled: boolean;
  onSelect: (member: DirectoryGroupMember) => void; onClose: () => void;
}) {
  const { t } = useLanguage();
  const [members, setMembers] = useState<DirectoryGroupMember[] | null>(null);
  const [selectedId, setSelectedId] = useState("");
  const [error, setError] = useState("");
  const selected = members?.find(member => member.subjectId === selectedId);

  useEffect(() => {
    const controller = new AbortController();
    setMembers(null); setSelectedId(""); setError("");
    const path = `${attachmentPath(organizationId, hubId)}/directory-groups/${encodeURIComponent(groupSid)}/members?revision=${encodeURIComponent(revision)}`;
    void fetch(path, { credentials: "same-origin", cache: "no-store", signal: AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]),
      headers: token ? { Authorization: `Bearer ${token}` } : {} }).then(async response => {
      const value: unknown = await response.json();
      if (!response.ok) throw new Error(isObject(value) && typeof value.error === "string" ? value.error : "directory_unavailable");
      const rows = readDirectoryGroupMembers(value, { organizationId, hubId, groupSid, revision });
      if (!controller.signal.aborted) setMembers(rows);
    }).catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      const changed = failure instanceof Error && failure.message === "managed_attachments_changed";
      setError(changed ? t("Les liaisons ont changé. Rechargez le hub avant de choisir un membre.", "The attachments changed. Reload the hub before selecting a member.") :
        t("Impossible de vérifier les membres du groupe dans Active Directory.", "Could not verify the group’s members in Active Directory."));
    });
    return () => controller.abort();
  }, [organizationId, hubId, groupSid, revision, token, t]);

  function choose(event: FormEvent) {
    event.preventDefault();
    if (!disabled && selected) onSelect(selected);
  }

  return <div className="ham-overlay"><div role="dialog" aria-modal="true" aria-labelledby="ham-directory-member-title" className="ham-dialog">
    <h3 id="ham-directory-member-title">{t("Choisir un membre", "Choose a member")} · {groupName}</h3>
    {error && <p role="alert">{error}</p>}
    {!members && !error && <p role="status">{t("Vérification de l’appartenance au groupe…", "Checking group membership…")}</p>}
    {members?.length === 0 && <p>{t("Aucun membre actif parmi les liaisons enregistrées.", "No enabled members among the saved attachments.")}</p>}
    {!!members?.length && <form onSubmit={choose}>
      <label>{t("Membre Active Directory", "Active Directory member")}<select value={selectedId} disabled={disabled} autoFocus onChange={event => setSelectedId(event.target.value)}>
        <option value="">{t("Sélectionner un membre", "Select a member")}</option>
        {members.map(member => <option key={member.subjectId} value={member.subjectId}>
          {member.displayName === member.principal ? member.principal : `${member.displayName} · ${member.principal}`}
        </option>)}
      </select></label>
      <button type="submit" className="primary" disabled={disabled || !selected}>{t("Configurer le profil du membre", "Configure member profile")}</button>
    </form>}
    <button type="button" className="secondary" onClick={onClose}>{t("Fermer", "Close")}</button>
  </div></div>;
}
