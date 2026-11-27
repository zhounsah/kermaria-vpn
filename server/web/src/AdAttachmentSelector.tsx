import { useEffect, useRef, useState } from "react";
import { parseAdResults, type AdGroup, type AdUser } from "./adAttachmentSearch";
import { useLanguage } from "./i18n";

export default function AdAttachmentSelector({ organizationId, token, userSid, groupSid, onUserChange, onGroupChange, groupOnly, savedGroupName }: {
  organizationId: string; token: string; userSid?: string; groupSid: string;
  onUserChange?: (sid: string) => void; onGroupChange: (sid: string) => void; groupOnly?: boolean; savedGroupName?: string;
}) {
  const { t } = useLanguage();
  const [userQuery, setUserQuery] = useState(""), [groupQuery, setGroupQuery] = useState("");
  const [users, setUsers] = useState<AdUser[] | null>(null), [groups, setGroups] = useState<AdGroup[] | null>(null);
  const [userError, setUserError] = useState(""), [groupError, setGroupError] = useState("");
  const [userBusy, setUserBusy] = useState(false), [groupBusy, setGroupBusy] = useState(false);
  const userRequest = useRef<AbortController | null>(null), groupRequest = useRef<AbortController | null>(null);
  useEffect(() => () => { userRequest.current?.abort(); groupRequest.current?.abort(); }, [organizationId, token]);
  function clearUserSearch() { userRequest.current?.abort(); userRequest.current = null; setUserBusy(false); setUsers(null); setUserError(""); }
  function clearGroupSearch() { groupRequest.current?.abort(); groupRequest.current = null; setGroupBusy(false); setGroups(null); setGroupError(""); }
  async function search(kind: "users" | "groups") {
    const query = (kind === "users" ? userQuery : groupQuery).trim();
    if (query.length < 2 || query.length > 128) return;
    const request = new AbortController();
    const ref = kind === "users" ? userRequest : groupRequest;
    ref.current?.abort(); ref.current = request;
    if (kind === "users") { setUsers(null); setUserError(""); setUserBusy(true); }
    else { setGroups(null); setGroupError(""); setGroupBusy(true); }
    try {
      const response = await fetch(`/api/v1/directory-authentication/${encodeURIComponent(organizationId)}/${kind}?query=${encodeURIComponent(query)}`, {
        credentials: "same-origin", cache: "no-store", signal: request.signal, headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!response.ok) throw new Error("directory_unavailable");
      const value: unknown = await response.json();
      if (kind === "users") { const results = parseAdResults(value, organizationId, "users"); if (!request.signal.aborted) setUsers(results); }
      else { const results = parseAdResults(value, organizationId, "groups"); if (!request.signal.aborted) setGroups(results); }
    } catch {
      if (!request.signal.aborted) {
        if (kind === "users") setUserError(t("Recherche d’utilisateurs indisponible ou réponse invalide.", "User search unavailable or response invalid."));
        else setGroupError(t("Recherche de groupes indisponible ou réponse invalide.", "Group search unavailable or response invalid."));
      }
    } finally {
      if (ref.current === request) { ref.current = null; if (kind === "users") setUserBusy(false); else setGroupBusy(false); }
    }
  }
  const selectedUser = users?.find(user => user.subjectId === userSid && user.enabled);
  const selectedGroup = groups?.find(group => group.groupSid === groupSid);
  return <>
    {!groupOnly && <>
    <label>{t("Rechercher un utilisateur AD par nom", "Search AD users by name")}<input value={userQuery} maxLength={128} onChange={event => { clearUserSearch(); setUserQuery(event.target.value); }}/></label>
    <button type="button" disabled={userBusy || userQuery.trim().length < 2} onClick={() => void search("users")}>{t("Rechercher un utilisateur", "Search users")}</button>
    {userError && <p role="alert">{userError}</p>}{users && users.length === 0 && <p>{t("Aucun utilisateur trouvé.", "No users found.")}</p>}
    <label>{t("Utilisateur AD", "AD user")}<select value={userSid} onChange={event => { if (users?.some(user => user.enabled && user.subjectId === event.target.value)) onUserChange?.(event.target.value); }}>
      <option value="">{t("Choisir un utilisateur", "Choose a user")}</option>
      {userSid && !selectedUser && <option value={userSid}>{t("Utilisateur AD enregistré", "Saved AD user")}</option>}
      {users?.map(user => <option key={user.subjectId} value={user.subjectId} disabled={!user.enabled}>{user.displayName || user.principal} · {user.principal}{user.enabled ? "" : t(" (désactivé)", " (disabled)")}</option>)}
    </select></label>
    </>}
    <label>{t("Rechercher un groupe de sécurité AD par nom", "Search AD security groups by name")}<input value={groupQuery} maxLength={128} onChange={event => { clearGroupSearch(); setGroupQuery(event.target.value); }}/></label>
    <button type="button" disabled={groupBusy || groupQuery.trim().length < 2} onClick={() => void search("groups")}>{t("Rechercher un groupe", "Search groups")}</button>
    {groupError && <p role="alert">{groupError}</p>}{groups && groups.length === 0 && <p>{t("Aucun groupe trouvé.", "No groups found.")}</p>}
    <label>{t("Groupe de sécurité AD", "AD security group")}<select value={groupSid} onChange={event => { if (!event.target.value || groups?.some(group => group.groupSid === event.target.value)) onGroupChange(event.target.value); }}>
      <option value="">{groupOnly ? t("Choisir un groupe", "Choose a group") : t("Aucun groupe requis", "No group required")}</option>
      {groupSid && !selectedGroup && <option value={groupSid}>{savedGroupName ?? t("Groupe AD enregistré", "Saved AD group")}</option>}
      {groups?.map(group => <option key={group.groupSid} value={group.groupSid}>{group.displayName}</option>)}
    </select></label>
    <p>{groupOnly ? t("Le serveur prépare les accès Ethernet des membres actifs du groupe.", "The server prepares Ethernet access for the group’s enabled members.") :
      t("Le serveur vérifie que le compte est actif. Si un groupe est choisi, il vérifie également l’appartenance à ce groupe.", "The server checks that the account is active. When a group is selected, the server also verifies membership.")}</p>
  </>;
}
