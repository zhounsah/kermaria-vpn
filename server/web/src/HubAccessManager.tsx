import { useLanguage, translate } from "./i18n";
import { auditHeaders } from "./auditReason";
import { lazy, Suspense, useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import EngineConnectionWizard from "./EngineConnectionWizard";
import LocalPasswordEditor, { type LocalPasswordChange } from "./LocalPasswordEditor";
import { certificateFingerprint } from "./authorityPolicy";
import { localRightsPreview } from "./LocalRightsPublicationReview";
import { applyPublishedPolicy, readTransitionRecovery } from "./policyTransition";
import "./HubAccessManager.css";
import { localHubAccountsPath, localNetworkPath, readLocalHubAccounts, readLocalNetwork, validLocalHubSnapshot,
  type LocalAccount, type LocalHubScope, type LocalHubSnapshot, type LocalNetworkSelection } from "./localHubAccountApi";

const LocalHubAccounts = lazy(() => import("./LocalHubAccounts"));

type Props = { organizationId: string; hubId: string; disabled: boolean; token?: string; onEditingChange?: (editing: boolean) => void;
  onReviewPolicy?: (scope: LocalHubScope) => void; onUsersChanged?: () => void; onCreateAdAttachment?: () => void };
type Group = { id: string; organizationId: string; hubId: string; name: string; enabled: boolean; [key: string]: unknown };
type User = { id: string; organizationId: string; hubId: string; displayName: string; certificateSha256: string; certificateDerBase64?: string; groupIds: string[]; enabled: boolean; [key: string]: unknown };
type AuthType = "password" | "certificate" | "ad";
type Directory = { schemaVersion: 1; revision: number; groups: Group[]; users: User[]; [key: string]: unknown };
type Session = { portId: number; generation: string; certificateThumbprint?: string; certificateSha256?: string; state?: string; directory_subject_id?: string | null; identity_type?: string; layer?: string | null; [key: string]: unknown };
type SessionList = { available: true; revision: string; sessions: Session[] };
type Editor = { kind: "user"; originalId: string | null; originalFingerprint: string | null; value: User } | { kind: "group"; originalId: string | null; originalFingerprint: string | null; value: Group };
const idPattern = /^[A-Za-z0-9_-]{1,64}$/;
const hashPattern = /^[a-fA-F0-9]{64}$/;
function rowFingerprint(kind: "user" | "group", row: User | Group): string {
  if (kind === "user") {
    const user = row as User;
    return JSON.stringify([user.id, user.organizationId, user.hubId, user.displayName, user.certificateSha256, user.groupIds, user.enabled]);
  }
  const group = row as Group;
  return JSON.stringify([group.id, group.organizationId, group.hubId, group.name, group.enabled]);
}
const isObject = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === "object" && !Array.isArray(x);
const validDirectory = (x: unknown): x is Directory => {
  if (!isObject(x) || x.schemaVersion !== 1 || !Number.isSafeInteger(x.revision) || (x.revision as number) < 0 || !Array.isArray(x.users) || !Array.isArray(x.groups)) return false;
  const common = (v: unknown): v is Record<string, unknown> => isObject(v) && typeof v.id === "string" && typeof v.organizationId === "string" && typeof v.hubId === "string" && typeof v.enabled === "boolean";
  return x.groups.every((v: unknown) => common(v) && typeof v.name === "string") && x.users.every((v: unknown) => common(v) && typeof v.displayName === "string" && typeof v.certificateSha256 === "string" && Array.isArray(v.groupIds) && v.groupIds.every((id: unknown) => typeof id === "string"));
};
class ApiError extends Error { constructor(public status: number, message: string) { super(message); } }
function message(error: unknown): string {
  if (error instanceof ApiError && error.status === 401) return translate("Connexion administrateur requise. Reconnectez-vous.", "Administrator sign-in required. Please sign in again.");
  if (error instanceof ApiError && error.status === 409) return translate("La révision ou la session a changé. Rechargez les données avant de réessayer ; votre saisie est conservée.", "The revision or session changed. Reload before retrying; your input is preserved.");
  if (error instanceof ApiError && error.status === 403) return translate("Accès refusé pour ce compte administrateur.", "Access denied for this administrator account.");
  return error instanceof Error ? error.message : translate("Service indisponible.", "Service unavailable.");
}
async function request(path: string, token: string, init: RequestInit = {}): Promise<unknown> {
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers, credentials: "same-origin", cache: "no-store" });
  let data: unknown;
  try { data = await response.json(); } catch { data = null; }
  if (!response.ok) {
    if (response.status === 503 && isObject(data) && data.available === false) throw new ApiError(503, data.reason === "unconfigured" ? translate("Moteur non configuré : les sessions sont indisponibles.", "Engine not configured: sessions unavailable.") : data.reason === "unreachable" || data.reason === "unreachable_or_invalid_engine_response" ? translate("Moteur inaccessible ou réponse invalide : les sessions sont indisponibles.", "Engine unreachable or invalid response: sessions unavailable.") : translate("Service indisponible.", "Service unavailable."));
    throw new ApiError(response.status, `${translate("Service indisponible ou requête refusée", "Service unavailable or request denied")} (HTTP ${response.status}).`);
  }
  return data;
}

export default function HubAccessManager({ organizationId, hubId, disabled, token = "", onEditingChange, onReviewPolicy,
  onUsersChanged, onCreateAdAttachment }: Props) {
  const { t } = useLanguage();
  const [tab, setTab] = useState<"users" | "groups" | "sessions" | "local">("users");
  const [directory, setDirectory] = useState<Directory | null>(null);
  const [directoryError, setDirectoryError] = useState("");
  const [editor, setEditor] = useState<Editor | null>(null);
  const [authType, setAuthType] = useState<AuthType | null>(null);
  const [localEdit, setLocalEdit] = useState<LocalAccount | null>(null);
  const [localAccounts, setLocalAccounts] = useState<LocalHubSnapshot | null>(null);
  const [passwordNetwork, setPasswordNetwork] = useState<LocalNetworkSelection | null>(null);
  const [localError, setLocalError] = useState("");
  const [editError, setEditError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sessions, setSessions] = useState<SessionList | null>(null);
  const [sessionError, setSessionError] = useState("");
  const [notice, setNotice] = useState("");
  const [selected, setSelected] = useState<Session | null>(null);
  const disconnectReason = "Déconnexion administrative de session depuis la console";
  const attempt = useRef<{ signature: string; key: string } | null>(null);
  const [engineOpen, setEngineOpen] = useState(false);
  const [localEditing, setLocalEditing] = useState(false);
  const editing = editor !== null || authType !== null || localEdit !== null;
  useEffect(() => { onEditingChange?.(editing || busy || engineOpen || localEditing); return () => onEditingChange?.(false); }, [editing, busy, engineOpen, localEditing, onEditingChange]);
  const scope = `${organizationId}\u0000${hubId}`;
  const currentScope = useRef(scope); currentScope.current = scope;
  const sessionPath = `/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/sessions`;
  const localPath = localHubAccountsPath(organizationId, hubId);
  const inScope = (item: { organizationId: string; hubId: string }) => item.organizationId === organizationId && item.hubId === hubId;
  const users = directory?.users.filter(inScope) ?? [];
  const groups = directory?.groups.filter(inScope) ?? [];

  const loadDirectory = useCallback(async () => {
    try {
      const data = await request("/api/v1/identities", token);
      if (!validDirectory(data)) throw new Error(translate("Annuaire indisponible : réponse invalide ou contrat incompatible.", "Directory unavailable: invalid response or incompatible contract."));
      if (currentScope.current !== scope) return;
      setDirectory(data); setDirectoryError("");
    } catch (e) { if (currentScope.current === scope) { setDirectory(null); setDirectoryError(message(e)); } }
  }, [scope, token]);
  const loadLocalAccounts = useCallback(async () => {
    try {
      const data = await readLocalHubAccounts(localPath, token);
      if (currentScope.current === scope) { setLocalAccounts(data); setLocalError(""); }
    } catch (error) {
      if (currentScope.current === scope) { setLocalAccounts(null); setLocalError(message(error)); }
    }
  }, [localPath, scope, token]);
  const loadSessions = useCallback(async (): Promise<boolean> => {
    try {
      const data = await request(sessionPath, token);
      if (!isObject(data) || data.available !== true || typeof data.revision !== "string" || !Array.isArray(data.sessions) || !data.sessions.every((s: unknown) => isObject(s) && Number.isSafeInteger(s.portId) && typeof s.generation === "string" && s.generation.length > 0)) throw new Error(translate("Sessions indisponibles : réponse invalide ou contrat incompatible.", "Sessions unavailable: invalid response or incompatible contract."));
      if (currentScope.current !== scope) return false;
      const snapshot = data as SessionList;
      setSessions(snapshot);
      setSelected(previous => previous ? snapshot.sessions.find(session => session.portId === previous.portId && session.generation === previous.generation) ?? null : null);
      setSessionError(""); return true;
    } catch (e) { if (currentScope.current === scope) { setSessions(null); setSessionError(message(e)); } return false; }
  }, [scope, sessionPath, token]);
  useEffect(() => { setDirectory(null); setSessions(null); setSelected(null); setEditor(null); setNotice(""); setEngineOpen(false); void loadDirectory(); }, [loadDirectory]);
  useEffect(() => { setLocalAccounts(null); setAuthType(null); setLocalEdit(null); void loadLocalAccounts(); }, [loadLocalAccounts]);
  useEffect(() => { if (tab === "sessions") void loadSessions(); }, [tab, loadSessions]);
  function openEditor(kind: "user" | "group", row?: User | Group) {
    setEditError("");
    const originalFingerprint = row ? rowFingerprint(kind, row) : null;
    if (kind === "user") setEditor({ kind, originalId: row?.id ?? null, originalFingerprint, value: row ? { ...(row as User), groupIds: [...(row as User).groupIds] } : { id: `user_${crypto.randomUUID()}`, organizationId, hubId, displayName: "", certificateSha256: "", groupIds: [], enabled: true } });
    else setEditor({ kind, originalId: row?.id ?? null, originalFingerprint, value: row ? { ...(row as Group) } : { id: `group_${crypto.randomUUID()}`, organizationId, hubId, name: "", enabled: true } });
  }
  function changeAuthType(type: AuthType) {
    setAuthType(type);
    setEditError("");
    if (type === "certificate") openEditor("user");
    else setEditor(null);
  }
  async function createUser() {
    if (disabled || busy) return;
    setBusy(true);
    try {
      const network = await readLocalNetwork(localNetworkPath(organizationId, hubId), token).catch(() => null);
      if (currentScope.current !== scope) return;
      setPasswordNetwork(network);
      changeAuthType("password");
    } finally { setBusy(false); }
  }
  function closeEditor() {
    setAuthType(null); setLocalEdit(null); setEditor(null); setEditError("");
  }
  async function importCertificate(file?: File) {
    if (!file || editor?.kind !== "user") return;
    if (!file.size || file.size > 8192) {
      setEditError(t("Choisis un certificat public DER de 8 192 octets maximum.", "Choose a public DER certificate of at most 8,192 bytes."));
      return;
    }
    setBusy(true); setEditError("");
    try {
      const data = new Uint8Array(await file.arrayBuffer());
      const certificateDerBase64 = btoa(Array.from(data, byte => String.fromCharCode(byte)).join(""));
      const certificateSha256 = await certificateFingerprint(certificateDerBase64);
      setEditor(current => current?.kind === "user" && current.value.id === editor.value.id ?
        { ...current, value: { ...current.value, certificateDerBase64, certificateSha256 } } : current);
    } catch { setEditError(t("Impossible de lire le certificat public.", "Unable to read the public certificate.")); }
    finally { setBusy(false); }
  }
  function accountInput(account: LocalAccount): LocalPasswordChange {
    const { username, enabled, groupIds, allowModes, denyModes } = account;
    return { username, enabled, groupIds, allowModes, denyModes };
  }
  async function saveAccounts(accounts: LocalPasswordChange[], reason: string): Promise<LocalHubSnapshot | null> {
    if (!localAccounts || disabled || busy) return null;
    setBusy(true); setEditError(""); setNotice("");
    try {
      const state = await request(localPath, token, { method: "PUT",
        headers: { "If-Match": localAccounts.revision, ...auditHeaders(reason) },
        body: JSON.stringify({ groups: localAccounts.groups, accounts }) });
      if (!validLocalHubSnapshot(state)) throw new Error(t("Réponse inconnue. Recharge la liste des utilisateurs avant de réessayer.", "Unknown response. Reload users before retrying."));
      if (currentScope.current !== scope) return null;
      setLocalAccounts(state); setLocalError(""); onUsersChanged?.();
      return state;
    } catch (error) {
      if (currentScope.current === scope) {
        setEditError(message(error));
        if (!(error instanceof ApiError) || error.status >= 500)
          setLocalAccounts(null);
      }
      return null;
    } finally { setBusy(false); }
  }
  async function saveLocalAccount(change: LocalPasswordChange, activate: boolean) {
    if (!localAccounts) return;
    if (!localEdit && localAccounts.accounts.some(account => account.username.toLowerCase() === change.username.toLowerCase())) {
      setEditError(t("Cet identifiant existe déjà dans ce hub.", "This username already exists in this hub."));
      return;
    }
    const accounts = localEdit ? localAccounts.accounts.map(account => account.subjectId === localEdit.subjectId ? change : accountInput(account)) :
      [...localAccounts.accounts.map(accountInput), change];
    const saved = await saveAccounts(accounts, localEdit ? "Modification d’un compte VPN local" : "Création d’un compte VPN local");
    if (!saved) return;
    closeEditor();
    const savedAccount = saved.accounts.find(account => account.username.toLowerCase() === change.username.toLowerCase());
    if (!activate || !savedAccount?.effective.some(mode => mode.allowed)) {
      setNotice(t("Compte enregistré. Les droits réseau du hub déterminent son accès au VPN.", "Account saved. Its VPN access depends on the hub’s network permissions."));
      return;
    }
    setBusy(true);
    setNotice(t("Compte enregistré. Activation de ses droits…", "Account saved. Activating its access…"));
    try {
      const post = (path: string, body: unknown) => request(`/api/v1/policy-authoring/${path}`, token,
        { method: "POST", body: JSON.stringify(body) });
      if ((await readTransitionRecovery(token)).manualReviewRequired) throw new Error("engine_recovery_pending");
      const result = await post("local-rights/prepare-current", { organizationId, hubId, accountRevision: saved.revision });
      if (!isObject(result) || typeof result.baseRevision !== "number" || !Number.isSafeInteger(result.baseRevision))
        throw new Error("invalid_review");
      const preview = localRightsPreview(result, hubId, saved.revision, result.baseRevision);
      // The account action can authorize only this account's delta. A hub change
      // that also contains other identities, ACLs or VLANs needs its own review.
      const onlyAccount = preview.changes.length > 0 && preview.changes.every(change => change.subjectId === savedAccount.subjectId) &&
        preview.addedBindings.every(binding => binding.subjectId === savedAccount.subjectId) &&
        !preview.managedChanges?.bindingsChanged && !preview.managedChanges?.bindingsRemoved &&
        !preview.managedChanges?.vlanSegmentsChanged && !preview.managedChanges?.ipAclChanged;
      const review = preview.review;
      if (!onlyAccount || !review?.authorityId || !review.trustSha256 || currentScope.current !== scope)
        throw new Error("hub_review_required");
      const publication = await post("local-rights/confirm", { confirmationSha256: review.confirmationSha256 });
      if (!isObject(publication) || publication.policySha256 !== review.policySha256 || typeof publication.historyPath !== "string")
        throw new Error("publication_unconfirmed");
      await applyPublishedPolicy({ organizationId, authorityId: review.authorityId, revision: review.revision,
        policySha256: review.policySha256, trustSha256: review.trustSha256 }, token, "Activation d’un compte VPN local", post);
      if (currentScope.current === scope)
        setNotice(t("Compte enregistré. Accès confirmé par le moteur.", "Account saved. Access confirmed by the engine."));
    } catch {
      if (currentScope.current === scope)
        setNotice(t("Compte enregistré. Vérifie les droits du hub pour terminer l’activation.", "Account saved. Review hub access to finish activation."));
    } finally { setBusy(false); }
  }
  const defaultGroup = !localEdit && passwordNetwork?.defaultGroupId &&
    localAccounts?.groups.some(group => group.id === passwordNetwork.defaultGroupId && group.allowModes.includes("l2") && !group.denyModes.includes("l2"))
    ? passwordNetwork.defaultGroupId : null;
  async function saveDirectory(next: Directory, changeReason: string): Promise<boolean> {
    setBusy(true); setEditError("");
    try {
      const payload = { schemaVersion: next.schemaVersion, revision: next.revision,
        groups: next.groups.map(({ id, organizationId, hubId, name, enabled }) => ({ id, organizationId, hubId, name, enabled })),
        users: next.users.map(({ id, organizationId, hubId, displayName, certificateSha256, certificateDerBase64, groupIds, enabled }) => ({ id, organizationId, hubId, displayName, certificateSha256, certificateDerBase64, groupIds, enabled })) };
      const data = await request("/api/v1/identities", token, { method: "PUT", headers: { "If-Match": String(next.revision), ...auditHeaders(changeReason.trim()) }, body: JSON.stringify(payload) });
      if (!validDirectory(data)) { setDirectory(null); throw new Error(translate("Réponse d’enregistrement invalide : résultat inconnu. Rechargez l’annuaire avant toute nouvelle modification.", "Invalid save response: outcome unknown. Reload the directory before making another change.")); }
      if (currentScope.current !== scope) return false;
      setDirectory(data); setDirectoryError(""); onUsersChanged?.(); return true;
    } catch (e) { if (currentScope.current === scope) setEditError(message(e)); return false; } finally { setBusy(false); }
  }
  async function submitEditor(event: FormEvent) {
    event.preventDefault(); if (!editor || !directory || disabled || busy) return;
    const value = editor.value;
    if (!idPattern.test(value.id)) { setEditError(translate("Identifiant : 1 à 64 lettres, chiffres, tirets ou underscores.", "Identifier: 1 to 64 letters, digits, hyphens or underscores.")); return; }
    if (editor.kind === "user" && (!editor.value.displayName.trim() || !hashPattern.test(editor.value.certificateSha256) ||
        !editor.originalId && !editor.value.certificateDerBase64)) { setEditError(t("Indique un nom et sélectionne le certificat public DER de l’utilisateur.", "Enter a name and select the user’s public DER certificate.")); return; }
    if (editor.kind === "group" && !(value as Group).name.trim()) { setEditError(translate("Indiquez le nom du groupe.", "Enter the group name.")); return; }
    const rows = editor.kind === "user" ? directory.users : directory.groups;
    if (editor.originalId !== null) {
      const current = rows.find(row => inScope(row) && row.id === editor.originalId);
      if (!current || rowFingerprint(editor.kind, current) !== editor.originalFingerprint) {
        setEditError(translate("Cette fiche a été modifiée ou supprimée depuis l’ouverture du formulaire. Votre saisie est conservée, mais ne peut pas être enregistrée : annulez, puis rouvrez la fiche actuelle pour rapprocher les changements.", "This record was changed or deleted since the form opened. Your input is preserved but cannot be saved: cancel and reopen the current record to reconcile changes."));
        return;
      }
    }
    if (rows.some(row => inScope(row) && row.id === value.id && row.id !== editor.originalId)) { setEditError(translate("Cet identifiant existe déjà dans ce hub.", "This identifier already exists in this hub.")); return; }
    const next = editor.kind === "user" ? { ...directory, users: [...directory.users.filter(row => !(inScope(row) && row.id === editor.originalId)), editor.value] } : { ...directory, groups: [...directory.groups.filter(row => !(inScope(row) && row.id === editor.originalId)), editor.value] };
    if (await saveDirectory(next, `${editor.originalId ? "Modification" : "Création"} ${editor.kind === "user" ? "utilisateur" : "groupe"} ${value.id} dans le hub ${hubId}`)) { closeEditor(); setNotice(translate("Annuaire enregistré par le serveur.", "Directory saved by the server.")); }
  }
  async function removeRow(kind: "user" | "group", id: string) {
    if (!directory || disabled || busy) return;
    setEditError("");
    if (kind === "group" && users.some(user => user.groupIds.includes(id))) { setEditError(translate("Ce groupe est encore référencé par un utilisateur du hub. Retirez d’abord ses appartenances.", "A hub user still references this group. Remove the memberships first.")); return; }
    if (!window.confirm(`${translate("Supprimer", "Delete")} ${kind === "user" ? translate("l’utilisateur", "user") : translate("le groupe", "group")} ${id} ?`)) return;
    const why = `Suppression ${kind === "user" ? "utilisateur" : "groupe"} ${id} dans le hub ${hubId}`;
    const next = kind === "user" ? { ...directory, users: directory.users.filter(row => !(inScope(row) && row.id === id)) } : { ...directory, groups: directory.groups.filter(row => !(inScope(row) && row.id === id)) };
    if (await saveDirectory(next, why)) setNotice(translate("Suppression enregistrée par le serveur.", "Deletion saved by the server."));
  }
  async function disconnect(event: FormEvent) {
    event.preventDefault(); if (!selected  || disabled || busy) return;
    const signature = JSON.stringify([organizationId, hubId, selected.portId, selected.generation, disconnectReason.trim()]);
    if (!attempt.current || attempt.current.signature !== signature) attempt.current = { signature, key: crypto.randomUUID() };
    setBusy(true); setSessionError(""); setNotice("");
    try {
      const ack = await request(`${sessionPath}/disconnect`, token, { method: "POST", body: JSON.stringify({ portId: selected.portId, generation: selected.generation, reason: disconnectReason.trim(), idempotencyKey: attempt.current.key }) });
      if (!isObject(ack) || (ack.result !== "disconnected" && ack.result !== "replayed")) throw new Error(translate("Accusé de déconnexion non reconnu : résultat inconnu. Actualisez les sessions avant de réessayer.", "Unrecognized disconnection acknowledgement: outcome unknown. Refresh sessions before retrying."));
      if (currentScope.current !== scope) return;
      setSelected(null); attempt.current = null;
      const refreshed = await loadSessions();
      setNotice(refreshed ? translate("Déconnexion acquittée par le serveur ; sessions actualisées.", "Disconnection acknowledged by the server; sessions refreshed.") : translate("Déconnexion acquittée par le serveur, mais actualisation des sessions impossible : leur état actuel est inconnu.", "Disconnection acknowledged by the server, but sessions could not be refreshed: their current state is unknown."));
    } catch (e) { if (currentScope.current === scope) setSessionError(message(e)); } finally { setBusy(false); }
  }
  return <section className="ham" aria-label={t("Accès au hub", "Hub access")}>
    <h3>{t("Utilisateurs, groupes et sessions", "Users, groups and sessions")}</h3>
    <div className="ham-actions"><button type="button" className="secondary" disabled={disabled || busy || editing || localEditing}
      onClick={() => setEngineOpen(true)}>{t("Relier le moteur et l’annuaire", "Link engine and directory")}</button></div>
    <div className="ham-tabs" role="tablist" aria-label={t("Gestion des accès", "Access management")}>{([ ["users", t("Utilisateurs", "Users")],
      ["groups", t("Groupes de certificat", "Certificate groups")], ["sessions", "Sessions"], ["local", t("Comptes locaux", "Local accounts")] ] as const).map(([key, label]) =>
        <button type="button" role="tab" aria-selected={tab === key} key={key} disabled={(localEditing && key !== "local") || editing || engineOpen || busy}
          onClick={() => { setTab(key); setNotice(""); setEditError(""); if (key === "users") void loadLocalAccounts(); }}>{label}</button>)}</div>
    {notice && <p role="status">{notice}</p>}
    {tab === "users" && <>
      <div className="ham-actions">
        <button type="button" className="primary" disabled={disabled || busy || editing}
          onClick={() => void createUser()}>{t("Créer un utilisateur", "Create user")}</button>
        <button type="button" className="secondary" disabled={busy || editing} onClick={() => { void loadDirectory(); void loadLocalAccounts(); }}>
          {t("Actualiser les utilisateurs", "Refresh users")}
        </button>
        {localAccounts && onReviewPolicy && <button type="button" className="secondary" disabled={disabled || busy || editing}
          onClick={() => onReviewPolicy({ organizationId, hubId, revision: localAccounts.revision })}>{t("Examiner les droits du hub", "Review hub access")}</button>}
      </div>
      {localError && <p role="alert">{localError}</p>}
      {directoryError && <p role="alert">{directoryError}</p>}
      {editError && !editing && <p role="alert">{editError}</p>}
      <div className="table-wrap"><table><thead><tr><th>{t("Utilisateur", "User")}</th><th>{t("Authentification", "Authentication")}</th>
        <th>{t("Groupes", "Groups")}</th><th>{t("État", "Status")}</th><th>{t("Actions", "Actions")}</th></tr></thead><tbody>
        {localAccounts?.accounts.map(account => <tr key={account.subjectId}>
          <td>{account.username}</td><td>{t("Mot de passe local", "Local password")}</td>
          <td>{account.groupIds.map(id => localAccounts.groups.find(group => group.id === id)?.name ?? id).join(", ") || "—"}</td>
          <td>{account.enabled ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</td>
          <td className="ham-actions">
            <button type="button" className="secondary" disabled={disabled || busy || editing}
              onClick={() => { setEditError(""); setLocalEdit(account); }}>{t("Modifier", "Edit")}</button>
            <button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => {
              if (!window.confirm(t("Supprimer le compte local " + account.username + " ?", "Delete local account " + account.username + "?"))) return;
              const remaining = localAccounts.accounts.filter(item => item.subjectId !== account.subjectId).map(accountInput);
              void saveAccounts(remaining, "Suppression d’un compte VPN local").then(saved => {
                if (saved) setNotice(t("Compte supprimé.", "Account deleted."));
              });
            }}>{t("Supprimer", "Delete")}</button>
          </td>
        </tr>)}
        {users.map(user => <tr key={user.id}><td>{user.displayName}</td><td>{t("Certificat client", "Client certificate")}</td>
          <td>{user.groupIds.map(id => groups.find(group => group.id === id)?.name ?? id).join(", ") || "—"}</td>
          <td>{user.enabled ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</td>
          <td className="ham-actions"><button type="button" className="secondary" disabled={disabled || busy || editing}
            onClick={() => openEditor("user", user)}>{t("Modifier", "Edit")}</button>
            <button type="button" className="secondary" disabled={disabled || busy || editing}
              onClick={() => void removeRow("user", user.id)}>{t("Supprimer", "Delete")}</button></td>
        </tr>)}
      </tbody></table></div>
      {localAccounts && directory && !localAccounts.accounts.length && !users.length && <p>{t("Aucun utilisateur dans ce hub.", "No users in this hub.")}</p>}
    </>}
    {tab === "groups" && <>
      <div className="ham-actions"><button type="button" className="secondary" onClick={() => void loadDirectory()}>{t("Actualiser l’annuaire", "Refresh directory")}</button>
        <button type="button" className="primary" disabled={disabled || busy || !directory || editing} onClick={() => openEditor("group")}>{t("Créer un groupe de certificat", "Create certificate group")}</button></div>
      {directoryError && <p role="alert">{directoryError}</p>}{editError && !editing && <p role="alert">{editError}</p>}
      <table><thead><tr><th>{t("Groupe", "Group")}</th><th>{t("État", "Status")}</th><th>{t("Actions", "Actions")}</th></tr></thead><tbody>
        {groups.map(group => <tr key={group.id}><td>{group.name}</td><td>{group.enabled ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</td>
          <td><button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => openEditor("group", group)}>{t("Modifier", "Edit")}</button>{" "}
            <button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => void removeRow("group", group.id)}>{t("Supprimer", "Delete")}</button></td></tr>)}
      </tbody></table>
      {directory && !groups.length && <p>{t("Aucun groupe de certificat dans ce hub.", "No certificate groups in this hub.")}</p>}
    </>}
    {tab === "local" && <Suspense fallback={<p role="status">{t("Chargement des comptes locaux…", "Loading local accounts…")}</p>}><LocalHubAccounts organizationId={organizationId} hubId={hubId} token={token} disabled={disabled || busy || editor !== null || engineOpen} onEditingChange={setLocalEditing} onReviewPolicy={onReviewPolicy} /></Suspense>}
    {tab === "sessions" && <><div className="ham-actions"><button type="button" onClick={() => void loadSessions()}>{t("Actualiser les sessions", "Refresh sessions")}</button></div>
      {sessionError && <p role="alert">{sessionError}</p>}{sessions && <><p>{t("Révision observée :", "Observed revision:")} {sessions.revision}</p><table><thead><tr><th>{t("Sélection", "Selection")}</th><th>{t("Port", "Port")}</th><th>{t("Génération", "Generation")}</th><th>{t("Certificat / identité associée", "Certificate / associated identity")}</th><th>{t("État observé", "Observed state")}</th></tr></thead><tbody>{sessions.sessions.map(session => { const fingerprint = session.certificateSha256 ?? session.certificateThumbprint; const matches = fingerprint ? users.filter(user => user.certificateSha256.toLowerCase() === fingerprint.toLowerCase()) : []; return <tr key={`${session.portId}:${session.generation}`}><td><input type="radio" name="ham-session" aria-label={`${t("Sélectionner le port", "Select port")} ${session.portId}`} checked={selected?.portId === session.portId && selected.generation === session.generation} onChange={() => { setSelected(session); attempt.current = null; }} /></td><td>{session.portId}</td><td className="ham-hash">{session.generation}</td><td className="ham-hash">{session.directory_subject_id ?? fingerprint ?? t("Indisponible", "Unavailable")}{session.identity_type==="directory"&&<> · {session.layer}</>}{matches.length === 1 && <> · {t("Annuaire :", "Directory:")} {matches[0].displayName}</>}{matches.length > 1 && <> · {t("Plusieurs correspondances dans l’annuaire", "Multiple directory matches")}</>}</td><td>{session.state==="admitted"?t("Admis par le moteur","Admitted by engine"):session.state ?? t("Indisponible", "Unavailable")}</td></tr>; })}</tbody></table>{sessions.sessions.length === 0 && <p>{t("Aucune session dans l’instantané retourné.", "No sessions in the returned snapshot.")}</p>}<form onSubmit={disconnect} className="ham-actions"><button type="submit" disabled={disabled || busy || !selected }>{t("Déconnecter la session sélectionnée", "Disconnect selected session")}</button></form></>}
    </>}
    {editing && <div className="ham-overlay"><div role="dialog" aria-modal="true" aria-labelledby="ham-editor-title" className="ham-dialog">
      <h3 id="ham-editor-title">{localEdit || editor?.originalId ? t("Modifier", "Edit") : t("Créer", "Create")}{" "}
        {editor?.kind === "group" ? t("un groupe de certificat", "a certificate group") : t("un utilisateur", "a user")}</h3>
      {authType && <label>{t("Type d’authentification", "Authentication type")}<select value={authType} disabled={busy || disabled}
        onChange={event => changeAuthType(event.target.value as AuthType)}>
        <option value="password">{t("Mot de passe local", "Local password")}</option>
        <option value="certificate">{t("Certificat client", "Client certificate")}</option>
        {onCreateAdAttachment && <option value="ad">Active Directory</option>}
      </select></label>}
      {(authType === "password" || localEdit) && (localAccounts ?
        <LocalPasswordEditor account={localEdit} groups={localAccounts.groups} disabled={disabled || busy}
          defaultGroupId={defaultGroup} automaticActivation={!!defaultGroup && passwordNetwork?.canApplyNewAccounts === true} onSave={saveLocalAccount}/> :
        <p role="status">{t("Les comptes locaux doivent être chargés avant l’enregistrement.", "Local accounts must be loaded before saving.")}</p>)}
      {authType === "ad" && <><p>{t("Choisis un utilisateur et son groupe de sécurité dans l’annuaire Active Directory.", "Choose a user and security group from Active Directory.")}</p>
        <button type="button" className="primary" disabled={disabled || busy} onClick={() => { closeEditor(); onCreateAdAttachment?.(); }}>{t("Choisir dans Active Directory", "Choose from Active Directory")}</button></>}
      {editor && <form onSubmit={event => void submitEditor(event)}><fieldset disabled={disabled || busy || !directory}>
        {editor.kind === "user" ? <>
          <label>{t("Nom affiché", "Display name")}<input required maxLength={256} value={editor.value.displayName}
            onChange={event => setEditor({ ...editor, value: { ...editor.value, displayName: event.target.value } })}/></label>
          <label>{t("Certificat public de l’utilisateur (DER)", "User’s public certificate (DER)")}
            <input type="file" accept=".cer,.der,application/pkix-cert" onChange={event => void importCertificate(event.target.files?.[0])}/></label>
          {editor.value.certificateSha256 && <p role="status">{t("Certificat associé.", "Certificate associated.")}</p>}
          {groups.length > 0 && <fieldset><legend>{t("Groupes de certificat", "Certificate groups")}</legend>
            {groups.map(group => <label key={group.id}><input type="checkbox" checked={editor.value.groupIds.includes(group.id)}
              onChange={event => setEditor({ ...editor, value: { ...editor.value, groupIds: event.target.checked ?
                [...editor.value.groupIds, group.id] : editor.value.groupIds.filter(id => id !== group.id) } })}/>{group.name}</label>)}
          </fieldset>}
        </> : <label>{t("Nom du groupe", "Group name")}<input required maxLength={256} value={editor.value.name}
          onChange={event => setEditor({ ...editor, value: { ...editor.value, name: event.target.value } })}/></label>}
        <label><input type="checkbox" checked={editor.value.enabled}
          onChange={event => setEditor({ ...editor, value: { ...editor.value, enabled: event.target.checked } } as Editor)}/>{t("Activé", "Enabled")}</label>
        <button className="primary" type="submit" disabled={editor.kind === "user" && !editor.value.certificateSha256}>{t("Enregistrer", "Save")}</button>
      </fieldset></form>}
      {editError && <p role="alert">{editError}</p>}
      {!localAccounts && (authType === "password" || !!localEdit) && <button type="button" className="secondary" disabled={busy}
        onClick={() => void loadLocalAccounts()}>{t("Recharger les comptes locaux", "Reload local accounts")}</button>}
      <button type="button" className="secondary" disabled={busy} onClick={closeEditor}>{t("Annuler", "Cancel")}</button>
    </div></div>}
    {engineOpen && <EngineConnectionWizard organizationId={organizationId} token={token} disabled={disabled} onClose={refresh => { setEngineOpen(false); if (refresh) void loadSessions(); }} />}
  </section>;
}
