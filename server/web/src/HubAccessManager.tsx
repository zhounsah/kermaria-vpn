import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import "./HubAccessManager.css";

type Props = { organizationId: string; hubId: string; disabled: boolean; token?: string; onEditingChange?: (editing: boolean) => void };
type Group = { id: string; organizationId: string; hubId: string; name: string; enabled: boolean; [key: string]: unknown };
type User = { id: string; organizationId: string; hubId: string; displayName: string; certificateSha256: string; groupIds: string[]; enabled: boolean; [key: string]: unknown };
type Directory = { schemaVersion: 1; revision: number; groups: Group[]; users: User[]; [key: string]: unknown };
type Session = { portId: number; generation: string; certificateThumbprint?: string; certificateSha256?: string; state?: string; [key: string]: unknown };
type SessionList = { available: true; revision: string; sessions: Session[] };
type Engine = { configured: boolean; revision: string; organizationIds: string[]; port: number | null; rootIdentityDirectoryPath: string };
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
  if (error instanceof ApiError && error.status === 401) return "Connexion administrateur requise. Reconnectez-vous.";
  if (error instanceof ApiError && error.status === 409) return "La révision ou la session a changé. Rechargez les données avant de réessayer ; votre saisie est conservée.";
  if (error instanceof ApiError && error.status === 403) return "Accès refusé pour ce compte administrateur.";
  return error instanceof Error ? error.message : "Service indisponible.";
}
async function request(path: string, token: string, init: RequestInit = {}): Promise<unknown> {
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers, credentials: "same-origin", cache: "no-store" });
  let data: unknown;
  try { data = await response.json(); } catch { data = null; }
  if (!response.ok) {
    if (response.status === 503 && isObject(data) && data.available === false) throw new ApiError(503, data.reason === "unconfigured" ? "Moteur non configuré : les sessions sont indisponibles." : data.reason === "unreachable" || data.reason === "unreachable_or_invalid_engine_response" ? "Moteur inaccessible ou réponse invalide : les sessions sont indisponibles." : "Service indisponible.");
    throw new ApiError(response.status, `Service indisponible ou requête refusée (HTTP ${response.status}).`);
  }
  return data;
}

export default function HubAccessManager({ organizationId, hubId, disabled, token = "", onEditingChange }: Props) {
  const [tab, setTab] = useState<"users" | "groups" | "sessions">("users");
  const [directory, setDirectory] = useState<Directory | null>(null);
  const [directoryError, setDirectoryError] = useState("");
  const [editor, setEditor] = useState<Editor | null>(null);
  const [reason, setReason] = useState("");
  const [editError, setEditError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sessions, setSessions] = useState<SessionList | null>(null);
  const [sessionError, setSessionError] = useState("");
  const [notice, setNotice] = useState("");
  const [selected, setSelected] = useState<Session | null>(null);
  const [disconnectReason, setDisconnectReason] = useState("");
  const attempt = useRef<{ signature: string; key: string } | null>(null);
  const [engineOpen, setEngineOpen] = useState(false);
  const [engine, setEngine] = useState<Engine | null>(null);
  const [engineError, setEngineError] = useState("");
  const [enginePort, setEnginePort] = useState("");
  const [tokenFile, setTokenFile] = useState("");
  const [engineReason, setEngineReason] = useState("");
  useEffect(() => { onEditingChange?.(editor !== null || engineOpen); return () => onEditingChange?.(false); }, [editor !== null, engineOpen, onEditingChange]);
  const scope = `${organizationId}\u0000${hubId}`;
  const currentScope = useRef(scope); currentScope.current = scope;
  const sessionPath = `/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/sessions`;
  const inScope = (item: { organizationId: string; hubId: string }) => item.organizationId === organizationId && item.hubId === hubId;
  const users = directory?.users.filter(inScope) ?? [];
  const groups = directory?.groups.filter(inScope) ?? [];

  const loadDirectory = useCallback(async () => {
    try {
      const data = await request("/api/v1/identities", token);
      if (!validDirectory(data)) throw new Error("Annuaire indisponible : réponse invalide ou contrat incompatible.");
      if (currentScope.current !== scope) return;
      setDirectory(data); setDirectoryError("");
    } catch (e) { if (currentScope.current === scope) { setDirectory(null); setDirectoryError(message(e)); } }
  }, [scope, token]);
  const loadSessions = useCallback(async (): Promise<boolean> => {
    try {
      const data = await request(sessionPath, token);
      if (!isObject(data) || data.available !== true || typeof data.revision !== "string" || !Array.isArray(data.sessions) || !data.sessions.every((s: unknown) => isObject(s) && Number.isSafeInteger(s.portId) && typeof s.generation === "string" && s.generation.length > 0)) throw new Error("Sessions indisponibles : réponse invalide ou contrat incompatible.");
      if (currentScope.current !== scope) return false;
      const snapshot = data as SessionList;
      setSessions(snapshot);
      setSelected(previous => previous ? snapshot.sessions.find(session => session.portId === previous.portId && session.generation === previous.generation) ?? null : null);
      setSessionError(""); return true;
    } catch (e) { if (currentScope.current === scope) { setSessions(null); setSessionError(message(e)); } return false; }
  }, [scope, sessionPath, token]);
  useEffect(() => { setDirectory(null); setSessions(null); setSelected(null); setEditor(null); setNotice(""); setEngineOpen(false); void loadDirectory(); }, [loadDirectory]);
  useEffect(() => { if (tab === "sessions") void loadSessions(); }, [tab, loadSessions]);
  function openEditor(kind: "user" | "group", row?: User | Group) {
    setReason(""); setEditError("");
    const originalFingerprint = row ? rowFingerprint(kind, row) : null;
    if (kind === "user") setEditor({ kind, originalId: row?.id ?? null, originalFingerprint, value: row ? { ...(row as User), groupIds: [...(row as User).groupIds] } : { id: "", organizationId, hubId, displayName: "", certificateSha256: "", groupIds: [], enabled: true } });
    else setEditor({ kind, originalId: row?.id ?? null, originalFingerprint, value: row ? { ...(row as Group) } : { id: "", organizationId, hubId, name: "", enabled: true } });
  }
  async function saveDirectory(next: Directory, changeReason: string): Promise<boolean> {
    setBusy(true); setEditError("");
    try {
      const payload = { schemaVersion: next.schemaVersion, revision: next.revision,
        groups: next.groups.map(({ id, organizationId, hubId, name, enabled }) => ({ id, organizationId, hubId, name, enabled })),
        users: next.users.map(({ id, organizationId, hubId, displayName, certificateSha256, groupIds, enabled }) => ({ id, organizationId, hubId, displayName, certificateSha256, groupIds, enabled })) };
      const data = await request("/api/v1/identities", token, { method: "PUT", headers: { "If-Match": String(next.revision), "X-Change-Reason": changeReason.trim() }, body: JSON.stringify(payload) });
      if (!validDirectory(data)) { setDirectory(null); throw new Error("Réponse d’enregistrement invalide : résultat inconnu. Rechargez l’annuaire avant toute nouvelle modification."); }
      if (currentScope.current !== scope) return false;
      setDirectory(data); setDirectoryError(""); return true;
    } catch (e) { if (currentScope.current === scope) setEditError(message(e)); return false; } finally { setBusy(false); }
  }
  async function submitEditor(event: FormEvent) {
    event.preventDefault(); if (!editor || !directory || disabled || busy) return;
    const value = editor.value;
    if (!idPattern.test(value.id) || !reason.trim()) { setEditError("Identifiant : 1 à 64 lettres, chiffres, tirets ou underscores. Un motif est obligatoire."); return; }
    if (editor.kind === "user" && (!editor.value.displayName.trim() || !hashPattern.test(editor.value.certificateSha256))) { setEditError("Indiquez un nom et une empreinte SHA-256 de certificat de 64 caractères hexadécimaux."); return; }
    if (editor.kind === "group" && !(value as Group).name.trim()) { setEditError("Indiquez le nom du groupe."); return; }
    const rows = editor.kind === "user" ? directory.users : directory.groups;
    if (editor.originalId !== null) {
      const current = rows.find(row => inScope(row) && row.id === editor.originalId);
      if (!current || rowFingerprint(editor.kind, current) !== editor.originalFingerprint) {
        setEditError("Cette fiche a été modifiée ou supprimée depuis l’ouverture du formulaire. Votre saisie est conservée, mais ne peut pas être enregistrée : annulez, puis rouvrez la fiche actuelle pour rapprocher les changements.");
        return;
      }
    }
    if (rows.some(row => inScope(row) && row.id === value.id && row.id !== editor.originalId)) { setEditError("Cet identifiant existe déjà dans ce hub."); return; }
    const next = editor.kind === "user" ? { ...directory, users: [...directory.users.filter(row => !(inScope(row) && row.id === editor.originalId)), editor.value] } : { ...directory, groups: [...directory.groups.filter(row => !(inScope(row) && row.id === editor.originalId)), editor.value] };
    if (await saveDirectory(next, reason)) { setEditor(null); setNotice("Annuaire enregistré par le serveur."); }
  }
  async function removeRow(kind: "user" | "group", id: string) {
    if (!directory || disabled || busy) return;
    setEditError("");
    if (kind === "group" && users.some(user => user.groupIds.includes(id))) { setEditError("Ce groupe est encore référencé par un utilisateur du hub. Retirez d’abord ses appartenances."); return; }
    const why = window.prompt(`Motif obligatoire de suppression de ${id} :`);
    if (!why?.trim()) return;
    const next = kind === "user" ? { ...directory, users: directory.users.filter(row => !(inScope(row) && row.id === id)) } : { ...directory, groups: directory.groups.filter(row => !(inScope(row) && row.id === id)) };
    if (await saveDirectory(next, why)) setNotice("Suppression enregistrée par le serveur.");
  }
  async function disconnect(event: FormEvent) {
    event.preventDefault(); if (!selected || !disconnectReason.trim() || disabled || busy) return;
    const signature = JSON.stringify([organizationId, hubId, selected.portId, selected.generation, disconnectReason.trim()]);
    if (!attempt.current || attempt.current.signature !== signature) attempt.current = { signature, key: crypto.randomUUID() };
    setBusy(true); setSessionError(""); setNotice("");
    try {
      const ack = await request(`${sessionPath}/disconnect`, token, { method: "POST", body: JSON.stringify({ portId: selected.portId, generation: selected.generation, reason: disconnectReason.trim(), idempotencyKey: attempt.current.key }) });
      if (!isObject(ack) || (ack.result !== "disconnected" && ack.result !== "replayed")) throw new Error("Accusé de déconnexion non reconnu : résultat inconnu. Actualisez les sessions avant de réessayer.");
      if (currentScope.current !== scope) return;
      setSelected(null); setDisconnectReason(""); attempt.current = null;
      const refreshed = await loadSessions();
      setNotice(refreshed ? "Déconnexion acquittée par le serveur ; sessions actualisées." : "Déconnexion acquittée par le serveur, mais actualisation des sessions impossible : leur état actuel est inconnu.");
    } catch (e) { if (currentScope.current === scope) setSessionError(message(e)); } finally { setBusy(false); }
  }
  async function loadEngine(preserveDraft = false) {
    setEngineError(""); setEngine(null);
    try {
      const data = await request("/api/v1/engine-connection", token);
      if (!isObject(data) || typeof data.configured !== "boolean" || typeof data.revision !== "string" || !/^\d+$/.test(data.revision) || !Array.isArray(data.organizationIds) || !data.organizationIds.every((id: unknown) => typeof id === "string") || (data.port !== null && (!Number.isInteger(data.port) || (data.port as number) < 1 || (data.port as number) > 65535)) || typeof data.rootIdentityDirectoryPath !== "string") throw new Error("Configuration moteur indisponible : contrat incompatible.");
      if (currentScope.current !== scope) return;
      const result = data as Engine;
      setEngine(result);
      if (!preserveDraft) { setEnginePort(result.organizationIds.length === 1 && result.organizationIds[0] === organizationId && result.port !== null ? String(result.port) : ""); setTokenFile(""); }
    } catch (e) { if (currentScope.current === scope) setEngineError(message(e)); }
  }
  async function saveEngine(event: FormEvent) {
    event.preventDefault(); if (!engine || disabled || busy) return;
    const revision = engine.revision;
    const port = Number(enginePort);
    if (revision === undefined || revision === null || String(revision) === "") { setEngineError("Révision de connexion indisponible : enregistrement impossible. Rechargez la configuration."); return; }
    if (!Number.isInteger(port) || port < 1 || port > 65535 || !tokenFile.trim() || !engineReason.trim()) { setEngineError("Indiquez un port valide, le chemin du fichier de jeton et un motif."); return; }
    setBusy(true); setEngineError("");
    try {
      await request("/api/v1/engine-connection", token, { method: "PUT", headers: { "If-Match": String(revision), "X-Change-Reason": engineReason.trim() }, body: JSON.stringify({ organizationId, port, controlTokenFile: tokenFile.trim() }) });
      if (currentScope.current !== scope) return;
      setEngineOpen(false); setNotice("Configuration moteur acceptée par le serveur. Actualisez les sessions pour vérifier la connexion."); setSessions(null); if (tab === "sessions") await loadSessions();
    } catch (e) { if (currentScope.current === scope) setEngineError(message(e)); } finally { setBusy(false); }
  }
  return <section className="ham" aria-label="Accès au hub">
    <h3>Utilisateurs, groupes et sessions</h3><p>L’annuaire ne donne pas à lui seul accès au VPN : l’activation mTLS et une politique signée autorisant l’accès restent obligatoires. Le contrôle de l’activation et de la désactivation des utilisateurs et groupes nécessite un moteur configuré explicitement avec cet annuaire via <code>identity_directory</code>. Cette interface ne vérifie pas que ce contrôle est effectivement actif.</p>
    <div className="ham-tabs" role="tablist" aria-label="Gestion des accès">{([ ["users", "Utilisateurs"], ["groups", "Groupes"], ["sessions", "Sessions"] ] as const).map(([key, label]) => <button type="button" role="tab" aria-selected={tab === key} key={key} onClick={() => { setTab(key); setNotice(""); setEditError(""); }}>{label}</button>)}</div>
    {notice && <p role="status">{notice}</p>}
    {tab !== "sessions" && <><div className="ham-actions"><button type="button" onClick={() => void loadDirectory()}>Actualiser l’annuaire</button><button type="button" disabled={disabled || busy || !directory} onClick={() => openEditor(tab === "users" ? "user" : "group")}>Créer {tab === "users" ? "un utilisateur" : "un groupe"}</button></div>
      {directoryError && <p role="alert">{directoryError}</p>}{editError && !editor && <p role="alert">{editError}</p>}
      {directory && (tab === "users" ? <><table><thead><tr><th>Utilisateur</th><th>Certificat SHA-256</th><th>Groupes</th><th>État</th><th>Actions</th></tr></thead><tbody>{users.map(user => <tr key={user.id}><td>{user.displayName} ({user.id})</td><td className="ham-hash">{user.certificateSha256}</td><td>{user.groupIds.join(", ") || "Aucun"}</td><td>{user.enabled ? "Activé" : "Désactivé"}</td><td><button type="button" disabled={disabled || busy} onClick={() => openEditor("user", user)}>Modifier</button> <button type="button" disabled={disabled || busy} onClick={() => void removeRow("user", user.id)}>Supprimer</button></td></tr>)}</tbody></table>{users.length === 0 && <p>Aucun utilisateur dans ce hub.</p>}</> : <><table><thead><tr><th>Groupe</th><th>État</th><th>Actions</th></tr></thead><tbody>{groups.map(group => <tr key={group.id}><td>{group.name} ({group.id})</td><td>{group.enabled ? "Activé" : "Désactivé"}</td><td><button type="button" disabled={disabled || busy} onClick={() => openEditor("group", group)}>Modifier</button> <button type="button" disabled={disabled || busy} onClick={() => void removeRow("group", group.id)}>Supprimer</button></td></tr>)}</tbody></table>{groups.length === 0 && <p>Aucun groupe dans ce hub.</p>}</>)}
    </>}
    {tab === "sessions" && <><div className="ham-actions"><button type="button" onClick={() => void loadSessions()}>Actualiser les sessions</button><button type="button" onClick={() => { setEngineOpen(true); setEngineReason(""); void loadEngine(); }}>Configurer la connexion moteur</button></div>
      {sessionError && <p role="alert">{sessionError}</p>}{sessions && <><p>Révision observée : {sessions.revision}</p><table><thead><tr><th>Sélection</th><th>Port</th><th>Génération</th><th>Certificat / identité associée</th><th>État observé</th></tr></thead><tbody>{sessions.sessions.map(session => { const fingerprint = session.certificateSha256 ?? session.certificateThumbprint; const matches = fingerprint ? users.filter(user => user.certificateSha256.toLowerCase() === fingerprint.toLowerCase()) : []; return <tr key={`${session.portId}:${session.generation}`}><td><input type="radio" name="ham-session" aria-label={`Sélectionner le port ${session.portId}`} checked={selected?.portId === session.portId && selected.generation === session.generation} onChange={() => { setSelected(session); setDisconnectReason(""); attempt.current = null; }} /></td><td>{session.portId}</td><td className="ham-hash">{session.generation}</td><td className="ham-hash">{fingerprint ?? "Indisponible"}{matches.length === 1 && <> · Annuaire : {matches[0].displayName}</>}{matches.length > 1 && <> · Plusieurs correspondances dans l’annuaire</>}</td><td>{session.state ?? "Indisponible"}</td></tr>; })}</tbody></table>{sessions.sessions.length === 0 && <p>Aucune session dans l’instantané retourné.</p>}<form onSubmit={disconnect} className="ham-actions"><label>Motif de déconnexion<input required value={disconnectReason} onChange={e => setDisconnectReason(e.target.value)} /></label><button type="submit" disabled={disabled || busy || !selected || !disconnectReason.trim()}>Déconnecter la session sélectionnée</button></form></>}
    </>}
    {editor && <div className="ham-overlay"><div role="dialog" aria-modal="true" aria-labelledby="ham-editor-title" className="ham-dialog"><h3 id="ham-editor-title">{editor.originalId ? "Modifier" : "Créer"} {editor.kind === "user" ? "un utilisateur" : "un groupe"}</h3><form onSubmit={submitEditor}><fieldset disabled={disabled || busy}><label>Identifiant<input required maxLength={64} pattern="[A-Za-z0-9_-]{1,64}" disabled={editor.originalId !== null} value={editor.value.id} onChange={e => setEditor({ ...editor, value: { ...editor.value, id: e.target.value } } as Editor)} /></label>
      {editor.kind === "user" ? <><label>Nom affiché<input required value={editor.value.displayName} onChange={e => setEditor({ ...editor, value: { ...editor.value, displayName: e.target.value } })} /></label><label>Empreinte SHA-256 du certificat mTLS<input required maxLength={64} pattern="[A-Fa-f0-9]{64}" value={editor.value.certificateSha256} onChange={e => setEditor({ ...editor, value: { ...editor.value, certificateSha256: e.target.value } })} /></label><fieldset><legend>Groupes du hub (facultatif)</legend>{groups.map(group => <label key={group.id}><input type="checkbox" checked={editor.value.groupIds.includes(group.id)} onChange={e => setEditor({ ...editor, value: { ...editor.value, groupIds: e.target.checked ? [...editor.value.groupIds, group.id] : editor.value.groupIds.filter(id => id !== group.id) } })} /> {group.name} ({group.id})</label>)}{groups.length === 0 && <p>Aucun groupe disponible.</p>}</fieldset></> : <label>Nom du groupe<input required value={editor.value.name} onChange={e => setEditor({ ...editor, value: { ...editor.value, name: e.target.value } })} /></label>}
      <label><input type="checkbox" checked={editor.value.enabled} onChange={e => setEditor({ ...editor, value: { ...editor.value, enabled: e.target.checked } } as Editor)} /> Activé dans l’annuaire</label><label>Motif de la modification<input required maxLength={1024} value={reason} onChange={e => setReason(e.target.value)} /></label><button type="submit">Enregistrer</button></fieldset><button type="button" disabled={busy} onClick={() => { setEditor(null); setEditError(""); }}>Annuler</button></form>{editError && <p role="alert">{editError}</p>}{editError && <button type="button" onClick={() => void loadDirectory()}>Recharger l’annuaire en conservant la saisie</button>}</div></div>}
    {engineOpen && <div className="ham-overlay"><div role="dialog" aria-modal="true" aria-labelledby="ham-engine-title" className="ham-dialog"><h3 id="ham-engine-title">Connexion au moteur</h3><p>Indiquez le port et le chemin, sur le serveur, d’un fichier contenant un jeton technique de contrôle de 32 à 256 caractères alphanumériques ASCII (lettres et chiffres). Ce fichier n’est pas un mot de passe utilisateur et son chemin n’est pas retourné par l’API.</p><button type="button" onClick={() => void loadEngine(true)}>Recharger la configuration en conservant la saisie</button>{engineError && <p role="alert">{engineError}</p>}{engine && <><p>Organisation actuelle : {engine.organizationIds.includes(organizationId) ? "connexion configurée" : "aucune connexion configurée"}. Révision : {engine.revision}.</p><p>Chemin de l’annuaire d’identités : <code>{engine.rootIdentityDirectoryPath}</code>. Pour son contrôle par le moteur en production, configurez explicitement <code>identity_directory</code> ; l’état effectif n’est pas vérifié ici.</p><form onSubmit={saveEngine}><fieldset disabled={disabled || busy}><label>Port de contrôle<input type="number" min="1" max="65535" required value={enginePort} onChange={e => setEnginePort(e.target.value)} /></label><label>Chemin du fichier de jeton sur le serveur<input required value={tokenFile} onChange={e => setTokenFile(e.target.value)} /></label><label>Motif de la modification<input required maxLength={1024} value={engineReason} onChange={e => setEngineReason(e.target.value)} /></label><button type="submit">Enregistrer</button></fieldset></form></>}<button type="button" disabled={busy} onClick={() => setEngineOpen(false)}>Fermer</button></div></div>}
  </section>;
}
