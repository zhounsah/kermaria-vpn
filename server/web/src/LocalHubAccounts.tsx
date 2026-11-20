import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useLanguage, translate } from "./i18n";
import { auditHeaders } from "./auditReason";

type Props = { organizationId: string; hubId: string; disabled: boolean; token?: string; onEditingChange?: (editing: boolean) => void };
type Rules = { allowModes: string[]; denyModes: string[] };
type Group = Rules & { id: string; name: string };
type Account = Rules & { username: string; enabled: boolean; groupIds: string[]; subjectId: string; effective: { mode: "l2" | "l3"; allowed: boolean; sources: string[] }[] };
type Snapshot = { revision: string; groups: Group[]; accounts: Account[] };
type PolicyDifference = { subjectId: string; username: string | null; mode: "l2" | "l3"; change: "add" | "remove" };
type PolicyApplication = { desiredRevision: string; state: "applied" | "pending"; reason: string; policyRevision: string | null; policySha256: string | null; differences: PolicyDifference[] };
type DraftAccount = Omit<Account, "subjectId" | "effective"> & { password: string; isNew: boolean };
type Draft = { groups: Group[]; accounts: DraftAccount[] };
const obj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every(x => typeof x === "string");
const rules = (v: Record<string, unknown>) => strings(v.allowModes) && strings(v.denyModes);
function valid(v: unknown): v is Snapshot {
  return obj(v) && typeof v.revision === "string" && Array.isArray(v.groups) && Array.isArray(v.accounts)
    && v.groups.every((g: unknown) => obj(g) && typeof g.id === "string" && typeof g.name === "string" && rules(g))
    && v.accounts.every((a: unknown) => obj(a) && typeof a.username === "string" && typeof a.enabled === "boolean" && strings(a.groupIds) && rules(a) && typeof a.subjectId === "string" && Array.isArray(a.effective) && a.effective.every((e: unknown) => obj(e) && (e.mode === "l2" || e.mode === "l3") && typeof e.allowed === "boolean" && strings(e.sources)));
}
const decimal = (v: unknown): v is string => typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v);
function validApplication(v: unknown): v is PolicyApplication {
  if (!obj(v) || !decimal(v.desiredRevision) || !Array.isArray(v.differences) || v.differences.length > 768 ||
      !v.differences.every((d: unknown) => obj(d) && typeof d.subjectId === "string" && /^local:[0-9a-f]{32}$/.test(d.subjectId) &&
        (d.username === null || typeof d.username === "string") && (d.mode === "l2" || d.mode === "l3") && (d.change === "add" || d.change === "remove")))
    return false;
  if (v.reason === "engine_policy_unavailable")
    return v.state === "pending" && v.policyRevision === null && v.policySha256 === null && v.differences.length === 0;
  return decimal(v.policyRevision) && v.policyRevision !== "0" &&
    typeof v.policySha256 === "string" && /^[0-9a-f]{64}$/.test(v.policySha256) &&
    (v.state === "applied" && v.reason === "engine_rights_match" && v.differences.length === 0 ||
      v.state === "pending" && v.reason === "signed_rights_differ" && v.differences.length > 0);
}
function toDraft(s: Snapshot): Draft {
  return { groups: s.groups.map(g => ({ ...g, allowModes: [...g.allowModes], denyModes: [...g.denyModes] })), accounts: s.accounts.map(({ username, enabled, groupIds, allowModes, denyModes }) => ({ username, enabled, groupIds: [...groupIds], allowModes: [...allowModes], denyModes: [...denyModes], password: "", isNew: false })) };
}
function ModeRules({ value, onChange }: { value: Rules; onChange: (rules: Rules) => void }) {
  const { t } = useLanguage();
  return <fieldset><legend>{t("Droits par mode", "Mode permissions")}</legend>{(["l2", "l3"] as const).map(mode => <label key={mode}>{mode.toUpperCase()} <select value={value.denyModes.includes(mode) ? "deny" : value.allowModes.includes(mode) ? "allow" : "unset"} onChange={e => {
    const choice = e.target.value;
    onChange({ allowModes: [...value.allowModes.filter(m => m !== mode), ...(choice === "allow" ? [mode] : [])], denyModes: [...value.denyModes.filter(m => m !== mode), ...(choice === "deny" ? [mode] : [])] });
  }}><option value="unset">{t("Non défini", "Unset")}</option><option value="allow">{t("Autoriser", "Allow")}</option><option value="deny">{t("Refuser", "Deny")}</option></select></label>)}</fieldset>;
}
export default function LocalHubAccounts({ organizationId, hubId, disabled, token = "", onEditingChange }: Props) {
  const { t } = useLanguage();
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [application, setApplication] = useState<PolicyApplication | null>(null);
  const [applicationError, setApplicationError] = useState(false);
  const path = `/api/v1/local-hub-accounts/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}`;
  useEffect(() => { onEditingChange?.(dirty || busy || uncertain); return () => onEditingChange?.(false); }, [dirty, busy, uncertain, onEditingChange]);
  const read = useCallback(async (): Promise<Snapshot> => {
    const response = await fetch(path, { credentials: "same-origin", cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data: unknown = await response.json();
    if (!valid(data)) throw new Error("Invalid response");
    return data;
  }, [path, token]);
  useEffect(() => {
    let active = true;
    setSnapshot(null); setDraft(null); setDirty(false); setUncertain(false); setError(""); setNotice(""); setBusy(true);
    void read().then(data => { if (active) { setSnapshot(data); setDraft(toDraft(data)); } }).catch(() => { if (active) setError(translate("Chargement impossible.", "Unable to load.")); }).finally(() => { if (active) setBusy(false); });
    return () => { active = false; };
  }, [read]);
  const revision = snapshot?.revision;
  useEffect(() => {
    setApplication(null); setApplicationError(false);
    if (revision === undefined || uncertain) return;
    const controller = new AbortController();
    async function observe() {
      try {
        const response = await fetch(path + "/application", {
          credentials: "same-origin", cache: "no-store", signal: controller.signal,
          headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
        if (!response.ok) throw new Error("status_unavailable");
        const data: unknown = await response.json();
        if (!validApplication(data) || data.desiredRevision !== revision) throw new Error("status_revision_changed");
        if (!controller.signal.aborted) setApplication(data);
      } catch {
        if (!controller.signal.aborted) setApplicationError(true);
      }
    }
    void observe();
    return () => controller.abort();
  }, [path, token, snapshot, revision, uncertain]);
  function change(next: Draft) { if (disabled || busy || uncertain) return; setDraft(next); setDirty(true); setNotice(""); }
  async function reload() {
    if (busy || (dirty && !window.confirm(t("Abandonner les modifications non enregistrées et recharger ?", "Discard unsaved changes and reload?")))) return;
    setBusy(true); setError("");
    try { const data = await read(); setSnapshot(data); setDraft(toDraft(data)); setDirty(false); setUncertain(false); setNotice(""); }
    catch { setError(t("Chargement impossible. La saisie est conservée.", "Unable to load. Your input is preserved.")); }
    finally { setBusy(false); }
  }
  async function apply(e: FormEvent) {
    e.preventDefault(); if (!snapshot || !draft || disabled || busy || uncertain || !dirty) return;
    const ids = new Set<string>();
    for (const group of draft.groups) {
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(group.id) || !group.name.trim() || group.name.length > 128 || ids.has(group.id)) { setError(t("Chaque groupe doit avoir un identifiant unique (1 à 64 lettres ASCII, chiffres, _ ou -) et un nom de 128 caractères maximum.", "Each group needs a unique ID (1–64 ASCII letters, digits, _ or -) and a name of at most 128 characters.")); return; }
      ids.add(group.id);
    }
    const names = new Set<string>();
    for (const account of draft.accounts) {
      const name = account.username.toLowerCase();
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(account.username) || names.has(name)) { setError(t("Chaque identifiant doit être unique sans distinction de casse et contenir 1 à 64 lettres ASCII, chiffres, points, _ ou -.", "Each username must be unique ignoring case and contain 1–64 ASCII letters, digits, dots, _ or -.")); return; }
      if ((account.isNew || account.password.length > 0) && (account.password.length < 12 || account.password.length > 128)) { setError(t("Le mot de passe d’un nouveau compte ou son remplacement doit contenir 12 à 128 caractères.", "A new or replacement password must contain 12–128 characters.")); return; }
      if (account.groupIds.some(id => !ids.has(id))) { setError(t("Un compte référence un groupe absent.", "An account references a missing group.")); return; }
      names.add(name);
    }
    setBusy(true); setError(""); setNotice(""); setApplication(null); setApplicationError(false);
    const payload = { groups: draft.groups.map(({ id, name, allowModes, denyModes }) => ({ id, name, allowModes, denyModes })), accounts: draft.accounts.map(({ username, enabled, groupIds, allowModes, denyModes, password }) => ({ username, enabled, groupIds, allowModes, denyModes, ...(password ? { password } : {}) })) };
    try {
      const response = await fetch(path, { method: "PUT", credentials: "same-origin", cache: "no-store", headers: { "Content-Type": "application/json", "If-Match": snapshot.revision, ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders("Modification des comptes locaux du hub") }, body: JSON.stringify(payload) });
      if (!response.ok) { setError(response.status === 409 || response.status === 412 ? t("Révision modifiée : rechargez avant de réessayer. La saisie est conservée.", "Revision changed: reload before retrying. Your input is preserved.") : `${t("Enregistrement refusé", "Save rejected")} (HTTP ${response.status}).`); if (response.status === 409 || response.status === 412 || response.status >= 500) setUncertain(true); return; }
      setDraft(current => current && ({ ...current, accounts: current.accounts.map(a => ({ ...a, password: "" })) }));
      setUncertain(true);
      try { const data = await read(); setSnapshot(data); setDraft(toDraft(data)); setDirty(false); setUncertain(false); setNotice(t("Modification enregistrée.", "Change saved.")); }
      catch { setError(t("Enregistrement accepté, mais relecture impossible. Rechargez avant toute autre modification.", "Save accepted, but reload failed. Reload before making further changes.")); }
    } catch { setUncertain(true); setError(t("Résultat inconnu : rechargez avant de réessayer.", "Outcome unknown: reload before retrying.")); }
    finally { setBusy(false); }
  }
  function sourceLabel(source: string): string {
    if (source === "account:disabled") return t("Compte désactivé", "Account disabled");
    if (source === "account:allow") return t("Autorisation du compte", "Account allow");
    if (source === "account:deny") return t("Refus du compte", "Account deny");
    if (source === "default:deny") return t("Refus par défaut", "Default deny");
    const match = /^group:([A-Za-z0-9_-]{1,64}):(allow|deny)$/.exec(source);
    if (match) {
      const name = snapshot?.groups.find(group => group.id === match[1])?.name ?? t("Groupe inconnu", "Unknown group");
      return match[2] === "allow" ? t(`Autorisation du groupe ${name}`, `Group ${name} allow`) : t(`Refus du groupe ${name}`, `Group ${name} deny`);
    }
    return t("Source non reconnue", "Unknown source");
  }
  const confirmed = !busy && !uncertain && application?.desiredRevision === revision ? application : null;
  return <section aria-label={t("Comptes locaux", "Local accounts")}>
    <p>{t("Utilisez local\\identifiant dans le client VPN. Un refus explicite l’emporte sur les autorisations.", "Use local\\username in the VPN client. An explicit deny overrides allows.")}</p>
    <button type="button" disabled={busy} onClick={() => void reload()}>{t("Recharger", "Reload")}</button>
    {error && <p role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
    {snapshot && !uncertain && <section aria-label={t("Application des droits", "Policy application")}>
      <p role="status"><strong>{confirmed?.state === "applied" ? t("Appliqué par le moteur", "Applied by the engine") :
          t("Modification en attente", "Change pending")}</strong></p>
      <details>
        <summary>{t("Détails de l’application", "Application details")}</summary>
        <dl>
          <dt>{t("Révision des comptes enregistrée", "Saved account revision")}</dt><dd>{snapshot.revision}</dd>
          {confirmed?.policyRevision && <><dt>{t("Révision signée chargée par le moteur", "Signed revision loaded by engine")}</dt><dd>{confirmed.policyRevision}</dd>
            <dt>{t("Empreinte de la politique", "Policy fingerprint")}</dt><dd><code>{confirmed.policySha256}</code></dd></>}
        </dl>
        <p>{applicationError ? t("Échec de la lecture du moteur. Rechargez pour relire la configuration et l’état du moteur.", "Unable to read engine status. Reload to read the configuration and engine status again.") :
          confirmed?.reason === "engine_rights_match" ? t("Les droits locaux chargés correspondent aux droits enregistrés pour ce hub.", "Loaded local rights match the saved rights for this hub.") :
          confirmed?.reason === "signed_rights_differ" ? t("La politique signée chargée contient encore des écarts pour ce hub.", "The loaded signed policy still differs for this hub.") :
          t("Révision signée du moteur indisponible ou en cours de lecture.", "The signed engine revision is unavailable or being read.")}</p>
        {confirmed && confirmed.differences.length > 0 && <ul>{confirmed.differences.map(difference =>
          <li key={`${difference.subjectId}:${difference.mode}:${difference.change}`}>
            {difference.change === "add" ? t("Droit à ajouter", "Grant to add") : t("Droit à retirer", "Grant to remove")}
            {" · "}{difference.username ?? difference.subjectId}{" · "}{difference.mode.toUpperCase()}
          </li>)}</ul>}
      </details>
    </section>}
    {snapshot && draft && <form onSubmit={apply}><p>{t("Révision chargée :", "Loaded revision:")} {snapshot.revision}</p><fieldset disabled={disabled || busy || uncertain}>
      <h4>{t("Groupes locaux", "Local groups")}</h4>
      {draft.groups.map((group, i) => <fieldset key={i}><legend>{t("Groupe", "Group")} {i + 1}</legend>
        <label>{t("Identifiant", "ID")}<input required maxLength={64} value={group.id} onChange={e => change({ ...draft, groups: draft.groups.map((g, n) => n === i ? { ...g, id: e.target.value } : g), accounts: draft.accounts.map(a => ({ ...a, groupIds: a.groupIds.map(id => id === group.id ? e.target.value : id) })) })} /></label>
        <label>{t("Nom", "Name")}<input required maxLength={128} value={group.name} onChange={e => change({ ...draft, groups: draft.groups.map((g, n) => n === i ? { ...g, name: e.target.value } : g) })} /></label>
        <ModeRules value={group} onChange={r => change({ ...draft, groups: draft.groups.map((g, n) => n === i ? { ...g, ...r } : g) })} />
        <button type="button" disabled={draft.accounts.some(a => a.groupIds.includes(group.id))} onClick={() => change({ ...draft, groups: draft.groups.filter((_, n) => n !== i) })}>{t("Retirer le groupe", "Remove group")}</button>
      </fieldset>)}
      <button type="button" onClick={() => change({ ...draft, groups: [...draft.groups, { id: "", name: "", allowModes: [], denyModes: [] }] })}>{t("Ajouter un groupe", "Add group")}</button>
      <h4>{t("Comptes locaux", "Local accounts")}</h4>
      {draft.accounts.map((account, i) => <fieldset key={i}><legend>{t("Compte local", "Local account")} {i + 1}</legend>
        <label>{t("Identifiant", "Username")}<input required maxLength={64} disabled={!account.isNew} value={account.username} onChange={e => change({ ...draft, accounts: draft.accounts.map((a, n) => n === i ? { ...a, username: e.target.value } : a) })} /></label>
        <label><input type="checkbox" checked={account.enabled} onChange={e => change({ ...draft, accounts: draft.accounts.map((a, n) => n === i ? { ...a, enabled: e.target.checked } : a) })} />{t("Activé", "Enabled")}</label>
        <label>{account.isNew ? t("Mot de passe (12 à 128 caractères)", "Password (12–128 characters)") : t("Nouveau mot de passe facultatif (12 à 128 caractères)", "Optional new password (12–128 characters)")}<input type="password" autoComplete="new-password" required={account.isNew} minLength={12} maxLength={128} value={account.password} onChange={e => change({ ...draft, accounts: draft.accounts.map((a, n) => n === i ? { ...a, password: e.target.value } : a) })} /></label>
        <fieldset><legend>{t("Appartenance aux groupes", "Group membership")}</legend>{draft.groups.map((g, n) => <label key={n}><input type="checkbox" checked={account.groupIds.includes(g.id)} disabled={!g.id} onChange={e => change({ ...draft, accounts: draft.accounts.map((a, j) => j === i ? { ...a, groupIds: e.target.checked ? [...a.groupIds, g.id] : a.groupIds.filter(id => id !== g.id) } : a) })} />{g.name || g.id}</label>)}</fieldset>
        <ModeRules value={account} onChange={r => change({ ...draft, accounts: draft.accounts.map((a, n) => n === i ? { ...a, ...r } : a) })} />
        <button type="button" onClick={() => change({ ...draft, accounts: draft.accounts.filter((_, n) => n !== i) })}>{t("Retirer le compte", "Remove account")}</button>
      </fieldset>)}
      <button type="button" onClick={() => change({ ...draft, accounts: [...draft.accounts, { username: "", enabled: true, groupIds: [], allowModes: [], denyModes: [], password: "", isNew: true }] })}>{t("Ajouter un compte local", "Add local account")}</button>
      <button type="submit" disabled={!dirty}>{t("Appliquer", "Apply")}</button>
    </fieldset></form>}
    {snapshot && <section><h4>{t("Droits effectifs retournés par le serveur", "Effective permissions returned by the server")}</h4><p>{t("Instantané de la dernière lecture ; les modifications du brouillon ne sont pas reflétées. Identifiant stable utilisable pour la sélection d’une politique signée.", "Last-read snapshot; draft changes are not reflected. Stable subject ID can be used for signed policy selection.")}</p>{snapshot.accounts.map((a, i) => <div key={i}><strong>{a.username}</strong> — {t("Identifiant du sujet", "Subject ID")}: <code>{a.subjectId}</code>{a.effective.map((entry, n) => <p key={n}>{entry.mode.toUpperCase()}: {entry.allowed ? t("Autorisé", "Allowed") : t("Refusé", "Denied")} — {t("Sources", "Sources")}: {entry.sources.map(sourceLabel).join(", ") || t("Aucune", "None")}</p>)}</div>)}</section>}
  </section>;
}
