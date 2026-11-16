import { useCallback, useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { translate, useLanguage } from "./i18n";
import "./ADDirectorySettings.css";

type Directory = { revision: number; organizationId: string; enabled: boolean; host: string; port: number; domain: string; searchBase: string };
type Props = { organizationId: string; token?: string; disabled: boolean; onEditingChange?:(editing:boolean)=>void };
function directorySnapshot(value: unknown, organizationId: string): Directory | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  if (v.organizationId !== organizationId || typeof v.revision !== "number" || !Number.isSafeInteger(v.revision) || v.revision < 0 || typeof v.enabled !== "boolean" || typeof v.host !== "string" || typeof v.port !== "number" || !Number.isInteger(v.port) || v.port < 0 || v.port > 65535 || typeof v.domain !== "string" || typeof v.searchBase !== "string") return null;
  return { revision: v.revision, organizationId, enabled: v.enabled, host: v.host, port: v.port, domain: v.domain, searchBase: v.searchBase };
}

export default function ADDirectorySettings({ organizationId, token = "", disabled, onEditingChange }: Props) {
  const { t } = useLanguage();
  const [directory, setDirectory] = useState<Directory | null>(null);
  const [draft, setDraft] = useState<Directory | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [uncertain, setUncertain] = useState(false);
  useEffect(()=>{onEditingChange?.(busy||JSON.stringify(directory)!==JSON.stringify(draft));return()=>onEditingChange?.(false);},[busy,directory,draft,onEditingChange]);
  const path = `/api/v1/directory-authentication/${encodeURIComponent(organizationId)}`;
  const load = useCallback(async () => {
    setBusy(true); setError(""); setMessage("");
    try {
      const response = await fetch(path, { credentials: "same-origin", cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {} });
      if (!response.ok) throw new Error(`${translate("Lecture de l’annuaire indisponible", "Directory configuration unavailable")} (HTTP ${response.status}).`);
      const snapshot = directorySnapshot(await response.json(), organizationId);
      if (!snapshot) throw new Error(translate("Réponse de configuration AD invalide.", "Invalid AD configuration response."));
      setDirectory(snapshot); setDraft(snapshot); setUncertain(false);
    } catch (e) { setDirectory(null); setError(e instanceof Error ? e.message : translate("Lecture impossible.", "Unable to read configuration.")); }
    finally { setBusy(false); }
  }, [organizationId, path, token]);
  useEffect(() => { void load(); }, [load]);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!directory || !draft || disabled || busy || uncertain) return;
    setBusy(true); setError(""); setMessage("");
    try {
      const response = await fetch(path, { method: "PUT", credentials: "same-origin", cache: "no-store", headers: { "Content-Type": "application/json", "If-Match": String(directory.revision), ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders(reason.trim()) }, body: JSON.stringify(draft) });
      if (!response.ok) {
        if (response.status >= 500) setUncertain(true);
        if (response.status === 409 || response.status === 412) { setUncertain(true); throw new Error(t("La révision a changé. Rechargez la configuration avant de réessayer ; la saisie actuelle sera remplacée.", "The revision changed. Reload configuration before retrying; current input will be replaced.")); }
        throw new Error(`${t("Enregistrement refusé ou indisponible", "Save refused or unavailable")} (HTTP ${response.status}).`);
      }
      let responseBody: unknown;
      try { responseBody = await response.json(); } catch { setUncertain(true); throw new Error(t("Enregistrement non confirmé. Rechargez avant de réessayer.", "Save not confirmed. Reload before retrying.")); }
      const saved = directorySnapshot(responseBody, organizationId);
      if (!saved || saved.revision !== directory.revision + 1 || saved.enabled !== draft.enabled || saved.host !== draft.host || saved.port !== draft.port || saved.domain !== draft.domain || saved.searchBase !== draft.searchBase) { setUncertain(true); throw new Error(t("Enregistrement non confirmé. Rechargez avant de réessayer.", "Save not confirmed. Reload before retrying.")); }
      setDirectory(saved); setDraft(saved); setReason("");
      setMessage(t("Configuration AD enregistrée. La connectivité et l’admission VPN ne sont pas vérifiées ici.", "AD configuration saved. Connectivity and VPN admission are not verified here."));
    } catch (e) { if (e instanceof TypeError || !(e instanceof Error)) setUncertain(true); setError(e instanceof TypeError ? t("Réponse indisponible : résultat inconnu. Rechargez avant de réessayer.", "Response unavailable: outcome unknown. Reload before retrying.") : e instanceof Error ? e.message : t("Résultat inconnu. Rechargez avant de réessayer.", "Outcome unknown. Reload before retrying.")); }
    finally { setBusy(false); }
  }
  const update = (patch: Partial<Directory>) => setDraft(current => current ? { ...current, ...patch } : current);
  return <section className="ad-directory-settings"><h4>{t("Authentification Active Directory", "Active Directory authentication")}</h4><p>{t("Configurez une connexion LDAPS pour valider les identifiants VPN. Une identité AD valide ne donne pas accès sans autorisation explicite dans une politique signée.", "Configure an LDAPS connection to validate VPN credentials. A valid AD identity does not grant access without explicit authorization in a signed policy.")}</p>
      {busy && <p role="status">{t("Opération en cours…", "Working…")}</p>}{error && <p className="ecw-error" role="alert">{error}</p>}{message && <p role="status">{message}</p>}
      {draft && <form onSubmit={save}><fieldset disabled={disabled || busy || !directory || uncertain}><label className="ecw-check"><input type="checkbox" checked={draft.enabled} onChange={e => update({ enabled: e.target.checked })}/>{t("Activer l’authentification AD", "Enable AD authentication")}</label>
        <label>{t("Serveur LDAPS", "LDAPS server")}<input value={draft.host} required={draft.enabled} maxLength={253} onChange={e => update({ host: e.target.value })}/></label>
        <label>{t("Port LDAPS", "LDAPS port")}<input type="number" min={1} max={65535} required={draft.enabled} value={draft.port || ""} onChange={e => update({ port: e.target.value ? Number(e.target.value) : 0 })}/></label>
        <label>{t("Domaine AD", "AD domain")}<input value={draft.domain} required={draft.enabled} maxLength={253} onChange={e => update({ domain: e.target.value })}/></label>
        <label>{t("Base de recherche AD", "AD search base")}<input value={draft.searchBase} required={draft.enabled} maxLength={1024} onChange={e => update({ searchBase: e.target.value })}/></label>
        <label>{t("Motif du changement", "Reason for change")}<input value={reason} required minLength={3} maxLength={200} onChange={e => setReason(e.target.value)}/></label>
        <button type="submit" disabled={reason.trim().length < 3}>{t("Enregistrer l’annuaire", "Save directory")}</button></fieldset></form>}
      <button type="button" disabled={busy} onClick={() => void load()}>{t("Recharger la configuration AD", "Reload AD configuration")}</button>
    </section>;
}
