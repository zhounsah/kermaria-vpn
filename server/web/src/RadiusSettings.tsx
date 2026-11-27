import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";

type Settings = { host: string; port: number; nasIdentifier: string; clientCertificateId: string };
type Snapshot = { organizationId: string; hubId: string; revision: string; settings: Settings | null };
type Identity = { id: string; subject: string; expiresAt: string };
const empty: Settings = { host: "", port: 0, nasIdentifier: "", clientCertificateId: "" };
const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const digest = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);

export default function RadiusSettings({ organizationId, hubId, token, disabled, onEditingChange }: {
  organizationId: string; hubId: string; token?: string; disabled: boolean; onEditingChange: (editing: boolean) => void;
}) {
  const { t } = useLanguage();
  const [saved, setSaved] = useState<Snapshot | null>(null);
  const [draft, setDraft] = useState<Settings>(empty);
  const [identities, setIdentities] = useState<Identity[] | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const path = `/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/radius`;
  const changed = !!saved && JSON.stringify(draft) !== JSON.stringify(saved.settings ?? empty);
  const selected = identities?.some(identity => identity.id === draft.clientCertificateId) === true;
  const ready = draft.host.trim().length > 0 && draft.port > 0 && draft.nasIdentifier.trim().length > 0 && selected;

  function snapshot(value: unknown): Snapshot {
    if (!object(value) || value.organizationId !== organizationId || value.hubId !== hubId ||
        typeof value.revision !== "string" || !/^(0|[1-9][0-9]{0,19})$/.test(value.revision)) throw new Error();
    const settings = value.settings;
    if (settings !== null && (!object(settings) || typeof settings.host !== "string" || settings.host.length > 253 ||
        typeof settings.port !== "number" || !Number.isInteger(settings.port) || settings.port < 1 || settings.port > 65535 ||
        typeof settings.nasIdentifier !== "string" || settings.nasIdentifier.length > 253 || !digest(settings.clientCertificateId))) throw new Error();
    return { organizationId, hubId, revision: value.revision, settings: settings as Settings | null };
  }

  function readScope(value: Snapshot) {
    setSaved(value); setDraft(value.settings ?? empty);
  }

  useEffect(() => {
    onEditingChange(busy || changed);
    return () => onEditingChange(false);
  }, [busy, changed, onEditingChange]);
  useEffect(() => {
    const controller = new AbortController();
    setSaved(null);
    setNotice("");
    setIdentities(null);
    const options: RequestInit = { credentials: "same-origin", cache: "no-store", signal: controller.signal,
      headers: token ? { Authorization: `Bearer ${token}` } : {} };
    void fetch(path, options).then(async response => {
      if (!response.ok) throw new Error();
      const current = snapshot(await response.json());
      if (!controller.signal.aborted) readScope(current);
    }).catch(() => {
      if (!controller.signal.aborted) setNotice(t("Réglages RADIUS indisponibles.", "RADIUS settings unavailable."));
    });
    void fetch(path + "/client-certificates", options).then(async response => {
      if (!response.ok) throw new Error();
      const value: unknown = await response.json();
      if (!object(value) || !Array.isArray(value.certificates) || value.certificates.length > 256 ||
          value.certificates.some(item => !object(item) || !digest(item.id) || typeof item.subject !== "string" ||
            typeof item.expiresAt !== "string" || !Number.isFinite(Date.parse(item.expiresAt)))) throw new Error();
      if (!controller.signal.aborted) setIdentities(value.certificates);
    }).catch(() => { if (!controller.signal.aborted) setIdentities(null); });
    return () => controller.abort();
  }, [path, token, refresh]);

  async function save(settings: Settings | null) {
    if (!saved || disabled || busy) return;
    setBusy(true);
    setNotice("");
    try {
      const response = await fetch(path, { method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", "If-Match": saved.revision,
          ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders("Configuration RADIUS du hub") },
        body: JSON.stringify({ settings }) });
      if (!response.ok) throw new Error();
      const result = snapshot(await response.json());
      if (BigInt(result.revision) !== BigInt(saved.revision) + 1n || JSON.stringify(result.settings) !== JSON.stringify(settings)) throw new Error();
      readScope(result);
      setNotice(settings ? t("Configuration enregistrée. Testez le transport RADIUS.", "Configuration saved. Verify the RADIUS transport.") :
        t("Fournisseur retiré du hub.", "Provider removed from the hub."));
    } catch { setNotice(t("Enregistrement non confirmé. Rechargez les réglages avant de réessayer.", "Save not confirmed. Reload the settings before trying again.")); }
    finally { setBusy(false); }
  }

  async function probe() {
    if (!saved?.settings || changed || disabled || busy) return;
    setBusy(true);
    setNotice("");
    try {
      const response = await fetch(path + "/verify-transport", { method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "If-Match": saved.revision, ...(token ? { Authorization: `Bearer ${token}` } : {}) } });
      const result = await response.json();
      if (!response.ok || result.organizationId !== organizationId || result.hubId !== hubId ||
          result.revision !== saved.revision || result.protocol !== "radius/1.1" || result.verified !== true) throw new Error();
      setNotice(t("Transport RADIUS/1.1 vérifié en TLS mutuel.", "RADIUS/1.1 transport verified over mutual TLS."));
    } catch { setNotice(t("Le transport n’a pas pu être confirmé. Vérifiez le serveur, ses certificats et la prise en charge de RADIUS/1.1.", "Transport was not confirmed. Check the server, certificates and RADIUS/1.1 support.")); }
    finally { setBusy(false); }
  }

  function submit(event: FormEvent) { event.preventDefault(); if (ready && changed) void save(draft); }
  const update = (input: Partial<Settings>) => { setNotice(""); setDraft(current => ({ ...current, ...input })); };
  return <section className="ad-directory-settings">
    <h4>{t("Fournisseur RADIUS", "RADIUS provider")}</h4>
    <p>{t("Configurez et testez la liaison TLS mutuelle avec un fournisseur compatible RADIUS/1.1.", "Configure and verify a mutual TLS connection to a RADIUS/1.1 provider.")}</p>
    {saved && <form onSubmit={submit}><fieldset disabled={disabled || busy}>
      <label>{t("Serveur RADIUS", "RADIUS server")}<input required value={draft.host} maxLength={253} onChange={event => update({ host: event.target.value })}/></label>
      <label>{t("Port TLS", "TLS port")}<input required type="number" min={1} max={65535} value={draft.port || ""} onChange={event => update({ port: Number(event.target.value) })}/></label>
      <label>{t("Identifiant NAS", "NAS identifier")}<input required value={draft.nasIdentifier} maxLength={253} onChange={event => update({ nasIdentifier: event.target.value })}/></label>
      <label>{t("Certificat du serveur VPN auprès du fournisseur", "VPN server certificate presented to the provider")}
        <select required value={draft.clientCertificateId} onChange={event => update({ clientCertificateId: event.target.value })}>
          <option value="">{identities === null ? t("Inventaire indisponible", "Inventory unavailable") : t("Choisir un certificat", "Select a certificate")}</option>
          {draft.clientCertificateId && !selected && <option value={draft.clientCertificateId}>{t("Certificat enregistré indisponible", "Saved certificate unavailable")}</option>}
          {identities?.map(identity => <option key={identity.id} value={identity.id}>{identity.subject} · {new Date(identity.expiresAt).toLocaleDateString()}</option>)}
        </select>
      </label>
      <button type="submit" disabled={!ready || !changed}>{t("Enregistrer le fournisseur", "Save provider")}</button>
    </fieldset></form>}
    {saved?.settings && <div className="ecw-actions">
      <button type="button" disabled={disabled || busy || changed} onClick={() => void probe()}>{t("Tester le transport", "Verify transport")}</button>
      <button type="button" disabled={disabled || busy} onClick={() => {
        if (window.confirm(t("Retirer la configuration RADIUS de ce hub ?", "Remove RADIUS configuration from this hub?"))) void save(null);
      }}>{t("Retirer le fournisseur", "Remove provider")}</button>
    </div>}
    {notice && <p role="status">{notice}</p>}
    <button type="button" disabled={busy} onClick={() => setRefresh(value => value + 1)}>{t("Relire les réglages RADIUS", "Reload RADIUS settings")}</button>
  </section>;
}
