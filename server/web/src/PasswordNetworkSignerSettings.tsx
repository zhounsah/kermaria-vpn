import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";

type Source = "disabled" | "commercial_native" | "dedicated_ssl";
type Settings = {
  revision: number;
  organizationId: string;
  source: Source;
  certificateSha256: string | null;
  nativeConfigured: boolean;
  nativeAvailable: boolean;
  signerAvailable: boolean;
  publicKeySha256: string | null;
};

function isFingerprint(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/i.test(value);
}

function readSettings(value: unknown, organizationId: string): Settings {
  const entry = value as Partial<Settings> | null;
  if (!entry || entry.organizationId !== organizationId || typeof entry.revision !== "number" ||
      !Number.isSafeInteger(entry.revision) || entry.revision < 0 ||
      !["disabled", "commercial_native", "dedicated_ssl"].includes(entry.source ?? "") ||
      (entry.source === "dedicated_ssl" ? !isFingerprint(entry.certificateSha256) : entry.certificateSha256 !== null) ||
      typeof entry.nativeConfigured !== "boolean" || typeof entry.nativeAvailable !== "boolean" ||
      typeof entry.signerAvailable !== "boolean" ||
      (entry.signerAvailable ? !isFingerprint(entry.publicKeySha256) : entry.publicKeySha256 !== null)) {
    throw new Error("password_grant_signer_response_invalid");
  }
  return entry as Settings;
}

export default function PasswordNetworkSignerSettings({ organizationId, token, disabled, onEditingChange }: {
  organizationId: string; token?: string; disabled: boolean; onEditingChange: (editing: boolean) => void;
}) {
  const { t } = useLanguage();
  const [settings, setSettings] = useState<Settings | null>(null);
  const [source, setSource] = useState<Source>("disabled");
  const [certificate, setCertificate] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const path = `/api/v1/policy-authoring/password-network-signer/${encodeURIComponent(organizationId)}`;
  const dirty = settings !== null && (settings.source !== source || (settings.certificateSha256 ?? "") !== certificate);

  useEffect(() => {
    onEditingChange(dirty || busy);
    return () => onEditingChange(false);
  }, [busy, dirty, onEditingChange]);

  useEffect(() => {
    const request = new AbortController();
    setBusy(true);
    setError("");
    void fetch(path, { signal: request.signal, cache: "no-store", credentials: "same-origin",
      headers: token ? { Authorization: `Bearer ${token}` } : {} }).then(async response => {
      if (!response.ok) throw new Error(String(response.status));
      const current = readSettings(await response.json(), organizationId);
      if (request.signal.aborted) return;
      setSettings(current);
      setSource(current.source);
      setCertificate(current.certificateSha256 ?? "");
      setReason("");
    }).catch(() => {
      if (!request.signal.aborted) setError(t("Le réglage du signataire L3 est indisponible.", "L3 signer settings are unavailable."));
    }).finally(() => { if (!request.signal.aborted) setBusy(false); });
    return () => request.abort();
  }, [organizationId, path, refresh, t, token]);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!settings || disabled || busy || !dirty || reason.trim().length < 3) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(path, {
        method: "PUT", cache: "no-store", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "If-Match": String(settings.revision),
          ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders(reason.trim()) },
        body: JSON.stringify({ source, certificateSha256: source === "dedicated_ssl" ? certificate : null })
      });
      if (!response.ok) throw new Error(String(response.status));
      const updated = readSettings(await response.json(), organizationId);
      if (updated.revision !== settings.revision + 1 || updated.source !== source ||
          updated.certificateSha256 !== (source === "dedicated_ssl" ? certificate.toUpperCase() : null))
        throw new Error("password_grant_signer_update_unconfirmed");
      setSettings(updated);
      setCertificate(updated.certificateSha256 ?? "");
      setReason("");
    } catch {
      setSettings(null);
      setError(t("Modification refusée ou résultat inconnu. Rechargez le réglage avant de réessayer.",
        "The change was refused or its outcome is unknown. Reload the setting before trying again."));
    } finally { setBusy(false); }
  }

  return <section className="ad-directory-settings">
    <h4>{t("Signature des droits L3 Password et AD", "Signing Password and AD L3 rights")}</h4>
    {error && <p className="ecw-error" role="alert">{error}</p>}
    {settings && <form onSubmit={save}><fieldset disabled={disabled || busy}>
      <label>{t("Source du signataire", "Signer source")}
        <select value={source} onChange={event => {
          setSource(event.target.value as Source);
          setCertificate(event.target.value === "dedicated_ssl" ? settings.certificateSha256 ?? "" : "");
        }}>
          <option value="disabled">{t("Transit signé désactivé", "Signed transit disabled")}</option>
          <option value="commercial_native" disabled={!settings.nativeAvailable}>
            {t("Signataire du courtier commercial", "Commercial broker signer")}
          </option>
          <option value="dedicated_ssl" disabled={settings.nativeConfigured}>
            {t("Signataire SSL dédié", "Dedicated SSL signer")}
          </option>
        </select>
      </label>
      {source === "dedicated_ssl" && <label>{t("Empreinte SHA-256 du certificat de signature", "SHA-256 of the signing certificate")}
        <input value={certificate} onChange={event => setCertificate(event.target.value.trim())} required maxLength={64} pattern="[0-9A-Fa-f]{64}" />
      </label>}
      {settings.source !== "disabled" && (settings.signerAvailable
        ? <p>{t("Empreinte SHA-256 de la clé publique à vérifier à l’import", "Public key SHA-256 to verify during import")}
          <br /><code>{settings.publicKeySha256}</code></p>
        : <p role="status">{t("Signataire sélectionné indisponible. Le transit est refusé.", "The selected signer is unavailable. Transit is denied.")}</p>)}
      <label>{t("Motif du changement", "Reason for change")}
        <input value={reason} onChange={event => setReason(event.target.value)} required minLength={3} maxLength={200} />
      </label>
      <button type="submit" disabled={!dirty || reason.trim().length < 3}>{t("Enregistrer le signataire", "Save signer")}</button>
    </fieldset></form>}
    <button type="button" disabled={busy} onClick={() => setRefresh(value => value + 1)}>{t("Recharger le signataire", "Reload signer")}</button>
  </section>;
}
