import { useState, type FormEvent } from "react";
import { useLanguage } from "./i18n";
import type { LocalAccount, LocalGroup, LocalRules } from "./localHubAccountApi";

export type HubAuthentication = "radius" | "password" | "certificate_password" | "signed_certificate";
export type ClientCertificateAuthority = { sha256: string; subject: string };

export type HubAccountChange = LocalRules & {
  username: string;
  fullName?: string | null;
  description?: string | null;
  enabled: boolean;
  groupIds: string[];
  password?: string;
  authenticationType?: HubAuthentication;
  radiusUsername?: string | null;
  clientCertificateSha256?: string;
  clientCertificateDerBase64?: string;
  signedCertificate?: { authoritySha256: string; commonName: string };
};

export default function HubAccountEditor({ account, groups, authentication, disabled, defaultGroupId, automaticActivation, defaultEthernetVlan,
  authority, onReadCertificate, onSave }: {
  account: LocalAccount | null;
  groups: LocalGroup[];
  authentication: HubAuthentication;
  disabled: boolean;
  defaultGroupId: string | null;
  automaticActivation: boolean;
  defaultEthernetVlan: number | null;
  authority: ClientCertificateAuthority | null;
  onReadCertificate: (file: File) => Promise<{ sha256: string; derBase64: string }>;
  onSave: (change: HubAccountChange, activate: boolean) => Promise<void>;
}) {
  const { t } = useLanguage();
  const radius = authentication === "radius";
  const combined = authentication === "certificate_password";
  const signed = authentication === "signed_certificate";
  const previousAuthority = account?.signedCertificate?.authoritySha256;
  const [authoritySha256, setAuthoritySha256] = useState(previousAuthority ?? authority?.sha256 ?? "");
  const [username, setUsername] = useState(account?.username ?? "");
  const [enabled, setEnabled] = useState(account?.enabled ?? true);
  const [groupIds, setGroupIds] = useState(account?.groupIds ?? (defaultGroupId ? [defaultGroupId] : []));
  const [rules, setRules] = useState<LocalRules>({
    allowModes: account?.allowModes ?? (defaultEthernetVlan !== null ? ["l2"] : []),
    denyModes: account?.denyModes ?? []
  });
  const [error, setError] = useState("");
  const [certificate, setCertificate] = useState(account?.clientCertificateSha256 ?? "");
  const [certificateDer, setCertificateDer] = useState<string>();
  const [importing, setImporting] = useState(false);
  const usesOnlyDefaultGroup = !account && !!defaultGroupId && groupIds.length === 1 && groupIds[0] === defaultGroupId &&
    rules.allowModes.length === 0 && rules.denyModes.length === 0;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || importing || combined && !certificate) return;
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(username)) {
      setError(t("L’identifiant doit contenir de 1 à 64 lettres, chiffres, points, tirets ou underscores.", "The username must contain 1 to 64 letters, digits, periods, hyphens or underscores."));
      return;
    }
    const fields = new FormData(event.currentTarget);
    const password = String(fields.get("password") ?? "");
    const confirmation = String(fields.get("confirmation") ?? "");
    const fullName = String(fields.get("fullName") ?? "").trim() || null;
    const description = String(fields.get("description") ?? "").trim() || null;
    const radiusUsername = String(fields.get("radiusUsername") ?? "").trim() || null;
    const commonName = String(fields.get("commonName") ?? "").trim();
    if (password !== confirmation) {
      setError(t("Les mots de passe diffèrent.", "The passwords do not match."));
      return;
    }
    if (!radius && !signed && (!account || password !== "") && (password.length < 12 || password.length > 128)) {
      setError(t("Saisissez un mot de passe de 12 à 128 caractères.", "Enter a password of 12 to 128 characters."));
      return;
    }
    setError("");
    if (radiusUsername && new TextEncoder().encode(radiusUsername).length > 253) {
      setError(t("L’identifiant du fournisseur dépasse la taille autorisée.", "The provider username exceeds the maximum size."));
      return;
    }
    if (signed && (!authoritySha256 || !commonName || new TextEncoder().encode(commonName).length > 128)) {
      setError(t("Sélectionnez l’autorité et renseignez le nom commun exact du certificat.",
        "Select the authority and enter the certificate’s exact common name."));
      return;
    }
    await onSave({ username, enabled, groupIds, fullName, description, ...rules,
      ...(password ? { password } : {}),
      ...(radius ? { authenticationType: "radius", radiusUsername } : {}),
      ...(combined ? { authenticationType: "certificate_password", clientCertificateSha256: certificate,
        clientCertificateDerBase64: certificateDer } : {}),
      ...(signed ? { authenticationType: "signed_certificate", signedCertificate: { authoritySha256, commonName } } : {}) },
      !usesOnlyDefaultGroup || automaticActivation);
  }
  async function readCertificate(file?: File) {
    if (!file || importing) return;
    setCertificate("");
    setCertificateDer(undefined);
    setError("");
    setImporting(true);
    try {
      const result = await onReadCertificate(file);
      setCertificate(result.sha256);
      setCertificateDer(result.derBase64);
    }
    catch { setError(t("Choisissez un certificat client public au format DER.", "Choose a DER-encoded public client certificate.")); }
    finally { setImporting(false); }
  }
  return <form onSubmit={event => void submit(event)}>
    <fieldset disabled={disabled || importing}>
      <label>{t("Identifiant", "Username")}<input required readOnly={!!account} autoComplete="off" maxLength={64}
        value={username} onChange={event => setUsername(event.target.value)}/></label>
      {radius ? <label>{t("Identifiant chez le fournisseur (facultatif)", "Provider username (optional)")}
        <input name="radiusUsername" autoComplete="off" maxLength={253} defaultValue={account?.radiusUsername ?? ""}/></label> : signed ? <>
        <label>{t("Autorité du certificat client", "Client certificate authority")}
          <select required value={authoritySha256} onChange={event => setAuthoritySha256(event.target.value)}>
            <option value="">{t("Sélectionnez une autorité", "Select an authority")}</option>
            {authority && <option value={authority.sha256}>{authority.subject}</option>}
            {previousAuthority && previousAuthority !== authority?.sha256 &&
              <option value={previousAuthority}>{t("Autorité précédemment associée", "Previously associated authority")}</option>}
          </select>
        </label>
        <label>{t("Nom commun exact du certificat", "Exact certificate common name")}
          <input name="commonName" required maxLength={128} defaultValue={account?.signedCertificate?.commonName ?? ""}/></label>
      </> : <>
      <label>{account ? t("Nouveau mot de passe (facultatif)", "New password (optional)") : t("Mot de passe", "Password")}
        <input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={128} required={!account}/></label>
      <label>{t("Confirmer le mot de passe", "Confirm password")}
        <input name="confirmation" type="password" autoComplete="new-password" maxLength={128} required={!account}/></label></>}
      {combined && <>
        <label>{t("Certificat client public (DER)", "Public client certificate (DER)")}
          <input type="file" accept=".der,.cer,application/pkix-cert" onChange={event => void readCertificate(event.target.files?.[0])}/></label>
        {certificate && <p role="status">{t("Certificat associé à ce compte.", "Certificate assigned to this account.")}</p>}
      </>}
      {defaultEthernetVlan !== null && <label><input type="checkbox" checked={rules.allowModes.includes("l2")}
        onChange={event => {
          const allowed = event.target.checked;
          setRules(current => ({
            allowModes: [...current.allowModes.filter(mode => mode !== "l2"), ...(allowed ? ["l2" as const] : [])],
            denyModes: current.denyModes.filter(mode => !allowed || mode !== "l2")
          }));
        }}/>{t("Accès Ethernet", "Ethernet access")} · VLAN {defaultEthernetVlan}</label>}
      <details>
        <summary>{t("Informations facultatives", "Optional details")}</summary>
        <label>{t("Nom complet", "Full name")}<input name="fullName" defaultValue={account?.fullName ?? ""} maxLength={128}/></label>
        <label>{t("Description", "Description")}<input name="description" defaultValue={account?.description ?? ""} maxLength={512}/></label>
      </details>
      <details>
        <summary>{t("Groupes et droits du compte", "Account groups and permissions")}</summary>
        <label><input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)}/>{t("Compte activé", "Account enabled")}</label>
        {groups.map(group => <label key={group.id}><input type="checkbox" checked={groupIds.includes(group.id)}
          onChange={event => setGroupIds(current => event.target.checked ? [...current, group.id] : current.filter(id => id !== group.id))}/>{group.name}</label>)}
        {(["l2", "l3"] as const).map(mode => <label key={mode}>{t("Droit", "Permission")} {mode.toUpperCase()}<select
          value={rules.denyModes.includes(mode) ? "deny" : rules.allowModes.includes(mode) ? "allow" : ""}
          onChange={event => {
            const selected = event.target.value;
            setRules(current => ({
              allowModes: [...current.allowModes.filter(value => value !== mode), ...(selected === "allow" ? [mode] : [])],
              denyModes: [...current.denyModes.filter(value => value !== mode), ...(selected === "deny" ? [mode] : [])]
            }));
          }}><option value="">{t("Hérité des groupes", "Inherited from groups")}</option>
          <option value="allow">{t("Autoriser", "Allow")}</option><option value="deny">{t("Refuser", "Deny")}</option>
        </select></label>)}
      </details>
      {error && <p role="alert">{error}</p>}
      <button className="primary" type="submit" disabled={combined && !certificate}>{t("Enregistrer", "Save")}</button>
    </fieldset>
  </form>;
}
