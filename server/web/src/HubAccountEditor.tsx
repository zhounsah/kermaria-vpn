import { useState, type FormEvent } from "react";
import { useLanguage } from "./i18n";
import type { LocalAccount, LocalGroup, LocalRules } from "./localHubAccountApi";

export type HubAccountChange = LocalRules & {
  username: string;
  fullName?: string | null;
  description?: string | null;
  enabled: boolean;
  groupIds: string[];
  password?: string;
  authenticationType?: "radius" | "password";
  radiusUsername?: string | null;
};

export default function HubAccountEditor({ account, groups, radius, disabled, defaultGroupId, automaticActivation, defaultEthernetVlan, onSave }: {
  account: LocalAccount | null;
  groups: LocalGroup[];
  radius: boolean;
  disabled: boolean;
  defaultGroupId: string | null;
  automaticActivation: boolean;
  defaultEthernetVlan: number | null;
  onSave: (change: HubAccountChange, activate: boolean) => Promise<void>;
}) {
  const { t } = useLanguage();
  const [username, setUsername] = useState(account?.username ?? "");
  const [enabled, setEnabled] = useState(account?.enabled ?? true);
  const [groupIds, setGroupIds] = useState(account?.groupIds ?? (defaultGroupId ? [defaultGroupId] : []));
  const [rules, setRules] = useState<LocalRules>({
    allowModes: account?.allowModes ?? (defaultEthernetVlan !== null ? ["l2"] : []),
    denyModes: account?.denyModes ?? []
  });
  const [error, setError] = useState("");
  const usesOnlyDefaultGroup = !account && !!defaultGroupId && groupIds.length === 1 && groupIds[0] === defaultGroupId &&
    rules.allowModes.length === 0 && rules.denyModes.length === 0;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled) return;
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
    if (password !== confirmation) {
      setError(t("Les mots de passe diffèrent.", "The passwords do not match."));
      return;
    }
    if (!radius && (!account || password !== "") && (password.length < 12 || password.length > 128)) {
      setError(t("Saisissez un mot de passe de 12 à 128 caractères.", "Enter a password of 12 to 128 characters."));
      return;
    }
    setError("");
    if (radiusUsername && new TextEncoder().encode(radiusUsername).length > 253) {
      setError(t("L’identifiant du fournisseur dépasse la taille autorisée.", "The provider username exceeds the maximum size."));
      return;
    }
    await onSave({ username, enabled, groupIds, fullName, description, ...rules,
      ...(radius ? { authenticationType: "radius", radiusUsername } : password ? { password } : {}) },
      !usesOnlyDefaultGroup || automaticActivation);
  }
  return <form onSubmit={event => void submit(event)}>
    <fieldset disabled={disabled}>
      <label>{t("Identifiant", "Username")}<input required readOnly={!!account} autoComplete="off" maxLength={64}
        value={username} onChange={event => setUsername(event.target.value)}/></label>
      {radius ? <label>{t("Identifiant chez le fournisseur (facultatif)", "Provider username (optional)")}
        <input name="radiusUsername" autoComplete="off" maxLength={253} defaultValue={account?.radiusUsername ?? ""}/></label> : <>
      <label>{account ? t("Nouveau mot de passe (facultatif)", "New password (optional)") : t("Mot de passe", "Password")}
        <input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={128} required={!account}/></label>
      <label>{t("Confirmer le mot de passe", "Confirm password")}
        <input name="confirmation" type="password" autoComplete="new-password" maxLength={128} required={!account}/></label></>}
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
      <button className="primary" type="submit">{t("Enregistrer", "Save")}</button>
    </fieldset>
  </form>;
}
