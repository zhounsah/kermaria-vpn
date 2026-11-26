import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { translate, useLanguage } from "./i18n";
import { localHubAccountsPath, localNetworkPath, readLocalHubAccounts, readLocalNetwork, readLocalNetworkSelection,
  type LocalGroup, type LocalNetworkSelection } from "./localHubAccountApi";

export default function HubPasswordNetwork({ organizationId, hubId, token, disabled, onEditingChange }: {
  organizationId: string; hubId: string; token: string; disabled: boolean; onEditingChange: (value: boolean) => void;
}) {
  const { t } = useLanguage();
  const path = localNetworkPath(organizationId, hubId);
  const [selection, setSelection] = useState<LocalNetworkSelection | null>(null);
  const [vlan, setVlan] = useState("");
  const [groups, setGroups] = useState<LocalGroup[]>([]);
  const [group, setGroup] = useState("");
  const [automatic, setAutomatic] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [refresh, setRefresh] = useState(0);
  const changed = selection !== null && (String(selection.vlanId ?? "") !== vlan ||
    (selection.defaultGroupId ?? "") !== group || selection.applyNewAccounts !== automatic);
  function updateSelection(value: LocalNetworkSelection) {
    setSelection(value); setVlan(String(value.vlanId ?? ""));
    setGroup(value.defaultGroupId ?? ""); setAutomatic(value.applyNewAccounts);
  }
  useEffect(() => {
    onEditingChange(changed || busy);
    return () => onEditingChange(false);
  }, [changed, busy, onEditingChange]);
  useEffect(() => {
    const controller = new AbortController();
    void Promise.all([readLocalNetwork(path, token, controller.signal),
      readLocalHubAccounts(localHubAccountsPath(organizationId, hubId), token, controller.signal)]).then(([value, accounts]) => {
      if (!controller.signal.aborted) {
        updateSelection(value);
        setGroups(accounts.groups.filter(item => item.allowModes.includes("l2") && !item.denyModes.includes("l2")));
      }
    }).catch(() => { if (!controller.signal.aborted) setNotice(translate("Réglage réseau indisponible.", "Network settings unavailable.")); });
    return () => controller.abort();
  }, [path, organizationId, hubId, token, refresh]);
  async function save(event: FormEvent) {
    event.preventDefault();
    if (!selection || disabled || busy || !changed) return;
    setBusy(true); setNotice("");
    try {
      const response = await fetch(path, { method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...auditHeaders("Réglage réseau des comptes locaux"),
          ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ expectedRevision: selection.revision, vlanId: vlan === "" ? null : Number(vlan),
          defaultGroupId: group || null, applyNewAccounts: automatic }) });
      if (!response.ok) throw new Error("local_network_conflict");
      updateSelection(readLocalNetworkSelection(await response.json()));
      setNotice(t("Réglage réseau enregistré.", "Network settings saved."));
    } catch {
      setNotice(t("Enregistrement à vérifier. Recharge les réglages avant de réessayer.", "Save could not be confirmed. Reload settings before trying again."));
      setSelection(null);
    } finally { setBusy(false); }
  }
  return <details className="ham">
    <summary>{t("Réseau des comptes locaux", "Local account network")}</summary>
    <p>{t("Choisis le VLAN du segment Ethernet déjà autorisé pour les comptes locaux qui ont un droit L2.",
      "Choose the VLAN of the Ethernet segment already authorized for local accounts with L2 access.")}</p>
    {selection && <form className="ham-actions" onSubmit={event => void save(event)}>
      <label>VLAN<input type="number" min={1} max={4094} value={vlan} disabled={disabled || busy}
        onChange={event => { setVlan(event.target.value); if (!event.target.value) setAutomatic(false); }}/></label>
      <label>{t("Groupe des nouveaux comptes", "Group for new accounts")}<select value={group} disabled={disabled || busy}
        onChange={event => { setGroup(event.target.value); if (!event.target.value) setAutomatic(false); }}>
        <option value="">{t("Aucun groupe par défaut", "No default group")}</option>
        {groups.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
        {group && !groups.some(item => item.id === group) && <option value={group}>{t("Groupe enregistré indisponible", "Saved group unavailable")}</option>}
      </select></label>
      <label><input type="checkbox" checked={automatic} disabled={disabled || busy || !vlan || !groups.some(item => item.id === group)}
        onChange={event => setAutomatic(event.target.checked)}/>
        {t("Appliquer automatiquement les droits du groupe pour les nouveaux comptes.",
          "Automatically apply the group’s permissions for new accounts.")}</label>
      <button className="primary" type="submit" disabled={disabled || busy || !changed}>{t("Enregistrer le réglage réseau", "Save network settings")}</button>
    </form>}
    {notice && <p role="status">{notice}</p>}
    {!selection && notice && <button type="button" className="secondary" onClick={() => { setNotice(""); setRefresh(value => value + 1); }}>{t("Actualiser", "Refresh")}</button>}
  </details>;
}
