import { useState } from "react";
import { useLanguage } from "./i18n";
import { isObject, type LocalAccount } from "./localHubAccountApi";
import { isLocalPasswordSubject } from "./passwordSubject";

export type NewLocalBindingDraft = {
  subjectId: string;
  portId: string;
  vlanId: string;
  sourceMac: string;
  joinEthernetSegment: boolean;
  routerPortId: string;
  neighborAddress: string;
  fromPorts: number[];
  toPorts: number[];
};

type BasePort = { portId: number; vlanId: number; subjectId?: string; routerAddress?: string };
type Segment = { vlanId: number; bridged: boolean };

export function newLocalBindingRequest(draft: NewLocalBindingDraft) {
  return {
    ...draft, portId: Number(draft.portId), vlanId: Number(draft.vlanId),
    routerPortId: draft.routerPortId ? Number(draft.routerPortId) : null,
    neighborAddress: draft.neighborAddress.trim() || null
  };
}

function bindingTopology(policy: unknown, hubId: string) {
  const rows = (value: unknown) => Array.isArray(value) ? value.filter(isObject) : [];
  const base = isObject(policy) ? policy : {};
  const router = isObject(base.router) ? base.router : {};
  const scoped = (items: unknown) => rows(items).filter(row => row.hubId === hubId);
  const numeric = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value);
  const ports: BasePort[] = [...scoped(base.bindings), ...scoped(base.subjectBindings), ...scoped(router.interfaces)]
    .flatMap(row => numeric(row.portId) && numeric(row.vlanId) ? [{
      portId: row.portId, vlanId: row.vlanId,
      subjectId: typeof row.subjectSid === "string" ? row.subjectSid : undefined,
      routerAddress: typeof row.address === "string" ? row.address : undefined
    }] : []);
  const segments: Segment[] = scoped(base.ethernetSegments).flatMap(row => numeric(row.vlanId)
    ? [{ vlanId: row.vlanId, bridged: isObject(row.bridge) }] : []);
  return { ports, segments };
}

export default function LocalRightsBindingEditor({ hubId, policy, accounts, drafts, onChange }: {
  hubId: string;
  policy: unknown;
  accounts: LocalAccount[];
  drafts: NewLocalBindingDraft[];
  onChange: (drafts: NewLocalBindingDraft[]) => void;
}) {
  const { t } = useLanguage();
  const [selected, setSelected] = useState("");
  const { ports, segments } = bindingTopology(policy, hubId);
  const active = accounts.filter(account => account.enabled && isLocalPasswordSubject(account.subjectId) && account.effective.some(mode => mode.allowed));
  const bound = new Set(ports.flatMap(port => port.subjectId ? [port.subjectId] : []));
  const draftIds = new Set(drafts.map(draft => draft.subjectId));
  const available = active.filter(account => !bound.has(account.subjectId) && !draftIds.has(account.subjectId));
  const usablePorts = ports.filter(port => !port.subjectId || !isLocalPasswordSubject(port.subjectId) || active.some(account => account.subjectId === port.subjectId));

  function add() {
    if (!available.some(account => account.subjectId === selected)) return;
    onChange([...drafts, { subjectId: selected, portId: "", vlanId: "", sourceMac: "", joinEthernetSegment: false,
      routerPortId: "", neighborAddress: "", fromPorts: [], toPorts: [] }]);
    setSelected("");
  }

  function update(subjectId: string, changes: Partial<NewLocalBindingDraft>) {
    onChange(drafts.map(draft => draft.subjectId === subjectId ? { ...draft, ...changes } : draft));
  }

  if (available.length === 0 && drafts.length === 0) return null;
  return <fieldset>
    <legend>{t("Nouvelles liaisons locales", "New local bindings")}</legend>
    {available.length > 0 && <>
      <label>{t("Compte autorisé sans liaison", "Authorized account without a binding")} <select value={selected} onChange={event => setSelected(event.target.value)}>
        <option value="">{t("Choisir", "Choose")}</option>
        {available.map(account => <option key={account.subjectId} value={account.subjectId}>{account.username}</option>)}
      </select></label>
      <button type="button" disabled={!selected} onClick={add}>{t("Ajouter une liaison au brouillon", "Add binding to draft")}</button>
    </>}
    {drafts.map(draft => {
      const account = active.find(item => item.subjectId === draft.subjectId);
      const modes = account?.effective.filter(mode => mode.allowed).map(mode => mode.mode) ?? [];
      const vlan = Number(draft.vlanId);
      const segment = segments.find(item => item.vlanId === vlan);
      const ingress = ports.find(port => port.vlanId === vlan && port.routerAddress);
      const peers = usablePorts.filter(port => port.vlanId === vlan && (!segment || port.routerAddress));
      return <fieldset key={draft.subjectId}>
        <legend>{account?.username ?? draft.subjectId} · {modes.join(" / ").toUpperCase()}</legend>
        <label>{t("Port interne", "Internal port")} <input type="number" min="1" max="4294967295" step="1" required value={draft.portId}
          onChange={event => update(draft.subjectId, { portId: event.target.value })}/></label>
        <label>VLAN <input type="number" min="1" max="4094" step="1" required value={draft.vlanId}
          onChange={event => update(draft.subjectId, { vlanId: event.target.value, joinEthernetSegment: false, routerPortId: "", neighborAddress: "", fromPorts: [], toPorts: [] })}/></label>
        <label>{t("MAC source", "Source MAC")} <input required value={draft.sourceMac} pattern="[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}" placeholder="02:00:00:00:00:01"
          onChange={event => update(draft.subjectId, { sourceMac: event.target.value })}/></label>
        {segment && modes.includes("l2") && <label><input type="checkbox" required checked={draft.joinEthernetSegment}
          onChange={event => update(draft.subjectId, { joinEthernetSegment: event.target.checked })}/>
          {segment.bridged ? t("Raccorder au segment Ethernet existant et à son pont physique", "Join the existing Ethernet segment and its physical bridge")
            : t("Raccorder au segment Ethernet existant", "Join the existing Ethernet segment")}
        </label>}
        {modes.includes("l3") && <>
          <label>{t("Interface de routage du VLAN", "VLAN routing interface")} <select required value={draft.routerPortId}
            onChange={event => update(draft.subjectId, { routerPortId: event.target.value })}>
            <option value="">{t("Choisir", "Choose")}</option>
            {ingress && <option value={ingress.portId}>{ingress.portId} · {ingress.routerAddress}</option>}
          </select></label>
          {vlan > 0 && !ingress && <p>{t("Ce VLAN n’a pas d’interface de routage dans la politique.", "This VLAN has no routing interface in the policy.")}</p>}
          <label>{t("Adresse IPv4 voisine", "Neighbor IPv4 address")} <input required value={draft.neighborAddress}
            onChange={event => update(draft.subjectId, { neighborAddress: event.target.value })}/></label>
          <p>{t("Sélectionnez les deux sens vers le port de routage pour L3.", "Select both directions for the routing port for L3.")}</p>
        </>}
        {peers.length > 0 && <fieldset>
          <legend>{t("Autorisations de trafic avec les ports existants", "Traffic permissions with existing ports")}</legend>
          {peers.map(port => <div key={port.portId}>
            <label><input type="checkbox" checked={draft.toPorts.includes(port.portId)} onChange={event => update(draft.subjectId, {
              toPorts: event.target.checked ? [...draft.toPorts, port.portId] : draft.toPorts.filter(item => item !== port.portId)
            })}/>{t("Compte vers port", "Account to port")} {port.portId}</label>
            <label><input type="checkbox" checked={draft.fromPorts.includes(port.portId)} onChange={event => update(draft.subjectId, {
              fromPorts: event.target.checked ? [...draft.fromPorts, port.portId] : draft.fromPorts.filter(item => item !== port.portId)
            })}/>{t("Port vers compte", "Port to account")} {port.portId}</label>
          </div>)}
        </fieldset>}
        {vlan > 0 && !segment && modes.includes("l2") && draft.fromPorts.length + draft.toPorts.length === 0 &&
          <p>{t("Le trafic L2 de ce port sera refusé tant qu’aucune règle ne l’autorise.", "L2 traffic for this port will be denied until an explicit rule allows it.")}</p>}
        <button type="button" onClick={() => onChange(drafts.filter(item => item.subjectId !== draft.subjectId))}>
          {t("Retirer cette liaison du brouillon", "Remove binding from draft")}
        </button>
      </fieldset>;
    })}
  </fieldset>;
}
