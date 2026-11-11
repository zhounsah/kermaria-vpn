import { useState } from "react";

type Row = Record<string, unknown>;
type Draft = Row & { revision: number; adapters: Row[]; profiles: Row[]; permissions: Row; always_on_profile_id: string | null };

function normalizeMac(value: string) {
  return value.toUpperCase().replace(/[:\s-]/g, "");
}
function parse(value: string): Draft | null {
  try {
    const d = JSON.parse(value) as Draft;
    return d && Number.isSafeInteger(d.revision) && Array.isArray(d.adapters) && Array.isArray(d.profiles) &&
      d.adapters.every(row => row && typeof row.id === "string" && typeof row.name === "string" && ["l2", "l3"].includes(String(row.kind))) &&
      d.profiles.every(row => row && typeof row.id === "string" && typeof row.name === "string" && row.network && typeof row.network === "object") &&
      d.permissions && typeof d.permissions === "object" ? d : null;
  } catch { return null; }
}

// The server remains authoritative for scope, revisions, rights and network admission.
export function ManagedConfigurationEditor({ value, onChange, disabled, currentRevision }: {
  value: string; onChange: (value: string) => void; disabled: boolean; currentRevision: number;
}) {
  const draft = parse(value);
  if (!draft) return <p>Chargez un brouillon valide pour afficher le formulaire.</p>;
  const update = (next: Draft) => onChange(JSON.stringify(next, null, 2));
  const changeAdapter = (id: unknown, changes: Row) => update({ ...draft,
    adapters: draft.adapters.map(row => row.id === id ? { ...row, ...changes } : row) });
  const changeProfile = (id: unknown, changes: Row) => update({ ...draft,
    profiles: draft.profiles.map(row => row.id === id ? { ...row, ...changes } : row) });
  return <fieldset disabled={disabled}>
    <legend>Cartes et profils du poste</legend>
    <p>Ces modifications préparent une configuration. Publiez-la, puis demandez son application au poste.</p>
    <label>Révision <input type="number" min={currentRevision + 1} step={1} value={draft.revision}
      onChange={event => update({ ...draft, revision: event.target.valueAsNumber })} /></label>
    <button type="button" className="secondary" onClick={() => update({ ...draft, revision: Math.max(currentRevision + 1, draft.revision + 1) })}>Préparer la prochaine révision</button>
    {draft.adapters.map(card => <fieldset key={String(card.id)}>
      <legend>Carte {String(card.kind).toUpperCase()}</legend>
      <label>Nom <input value={String(card.name)} maxLength={127} onChange={event => changeAdapter(card.id, { name: event.target.value })} /></label>
      <label>Adresse MAC choisie <input value={String(card.mac_hex ?? "")} maxLength={17}
        placeholder="00FF4BE5D8FC" disabled={Number(card.generation) <= currentRevision}
        onChange={event => changeAdapter(card.id, { mac_hex: normalizeMac(event.target.value) || null })} /></label>
      <p>12 chiffres hexadecimaux, unicast et non nuls. Aucun prefixe 02 impose.
        Une carte deja publiee doit etre recreee pour changer son identite MAC.</p>
      <p>Identité {String(card.id)} · génération {String(card.generation)}</p>
      <button type="button" className="secondary" disabled={draft.profiles.some(profile => profile.adapter_id === card.id)}
        onClick={() => update({ ...draft, adapters: draft.adapters.filter(row => row.id !== card.id) })}>Retirer la carte</button>
      {draft.profiles.some(profile => profile.adapter_id === card.id) ? <p>Réaffectez ou retirez ses profils avant de retirer cette carte.</p> : null}
    </fieldset>)}
    {(["l3", "l2"] as const).map(kind => <button type="button" key={kind} className="secondary" onClick={() => update({ ...draft,
      revision: Math.max(draft.revision, currentRevision + 1),
      adapters: [...draft.adapters, { id: crypto.randomUUID(), generation: Math.max(draft.revision, currentRevision + 1), name: `Carte VPN ${kind.toUpperCase()} ${draft.adapters.length + 1}`, kind }]
    })}>Ajouter une carte {kind.toUpperCase()}</button>)}
    {draft.profiles.map(profile => {
      const network = profile.network as Row;
      const setNetwork = (changes: Row) => changeProfile(profile.id, { network: { ...network, ...changes } });
      return <fieldset key={String(profile.id)}><legend>Profil</legend>
        <label>Nom <input value={String(profile.name)} maxLength={127} onChange={event => changeProfile(profile.id, { name: event.target.value })} /></label>
        <label>Profil d’accès provisionné <input value={String(profile.access_profile_id ?? "")} onChange={event => changeProfile(profile.id, { access_profile_id: event.target.value })} /></label>
        <label>Carte compatible <select value={String(profile.adapter_id ?? "")} onChange={event => changeProfile(profile.id, { adapter_id: event.target.value })}>
          <option value="">Choisir une carte</option>
          {draft.adapters.filter(card => card.kind === profile.kind).map(card => <option key={String(card.id)} value={String(card.id)}>{String(card.name)}</option>)}
        </select></label>
        <label>Adressage <select value={String(network.address_mode)} onChange={event => setNetwork(event.target.value === "dhcp"
          ? { address_mode: "dhcp", addresses: [], routes: [], dns_servers: [] } : { address_mode: event.target.value })}>
          {profile.kind === "l2" ? <><option value="dhcp">DHCP</option><option value="static">Statique</option></> : <option value="assigned">Assigné par le profil autorisé</option>}
        </select></label>
        {network.address_mode !== "dhcp" ? <>
          <NetworkList label="Adresses avec préfixe" value={network.addresses} onChange={addresses => setNetwork({ addresses })} />
          <NetworkList label="Routes autorisées" value={network.routes} onChange={routes => setNetwork({ routes })} />
          <NetworkList label="Serveurs DNS" value={network.dns_servers} onChange={dns_servers => setNetwork({ dns_servers })} />
        </> : null}
        {profile.kind === "l3" ? <label><input type="checkbox" checked={Array.isArray(profile.allowed_traffic_modes) && profile.allowed_traffic_modes.includes("full_tunnel")}
          onChange={event => changeProfile(profile.id, { allowed_traffic_modes: event.target.checked ? ["allowed_networks", "full_tunnel"] : ["allowed_networks"],
            default_traffic_mode: "allowed_networks" })} /> Autoriser Tout Internet IPv4, sous réserve des droits du relais</label> : null}
        <button type="button" className="secondary" onClick={() => update({ ...draft, profiles: draft.profiles.filter(row => row.id !== profile.id),
          always_on_profile_id: draft.always_on_profile_id === profile.id ? null : draft.always_on_profile_id })}>Retirer le profil</button>
      </fieldset>;
    })}
    {(["l3", "l2"] as const).map(kind => <button type="button" key={kind} className="secondary" disabled={!draft.adapters.some(card => card.kind === kind)}
      onClick={() => update({ ...draft, profiles: [...draft.profiles, { id: crypto.randomUUID(), name: `Accès ${kind.toUpperCase()}`, kind,
        adapter_id: draft.adapters.find(card => card.kind === kind)?.id, access_profile_id: "", network: { address_mode: kind === "l2" ? "dhcp" : "assigned", addresses: [], routes: [], dns_servers: [] },
        allowed_traffic_modes: ["allowed_networks"], default_traffic_mode: "allowed_networks" }] })}>Ajouter un profil {kind.toUpperCase()}</button>)}
    <label>Always On machine <select value={draft.always_on_profile_id ?? ""} onChange={event => update({ ...draft, always_on_profile_id: event.target.value || null })}>
      <option value="">Désactivé</option>{draft.profiles.map(profile => <option key={String(profile.id)} value={String(profile.id)}>{String(profile.name)}</option>)}
    </select></label>
    <fieldset><legend>Délégations locales</legend>{[
      ["use_vpn", "Utiliser le VPN"], ["select_traffic_mode", "Choisir le mode de trafic"], ["manage_adapters", "Gérer les cartes"],
      ["manage_profiles_and_assignments", "Gérer les profils et affectations"], ["manage_always_on", "Gérer Always On"]
    ].map(([key, label]) => <label key={key}><input type="checkbox" checked={draft.permissions[key] === true}
      onChange={event => update({ ...draft, permissions: { ...draft.permissions, [key]: event.target.checked } })} /> {label}</label>)}</fieldset>
  </fieldset>;
}

function NetworkList({ label, value, onChange }: { label: string; value: unknown; onChange: (value: string[]) => void }) {
  const canonical = Array.isArray(value) ? value.join(", ") : "";
  const [editing, setEditing] = useState<{ source: string; text: string } | null>(null);
  return <label>{label}<input value={editing?.source === canonical ? editing.text : canonical}
    onChange={event => {
      const text = event.target.value;
      const parsed = text.split(/[,\n]+/).map(item => item.trim()).filter(Boolean);
      setEditing({ source: parsed.join(", "), text });
      onChange(parsed);
    }} onBlur={() => setEditing(null)} /></label>;
}
