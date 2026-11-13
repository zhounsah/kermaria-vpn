import { useEffect, useMemo, useState, type FormEvent } from "react";
import { NetworkAccessRequests, validateNetworkAccess, type NetworkAccessSnapshot } from "./networkAccessApi";

export function NetworkAccessSection({ csrf, canManage }: { csrf: string; canManage: boolean }) {
  const api = useMemo(() => new NetworkAccessRequests(csrf), [csrf]);
  const [data, setData] = useState<NetworkAccessSnapshot | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [loadError, setLoadError] = useState("");
  useEffect(() => {
    let active = true;
    setData(null); setLoadError("");
    void api.read().then(value => { if (active) setData(value); }).catch(() => { if (active) setLoadError("Configuration réseau indisponible. Réessayez ultérieurement."); });
    return () => { active = false; };
  }, [api]);

  function edit(change: (current: NetworkAccessSnapshot) => NetworkAccessSnapshot) {
    api.invalidate(); setMessage(""); setData(current => current ? change(current) : null);
  }
  async function save(event: FormEvent) {
    event.preventDefault();
    if (!data || busy || !canManage) return;
    const validation = validateNetworkAccess(data);
    if (validation) { setMessage(validation); return; }
    setBusy(true); setMessage("");
    try { setData(await api.save(data, reason)); setMessage("Droits enregistrés, application réseau non confirmée"); }
    catch (error) { setMessage(error instanceof Error ? error.message : "Enregistrement indisponible : réessayez."); }
    finally { setBusy(false); }
  }
  return <section className="panel" aria-labelledby="network-access-title">
    <h2 id="network-access-title">Accès aux réseaux</h2>
    <p>Ces droits décrivent le catalogue et les affectations. Leur application réseau n’est pas confirmée.</p>
    {loadError && <p role="alert">{loadError}</p>}
    {!data && !loadError && <p>Chargement de la configuration…</p>}
    {data && <form onSubmit={event => void save(event)} noValidate>
      <p>Révision {data.revision} — {data.status === "configured_not_applied" ? "Droits enregistrés, application réseau non confirmée" : "Configuration non initialisée"}</p>
      {!canManage && <p>Consultation seule : seuls les administrateurs peuvent modifier les droits.</p>}
      {message && <p role="status">{message}</p>}
      <fieldset disabled={!canManage || busy}>
        <legend>Configuration des droits</legend>
        <h3>Réseaux</h3>
        <div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Nom</th><th>VLAN</th><th>Préfixe IPv4 privé</th><th>Action</th></tr></thead><tbody>
          {data.networks.map((network, i) => <tr key={i}>
            <td><input aria-label={`Identifiant réseau ${i + 1}`} value={network.id} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, networks: c.networks.map((n, j) => j === i ? { ...n, id: value } : n) })); }} /></td>
            <td><input aria-label={`Nom réseau ${i + 1}`} value={network.name} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, networks: c.networks.map((n, j) => j === i ? { ...n, name: value } : n) })); }} /></td>
            <td><input aria-label={`VLAN réseau ${i + 1}`} type="number" min="1" max="4094" value={Number.isNaN(network.vlanId) ? "" : network.vlanId} onChange={e => { const value = e.currentTarget.valueAsNumber; edit(c => ({ ...c, networks: c.networks.map((n, j) => j === i ? { ...n, vlanId: value } : n) })); }} /></td>
            <td><input aria-label={`Préfixe réseau ${i + 1}`} value={network.prefixIPv4} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, networks: c.networks.map((n, j) => j === i ? { ...n, prefixIPv4: value } : n) })); }} /></td>
            <td><button type="button" onClick={() => edit(c => ({ ...c, networks: c.networks.filter((_, j) => j !== i) }))}>Supprimer</button></td>
          </tr>)}
        </tbody></table></div>
        <button type="button" onClick={() => edit(c => ({ ...c, networks: [...c.networks, { id: "", name: "", vlanId: NaN, prefixIPv4: "" }] }))}>Ajouter un réseau</button>
        <h3>Profils</h3>
        <div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Nom</th><th>Réseaux autorisés</th><th>Action</th></tr></thead><tbody>
          {data.profiles.map((profile, i) => <tr key={i}>
            <td><input aria-label={`Identifiant profil ${i + 1}`} value={profile.id} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, profiles: c.profiles.map((p, j) => j === i ? { ...p, id: value } : p) })); }} /></td>
            <td><input aria-label={`Nom profil ${i + 1}`} value={profile.name} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, profiles: c.profiles.map((p, j) => j === i ? { ...p, name: value } : p) })); }} /></td>
            <td><label><input type="checkbox" checked={profile.allNetworks} onChange={e => { const checked = e.currentTarget.checked; edit(c => ({ ...c, profiles: c.profiles.map((p, j) => j === i ? { ...p, allNetworks: checked, networkIds: [] } : p) })); }} /> Tous les réseaux du catalogue</label>
              <p>Limité au catalogue enregistré ; ne donne pas accès à Internet.</p>
              {data.networks.map((network, n) => <label key={n}><input type="checkbox" disabled={profile.allNetworks || !network.id} checked={profile.networkIds.includes(network.id)} onChange={e => { const checked = e.currentTarget.checked; edit(c => ({ ...c, profiles: c.profiles.map((p, j) => j === i ? { ...p, networkIds: checked ? [...p.networkIds, network.id] : p.networkIds.filter(id => id !== network.id) } : p) })); }} /> {network.name || network.id || "Réseau sans identifiant"}</label>)}
            </td><td><button type="button" onClick={() => edit(c => ({ ...c, profiles: c.profiles.filter((_, j) => j !== i) }))}>Supprimer</button></td>
          </tr>)}
        </tbody></table></div>
        <button type="button" onClick={() => edit(c => ({ ...c, profiles: [...c.profiles, { id: "", name: "", allNetworks: false, networkIds: [] }] }))}>Ajouter un profil</button>
        <h3>Affectations</h3>
        <div className="table-wrap"><table><thead><tr><th>Client</th><th>Certificat SHA-256 (hexadécimal)</th><th>Profil</th><th>Action</th></tr></thead><tbody>
          {data.assignments.map((assignment, i) => <tr key={i}>
            <td><input aria-label={`Client affectation ${i + 1}`} value={assignment.clientId} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, assignments: c.assignments.map((a, j) => j === i ? { ...a, clientId: value } : a) })); }} /></td>
            <td><input aria-label={`Certificat affectation ${i + 1}`} value={assignment.certificateSha256} maxLength={64} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, assignments: c.assignments.map((a, j) => j === i ? { ...a, certificateSha256: value } : a) })); }} /></td>
            <td><select aria-label={`Profil affectation ${i + 1}`} value={assignment.profileId} onChange={e => { const value = e.currentTarget.value; edit(c => ({ ...c, assignments: c.assignments.map((a, j) => j === i ? { ...a, profileId: value } : a) })); }}><option value="">Sélectionner</option>{data.profiles.filter(p => p.id).map((p, j) => <option key={j} value={p.id}>{p.name || p.id}</option>)}</select></td>
            <td><button type="button" onClick={() => edit(c => ({ ...c, assignments: c.assignments.filter((_, j) => j !== i) }))}>Supprimer</button></td>
          </tr>)}
        </tbody></table></div>
        <button type="button" onClick={() => edit(c => ({ ...c, assignments: [...c.assignments, { clientId: "", certificateSha256: "", profileId: "" }] }))}>Ajouter une affectation</button>
        <label>Motif obligatoire<input value={reason} minLength={3} maxLength={200} onChange={e => { api.invalidate(); setMessage(""); setReason(e.currentTarget.value); }} /></label>
        <button type="submit">Enregistrer</button>
      </fieldset>
    </form>}
  </section>;
}

export default NetworkAccessSection;
