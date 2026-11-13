import { useState, type FormEvent } from "react";
import { UpdateRequestError, type AutomaticPolicy, type AutomaticPolicyState } from "./updateApi";
import type { UpdateClient, UpdateRelease } from "./UpdatePanel";

type Props = {
  state: AutomaticPolicyState; revision: number | null; releases: UpdateRelease[]; clients: UpdateClient[];
  targetsAvailable: boolean; canManage: boolean;
  action: (policy: AutomaticPolicy, reason: string) => Promise<void>; refresh: () => Promise<void>;
};

export function AutomaticPolicyPanel({ state, revision, releases, clients, targetsAvailable, canManage, action, refresh }: Props) {
  const [version, setVersion] = useState("");
  const [selected, setSelected] = useState<string[]>([]);
  const [expiry, setExpiry] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [stale, setStale] = useState(false);
  const [message, setMessage] = useState("");
  const reasonValid = reason.trim().length >= 3 && reason.trim().length <= 200 && !/[\x00-\x1f\x7f]/.test(reason.trim());
  const available = state.kind !== "unavailable" && !stale;
  const canConfigure = canManage && !busy && available && targetsAvailable && revision !== null && releases.length > 0;

  async function submit(policy: AutomaticPolicy) {
    if (busy || !canManage || !available || !reasonValid) return;
    setBusy(true); setMessage("");
    try {
      await action(policy, reason.trim());
      try {
        await refresh(); setStale(false);
        setMessage("Décision enregistrée. La remise et l’installation restent soumises aux contrôles machine.");
      } catch {
        setStale(true); setMessage("Décision enregistrée ; actualisation de l’état impossible. Actualisez avant une nouvelle action.");
      }
    } catch (error) {
      const detail = error instanceof UpdateRequestError && error.status === 403 ? "Accès refusé." :
        error instanceof UpdateRequestError && error.status === 409 ? "Politique refusée ou conflit avec l’état courant." :
        error instanceof UpdateRequestError && error.status === 503 ? "Service ou autorité indisponible." :
        "La décision n’a pas été confirmée.";
      setMessage(`${detail} Vérifiez l’état avant de réessayer.`);
      try { await refresh(); setStale(false); } catch { setStale(true); }
    } finally { setBusy(false); }
  }
  function configure(event: FormEvent) {
    event.preventDefault();
    const expires = Date.parse(expiry), now = Date.now();
    if (!canConfigure || !reasonValid || !releases.some(r => r.version === version) || !selected.length || selected.length > 1024 ||
        selected.some(id => !clients.some(c => c.id === id)) || !Number.isFinite(expires) || expires <= now || expires > now + 30 * 86400000) return;
    void submit({ enabled: true, catalogRevision: revision!, version, clients: selected, expiresAt: new Date(expires).toISOString() });
  }
  function disable() {
    if (!canManage || busy || !available || state.kind !== "recorded" || !state.policy.enabled || !reasonValid) return;
    void submit({ enabled: false, catalogRevision: 0, version: "", clients: [], expiresAt: "0001-01-01T00:00:00Z" });
  }
  const recorded = state.kind === "recorded" ? state.policy : null;
  return <section className="automatic-policy" aria-labelledby="automatic-update-title">
    <h3 id="automatic-update-title">Mise à jour automatique</h3>
    <p>Une politique explicite autorise une version publiée pour les postes nommés. La décision ne prouve aucune remise ni installation.</p>
    {stale && <p>Dernier état connu : actualisation nécessaire.</p>}
    {state.kind === "unavailable" ? <p>État de la politique indisponible.</p> : state.kind === "absent" ? <p>Aucune politique enregistrée.</p> :
      recorded?.enabled ? <div><p>Politique activée enregistrée{Date.parse(recorded.expiresAt) <= Date.now() ? " · expirée" : ""}.</p>
        <p>Révision {recorded.catalogRevision} · version {recorded.version} · échéance {new Date(recorded.expiresAt).toLocaleString("fr-FR")}</p>
        <p>Postes autorisés : {recorded.clients.join(", ")}.</p></div> : <p>Politique désactivée enregistrée.</p>}
    {message && <p role="status">{message}</p>}
    {stale && <button type="button" className="secondary" disabled={busy} onClick={() => {
      setBusy(true); void refresh().then(() => { setStale(false); setMessage("État actualisé."); }).catch(() => setMessage("État indisponible ; réessayez." )).finally(() => setBusy(false));
    }}>Actualiser la politique</button>}
    {!targetsAvailable && <p>Liste des postes indisponible ; configuration suspendue.</p>}
    {revision === null && <p>Catalogue courant indisponible ; configuration suspendue.</p>}
    {releases.length === 0 && <p>Aucune version publiée disponible pour cette politique.</p>}
    <form onSubmit={configure}>
      <p>Révision du catalogue courant : {revision ?? "indisponible"}.</p>
      <label>Version automatique<select value={version} onChange={e => setVersion(e.currentTarget.value)} disabled={!canConfigure} required>
        <option value="">Sélectionner</option>{releases.map(r => <option key={r.version} value={r.version}>{r.version}</option>)}
      </select></label>
      <fieldset disabled={!canConfigure}><legend>Postes autorisés pour la mise à jour automatique</legend>
        {clients.length ? clients.map(client => <label key={client.id}><input type="checkbox" checked={selected.includes(client.id)} onChange={e => {
          const checked = e.currentTarget.checked; setSelected(old => checked ? [...old, client.id] : old.filter(id => id !== client.id));
        }} />{client.id} · {client.state}</label>) : <p>{targetsAvailable ? "Aucun poste disponible." : "Postes indisponibles."}</p>}
      </fieldset>
      <label>Expiration de la politique<input type="datetime-local" value={expiry} onChange={e => setExpiry(e.currentTarget.value)} disabled={!canConfigure} required /></label>
      <label>Motif de la politique automatique<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} disabled={!canManage || busy} required /></label>
      <button className="primary" type="submit" disabled={!canConfigure || !reasonValid || !selected.length || !version || !expiry}>Enregistrer la politique automatique</button>
    </form>
    <button type="button" className="secondary" onClick={disable} disabled={!canManage || busy || !available || !recorded?.enabled || !reasonValid}>Désactiver la politique automatique</button>
  </section>;
}
