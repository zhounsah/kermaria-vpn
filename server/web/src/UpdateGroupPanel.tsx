import { useEffect, useState, type FormEvent } from "react";
import { UpdateRequests } from "./updateApi";
import type { UpdateRelease, UpdateSnapshot } from "./UpdatePanel";

type Groups = { schema: string; organization: string; revision: number; expiresAt: string; groups: { id: string; clients: string[] }[] };

export function UpdateGroupPanel({ csrf, organization, canManage, revision, releases, rollouts, refreshStatus }: { csrf: string; organization: string; canManage: boolean; revision: number | null; releases: UpdateRelease[]; rollouts: UpdateSnapshot["rollouts"]; refreshStatus: () => Promise<void> }) {
  const [policy, setPolicy] = useState<File | null>(null), [groups, setGroups] = useState<Groups | null>(null);
  const [group, setGroup] = useState(""), [version, setVersion] = useState(""), [when, setWhen] = useState(""), [reason, setReason] = useState("");
  const [batch, setBatch] = useState(1), [interval, setInterval] = useState(60), [message, setMessage] = useState(""), [busy, setBusy] = useState(false);
  const [requests] = useState(() => new UpdateRequests(csrf, organization));
  async function refresh() {
    const response = await fetch("/api/v1/updates/groups", { cache: "no-store" });
    if (!response.ok) { setGroups(null); return; }
    const value: Groups = await response.json();
    if (!value || value.schema !== "kermaria-update-groups-v1" || value.organization !== organization || !Number.isSafeInteger(value.revision) || value.revision < 1 ||
      !Number.isFinite(Date.parse(value.expiresAt)) || !Array.isArray(value.groups) || value.groups.length > 256 ||
      new Set(value.groups.map(g => g?.id)).size !== value.groups.length ||
      value.groups.some(g => !g || typeof g.id !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(g.id) || !Array.isArray(g.clients) || g.clients.length < 1 || g.clients.length > 1024 || new Set(g.clients).size !== g.clients.length || g.clients.some(c => typeof c !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(c)))) throw new Error("invalid");
    setGroups(value);
  }
  useEffect(() => { void refresh().catch(() => setGroups(null)); }, [organization]);
  async function run(action: () => Promise<void>) {
    if (busy || !canManage || reason.trim().length < 3) return;
    setBusy(true); setMessage("");
    try { await action(); await Promise.all([refresh(), refreshStatus()]); setMessage("Action enregistrée. La livraison et l’installation restent à vérifier."); }
    catch { setMessage("Action refusée ou groupes indisponibles."); }
    finally { setBusy(false); }
  }
  function schedule(event: FormEvent) {
    event.preventDefault();
    const date = Date.parse(when);
    if (!revision || !groups || Date.parse(groups.expiresAt) <= Date.now() || !groups.groups.some(g => g.id === group) ||
      !releases.some(r => r.version === version && r.status !== "revoked" && r.publication === "recorded_historical" && r.authenticodeApproval === "recorded_historical") ||
      !Number.isFinite(date) || !Number.isInteger(batch) || batch < 1 || batch > 10000 || !Number.isInteger(interval) || interval < 1 || interval > 10080) return;
    void run(() => requests.scheduleGroup(revision, version, group, groups.revision, new Date(date).toISOString(), batch, interval, reason.trim()));
  }
  return <section className="panel" aria-labelledby="update-groups-title">
    <h2 id="update-groups-title">Déploiement par groupe</h2>
    <p>Un changement de composition suspend le plan du groupe. La vérification est répétée lors de la remise et du téléchargement.</p>
    {message && <p role="status">{message}</p>}
    <label>Motif<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} /></label>
    <form onSubmit={e => { e.preventDefault(); if (policy) void run(() => requests.publishGroups(policy, reason.trim())); }}>
      <label>Politique de groupes signée<input type="file" accept="application/json,.json" onChange={e => setPolicy(e.currentTarget.files?.[0] ?? null)} required /></label>
      <button type="submit" disabled={!canManage || busy || !policy}>Enregistrer les groupes</button>
    </form>
    <p>{groups ? `Révision ${groups.revision}, valable jusqu’au ${new Date(groups.expiresAt).toLocaleString("fr-FR")}.` : "Politique de groupes indisponible."}</p>
    <form onSubmit={schedule}>
      <label>Groupe<select value={group} onChange={e => setGroup(e.currentTarget.value)} required><option value="">Sélectionner</option>{groups?.groups.map(g => <option key={g.id} value={g.id}>{g.id} ({g.clients.length} postes)</option>)}</select></label>
      <label>Version<select value={version} onChange={e => setVersion(e.currentTarget.value)} required><option value="">Sélectionner</option>{releases.filter(r => r.status !== "revoked" && r.publication === "recorded_historical" && r.authenticodeApproval === "recorded_historical").map(r => <option key={r.version} value={r.version}>{r.version}</option>)}</select></label>
      <label>Date et heure<input type="datetime-local" value={when} onChange={e => setWhen(e.currentTarget.value)} required /></label>
      <label>Postes par lot<input type="number" min="1" max="10000" value={batch} onChange={e => setBatch(e.currentTarget.valueAsNumber)} required /></label>
      <label>Intervalle entre lots (minutes)<input type="number" min="1" max="10080" value={interval} onChange={e => setInterval(e.currentTarget.valueAsNumber)} required /></label>
      <button type="submit" disabled={!canManage || busy || !revision || !groups || !group || !version}>Planifier le groupe</button>
    </form>
    <h3>Plans de groupe</h3>
    {rollouts.filter(r => r.groupId != null).length === 0 ? <p>Aucun plan de groupe enregistré.</p> :
      <div className="table-wrap"><table><thead><tr><th>Plan</th><th>Groupe</th><th>Version</th><th>État</th><th>Action</th></tr></thead><tbody>
        {rollouts.filter(r => r.groupId != null).map(r => <tr key={r.rolloutId}><td><code>{r.rolloutId}</code></td><td>{r.groupId} · rév. {r.groupRevision}</td><td>{r.version}</td><td>{r.status === "closed" ? "Clôturé" : "Planifié"}</td><td><button type="button" disabled={!canManage || busy || r.status !== "planned" || reason.trim().length < 3} onClick={() => void run(() => requests.closeGroupRollout(r.rolloutId, reason.trim()))}>Clôturer</button></td></tr>)}
      </tbody></table></div>}
  </section>;
}
