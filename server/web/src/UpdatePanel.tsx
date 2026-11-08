import { useState, type FormEvent } from "react";
import { AutomaticPolicyPanel } from "./AutomaticPolicyPanel";
import type { AutomaticPolicy, AutomaticPolicyState } from "./updateApi";

/** La console ne dÃƒÂ©duit jamais l'ÃƒÂ©tat d'installation ÃƒÂ  partir d'une demande acceptÃƒÂ©e. */
export type UpdateClient = { id: string; state: string; version: string | null; reportedAt: string | null };
export type UpdateRelease = { version: string; sha256: string; status: "quarantined" | "publication_recorded" | "revoked"; authenticodeApproval: "recorded_historical" | "unavailable"; publication: "recorded_historical" | "unavailable" };
export type UpdateResult = { clientId: string; version: string; state: string; at: string | null };
export type InventoryReport = { clientId: string; productVersion: string; productCode: string; receivedAt: string; source: "machine_report" };
export type UpdateSnapshot = { automaticPolicy: AutomaticPolicyState; revision: number | null; catalogStatus: "stored" | "expired" | "absent"; releases: UpdateRelease[]; clients: UpdateClient[]; targetsAvailable: boolean; inventory: InventoryReport[]; inventoryAvailable: boolean; results: UpdateResult[]; resultsAvailable: boolean; rollouts: { rolloutId: string; version: string; status: "planned" | "closed"; targetVerification: string; groupId?: string | null; groupRevision?: number | null }[] };
export type UpdateActions = {
  automaticPolicy: (policy: AutomaticPolicy, reason: string) => Promise<void>;
  publishPolicy: (policy: File, reason: string) => Promise<void>;
  approve: (version: string, reason: string) => Promise<void>;
  publishDecision: (version: string, reason: string) => Promise<void>;
  publish: (catalog: File, msi: File, version: string, reason: string) => Promise<void>;
  schedule: (version: string, clients: string[], notBefore: string, batchSize: number, intervalMinutes: number, reason: string) => Promise<void>;
  refresh: () => Promise<void>;
};

/** Composant reliÃƒÂ© par l'appelant ÃƒÂ  une API authentifiÃƒÂ©e ; aucun chiffre fictif. */
export function UpdatePanel({ snapshot, actions, canManage }: { snapshot: UpdateSnapshot; actions: UpdateActions; canManage: boolean }) {
  const [catalog, setCatalog] = useState<File | null>(null);
  const [policy, setPolicy] = useState<File | null>(null);
  const [msi, setMsi] = useState<File | null>(null);
  const [version, setVersion] = useState("");
  const [publicationVersion, setPublicationVersion] = useState("");
  const [clients, setClients] = useState<string[]>([]);
  const [when, setWhen] = useState("");
  const [batch, setBatch] = useState(1);
  const [interval, setInterval] = useState(60);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const available = snapshot.catalogStatus === "stored" ? snapshot.releases.filter(release => release.status !== "revoked" && release.authenticodeApproval === "recorded_historical" && release.publication === "recorded_historical") : [];
  async function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true); setMessage("");
    try { await action(); await actions.refresh(); setMessage("Action enregistrÃƒÂ©e. L'ÃƒÂ©tat actualisÃƒÂ© ne prouve pas une installation sur les postes."); }
    catch { setMessage("Demande refusÃƒÂ©e ou ÃƒÂ©tat indisponible. VÃƒÂ©rifiez le journal avant de rÃƒÂ©essayer."); }
    finally { setBusy(false); }
  }
  function publishPolicy(event: FormEvent) {
    event.preventDefault();
    if (!canManage || !policy || reason.trim().length < 3) return;
    void run(() => actions.publishPolicy(policy, reason.trim()));
  }
  function publish(event: FormEvent) {
    event.preventDefault();
    if (!canManage || !catalog || !msi || !publicationVersion || reason.trim().length < 3) return;
    void run(() => actions.publish(catalog, msi, publicationVersion, reason.trim()));
  }
  function schedule(event: FormEvent) {
    event.preventDefault();
    const scheduled = Date.parse(when);
    if (!canManage || !snapshot.targetsAvailable || !available.some(x => x.version === version) || !clients.length || clients.some(id => !snapshot.clients.some(x => x.id === id)) || !Number.isFinite(scheduled) || !Number.isInteger(batch) || batch < 1 || !Number.isInteger(interval) || interval < 1 || reason.trim().length < 3) return;
    void run(() => actions.schedule(version, clients, new Date(scheduled).toISOString(), batch, interval, reason.trim()));
  }
  return <section className="panel" aria-labelledby="updates-title">
    <div className="panel-heading"><h2 id="updates-title">Mises ÃƒÂ  jour</h2><button className="secondary" disabled={busy} onClick={() => { setBusy(true); setMessage(""); void actions.refresh().catch(() => setMessage("Ãƒâ€°tat indisponible.")).finally(() => setBusy(false)); }}>Actualiser</button></div>
    {message && <p role="status">{message}</p>}
    <label>Motif pour les actions<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} /></label>
    <p>Catalogue : {snapshot.catalogStatus === "stored" ? "enregistrÃƒÂ©" : snapshot.catalogStatus === "expired" ? "expirÃƒÂ©" : "absent"}.</p>
    <h3>Versions enregistrÃƒÂ©es</h3>
    <div className="table-wrap"><table><thead><tr><th>Version</th><th>SHA-256</th><th>Ãƒâ€°tat</th><th>Authenticode</th><th>Publication</th><th>Actions</th></tr></thead><tbody>{snapshot.releases.length ? snapshot.releases.map(r => <tr key={r.version}><td>{r.version}</td><td><code>{r.sha256}</code></td><td>{r.status === "revoked" ? "RÃƒÂ©voquÃƒÂ©e" : "StockÃƒÂ© en quarantaine"}</td><td>{r.authenticodeApproval === "recorded_historical" ? "VÃƒÂ©rification historique enregistrÃƒÂ©e" : "Non vÃƒÂ©rifiÃƒÂ©e"}</td><td>{r.publication === "recorded_historical" ? "DÃƒÂ©cision enregistrÃƒÂ©e ; remise soumise aux contrÃƒÂ´les machine" : "Non enregistrÃƒÂ©e"}</td><td><button type="button" className="secondary" disabled={!canManage || busy || r.status === "revoked" || snapshot.catalogStatus !== "stored" || reason.trim().length < 3} onClick={() => void run(() => actions.approve(r.version, reason.trim()))}>VÃƒÂ©rifier la signature</button><button type="button" className="secondary" disabled={!canManage || busy || r.status === "revoked" || r.authenticodeApproval !== "recorded_historical" || snapshot.catalogStatus !== "stored" || reason.trim().length < 3} onClick={() => void run(() => actions.publishDecision(r.version, reason.trim()))}>Enregistrer la publication</button></td></tr>) : <tr><td colSpan={6}>Aucune version enregistrÃƒÂ©e.</td></tr>}</tbody></table></div>
    <h3>Autoriser les machines</h3><p>Importer une politique signÃƒÂ©e de courte durÃƒÂ©e. Une nouvelle rÃƒÂ©vision peut retirer des autorisations.</p><form onSubmit={publishPolicy}>
      <label>Politique machine signÃƒÂ©e<input type="file" accept="application/json,.json" onChange={e => setPolicy(e.currentTarget.files?.[0] ?? null)} required /></label>
      <label>Motif<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} required /></label>
      <button className="primary" type="submit" disabled={!canManage || busy}>Enregistrer la politique</button>
    </form>
    <h3>Publier une version</h3><form onSubmit={publish}>
      <label>Catalogue signÃƒÂ©<input type="file" accept="application/json,.json" onChange={e => setCatalog(e.currentTarget.files?.[0] ?? null)} required /></label>
      <label>Version du paquet dans le catalogue<input value={publicationVersion} onChange={e => setPublicationVersion(e.currentTarget.value)} maxLength={64} required /></label>
      <label>Paquet MSI<input type="file" accept=".msi" onChange={e => setMsi(e.currentTarget.files?.[0] ?? null)} required /></label>
      <label>Motif<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} required /></label>
      <button className="primary" type="submit" disabled={!canManage || busy}>Publier</button>
    </form>
    <AutomaticPolicyPanel state={snapshot.automaticPolicy} revision={snapshot.catalogStatus === "stored" ? snapshot.revision : null} releases={available} clients={snapshot.clients} targetsAvailable={snapshot.targetsAvailable} canManage={canManage} action={actions.automaticPolicy} refresh={actions.refresh} />
    <h3>Planifier une intention</h3><p>Seules les versions dont la vÃƒÂ©rification et la dÃƒÂ©cision de publication sont enregistrÃƒÂ©es sont proposÃƒÂ©es. La planification ne prouve ni la remise de l'ordre ni l'installation.</p>{available.length === 0 && <p>Aucune version planifiable dans le catalogue courant.</p>}{!snapshot.targetsAvailable && <p>Liste des cibles indisponible ; planification suspendue.</p>}<form onSubmit={schedule}>
      <label>Version<select value={version} onChange={e => setVersion(e.currentTarget.value)} required><option value="">SÃƒÂ©lectionner</option>{available.map(r => <option value={r.version} key={r.version}>{r.version}</option>)}</select></label>
      <fieldset><legend>Postes ciblÃƒÂ©s</legend>{snapshot.clients.length ? snapshot.clients.map(client => <label key={client.id}><input type="checkbox" checked={clients.includes(client.id)} onChange={e => { const checked = e.currentTarget.checked; setClients(old => checked ? [...old, client.id] : old.filter(id => id !== client.id)); }} />{client.id} Ã‚Â· {client.version && client.reportedAt ? `version dÃƒÂ©clarÃƒÂ©e ${client.version} le ${new Date(client.reportedAt).toLocaleString("fr-FR")}` : "version inconnue"} Ã‚Â· {client.state}</label>) : <p>{snapshot.targetsAvailable ? "Aucun poste disponible." : "Cibles indisponibles."}</p>}</fieldset>
      <label>Date et heure<input type="datetime-local" value={when} onChange={e => setWhen(e.currentTarget.value)} required /></label>
      <label>Postes par lot<input type="number" min="1" max="10000" value={batch} onChange={e => setBatch(e.currentTarget.valueAsNumber)} required /></label>
      <label>Intervalle entre lots (minutes)<input type="number" min="1" max="10080" value={interval} onChange={e => setInterval(e.currentTarget.valueAsNumber)} required /></label>
      <label>Motif<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} required /></label>
      <button className="primary" type="submit" disabled={!canManage || busy || !snapshot.targetsAvailable || !available.length || !clients.length}>Planifier</button>
    </form>
    <h3>Intentions enregistrÃƒÂ©es</h3><div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Version</th><th>Ãƒâ€°tat</th><th>Cibles</th></tr></thead><tbody>{snapshot.rollouts.length ? snapshot.rollouts.map(r => <tr key={r.rolloutId}><td>{r.rolloutId}</td><td>{r.version}</td><td>{r.status === "closed" ? "ClÃƒÂ´turÃƒÂ©e" : "PlanifiÃƒÂ©e"}</td><td>VÃƒÂ©rification indisponible</td></tr>) : <tr><td colSpan={4}>Aucune intention enregistrÃƒÂ©e.</td></tr>}</tbody></table></div>
    <h3>Versions dÃƒÂ©clarÃƒÂ©es par les postes</h3><p>Dernier relevÃƒÂ© MSI reÃƒÂ§u par le serveur. Sa date ne prouve ni la version actuelle ni la disponibilitÃƒÂ© du poste.</p>{!snapshot.inventoryAvailable && <p>Inventaire des postes indisponible.</p>}<div className="table-wrap"><table><thead><tr><th>Poste</th><th>Version dÃƒÂ©clarÃƒÂ©e</th><th>Code produit MSI</th><th>ReÃƒÂ§u le</th></tr></thead><tbody>{snapshot.inventory.length ? snapshot.inventory.map(r => <tr key={r.clientId}><td>{r.clientId}</td><td>{r.productVersion}</td><td><code>{r.productCode}</code></td><td>{new Date(r.receivedAt).toLocaleString("fr-FR")}</td></tr>) : <tr><td colSpan={4}>{snapshot.inventoryAvailable ? "Aucun relevÃƒÂ© reÃƒÂ§u." : "Indisponible"}</td></tr>}</tbody></table></div>
    <h3>RÃƒÂ©sultats signalÃƒÂ©s</h3>{!snapshot.resultsAvailable && <p>RÃƒÂ©sultats des postes indisponibles.</p>}<div className="table-wrap"><table><thead><tr><th>Poste</th><th>Version</th><th>RÃƒÂ©sultat signalÃƒÂ©</th><th>Date</th></tr></thead><tbody>{snapshot.results.length ? snapshot.results.map((r, index) => <tr key={`${r.clientId}-${r.version}-${index}`}><td>{r.clientId}</td><td>{r.version}</td><td>{r.state}</td><td>{r.at ? new Date(r.at).toLocaleString("fr-FR") : "Non connue"}</td></tr>) : <tr><td colSpan={4}>{snapshot.resultsAvailable ? "Aucun rÃƒÂ©sultat signalÃƒÂ©." : "Indisponible"}</td></tr>}</tbody></table></div>
  </section>;
}
