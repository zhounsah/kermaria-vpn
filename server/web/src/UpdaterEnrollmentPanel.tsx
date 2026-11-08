import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { listUpdaterEnrollments, UpdateRequestError, UpdateRequests, type UpdaterEnrollment } from "./updateApi";

function messageFor(error: unknown) {
  if (error instanceof UpdateRequestError && error.status === 403) return "Action refusée : droits insuffisants ou session non autorisée.";
  if (error instanceof UpdateRequestError && error.status === 409) return "Conflit ou rejeu refusé : actualisez la liste et vérifiez le journal.";
  if (error instanceof UpdateRequestError && error.status === 503) return "Service d’enrôlement indisponible. Une reprise identique conserve la clé d’idempotence.";
  if (error instanceof Error && error.message === "invalid") return "Vérifiez les identifiants, le motif et les données DER en Base64.";
  return "Réponse ou service indisponible. Vérifiez le journal avant de réessayer.";
}

export function UpdaterEnrollmentPanel({csrf, organization, canManage}: {csrf: string; organization: string; canManage: boolean}) {
  const api = useMemo(() => new UpdateRequests(csrf, organization), [csrf, organization]);
  const [entries, setEntries] = useState<UpdaterEnrollment[] | null>(null);
  const [listError, setListError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [clientId, setClientId] = useState("");
  const [requestId, setRequestId] = useState(() => crypto.randomUUID());
  const [csr, setCsr] = useState("");
  const [certificate, setCertificate] = useState("");
  const [selected, setSelected] = useState("");
  const [reason, setReason] = useState("");
  const generation = useRef(0);
  async function refresh() {
    const current = ++generation.current;
    try {
      const result = await listUpdaterEnrollments(organization);
      if (current === generation.current) { setEntries(result); setListError(""); }
    } catch (error) {
      if (current === generation.current) { setEntries(null); setListError(messageFor(error)); }
    }
  }
  useEffect(() => { setEntries(null); setListError(""); void refresh(); return () => { generation.current++; }; }, [api]);
  async function run(action: () => Promise<void>) {
    if (busy || !canManage) return;
    setBusy(true); setMessage("");
    try { await action(); setMessage("Demande transmise ; seul l’état retourné par la liste fait foi."); await refresh(); }
    catch (error) { setMessage(messageFor(error)); }
    finally { setBusy(false); }
  }
  function submitRequest(event: FormEvent) {
    event.preventDefault();
    void run(async () => {
      await api.enrollmentMutation("request", requestId, {clientId: clientId.trim(), csrDerBase64: csr.trim()}, reason.trim());
      setRequestId(crypto.randomUUID()); setCsr("");
    });
  }
  const chosen = entries?.find(e => e.requestId === selected);
  return <section className="panel" aria-labelledby="updater-enrollment-title">
    <div className="panel-heading"><h2 id="updater-enrollment-title">Enrôlement du programme de mise à jour</h2><button type="button" className="secondary" disabled={busy} onClick={() => void refresh()}>Actualiser</button></div>
    <p>États d’enrôlement déclarés par le serveur ; ils ne décrivent ni une connexion ni une version installée.</p>
    {listError ? <p role="alert">Liste indisponible. {listError}</p> : entries === null ? <p>Chargement des enrôlements…</p> : <div className="table-wrap"><table><thead><tr><th>Client</th><th>Demande</th><th>État</th></tr></thead><tbody>{entries.length ? entries.map(e => <tr key={e.requestId}><td>{e.clientId}</td><td>{e.requestId}</td><td>{e.status === "pending" ? "En attente" : e.status === "approved" ? "Approuvée" : "Révoquée"}</td></tr>) : <tr><td colSpan={3}>Aucun enrôlement enregistré.</td></tr>}</tbody></table></div>}
    {message && <p role="status">{message}</p>}
    {!canManage ? <p>Les opérations d’enrôlement sont réservées aux administrateurs.</p> : <>
      <form className="enrollment-form" onSubmit={submitRequest}>
        <h3>Soumettre une demande CSR</h3>
        <label>Identifiant du client<input value={clientId} onChange={e => setClientId(e.currentTarget.value)} maxLength={64} required /></label>
        <label>Identifiant de la demande<input value={requestId} readOnly /></label>
        <label>CSR publique DER encodée en Base64<textarea value={csr} onChange={e => setCsr(e.currentTarget.value)} maxLength={350000} required /></label>
        <label>Motif de l’action<input value={reason} onChange={e => setReason(e.currentTarget.value)} minLength={3} maxLength={200} required /></label>
        <button className="primary" disabled={busy}>Soumettre la demande</button>
      </form>
      <div className="enrollment-form">
        <h3>Décision sur une demande</h3>
        <label>Demande<select value={selected} onChange={e => setSelected(e.currentTarget.value)} disabled={!entries || busy}><option value="">Sélectionner</option>{entries?.map(e => <option key={e.requestId} value={e.requestId}>{e.clientId} — {e.requestId} — {e.status === "pending" ? "en attente" : e.status === "approved" ? "approuvée" : "révoquée"}</option>)}</select></label>
        <label>Certificat public DER encodé en Base64<textarea value={certificate} onChange={e => setCertificate(e.currentTarget.value)} maxLength={350000} /></label>
        <button type="button" className="primary" disabled={busy || chosen?.status !== "pending" || !certificate || reason.trim().length < 3} onClick={() => void run(() => api.enrollmentMutation("approve", selected, {certificateDerBase64: certificate.trim()}, reason.trim()))}>Approuver avec ce certificat</button>
        <button type="button" className="secondary" disabled={busy || !chosen || chosen.status === "revoked" || reason.trim().length < 3} onClick={() => void run(() => api.enrollmentMutation("revoke", selected, null, reason.trim()))}>Révoquer la demande</button>
      </div>
    </>}
  </section>;
}
