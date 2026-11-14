import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ListenerRequests, newListenerDraft, sameListenerEntries, type ListenerConfig, type ListenerConfigEntry, type ListenerStatus } from "./listenerApi";

export function ListenersSection({ csrf, organization, canRead, canWrite }: { csrf: string; organization: string; canRead: boolean; canWrite: boolean }) {
  const api = useMemo(() => new ListenerRequests(csrf, organization), [csrf, organization]);
  const epoch = useRef(0);
  const [status, setStatus] = useState<ListenerStatus | null>(null);
  const [config, setConfig] = useState<ListenerConfig | null>(null);
  const [rowKeys, setRowKeys] = useState<string[]>([]);
  const [statusMessage, setStatusMessage] = useState("Chargement de l’état…");
  const [configMessage, setConfigMessage] = useState("");
  const [message, setMessage] = useState("");
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(0);
  const [dirty, setDirty] = useState(false);
  const mock = new URLSearchParams(window.location.search).get("ui_mock") === "LAB_ONLY";

  const loadConfig = useCallback((value: ListenerConfig) => {
    setConfig(structuredClone(value));
    setRowKeys(value.listeners.map(entry => `server:${entry.id}`));
  }, []);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    epoch.current += 1;
    setBusy(false);
    setStatus(null); setConfig(null); setMessage(""); setDirty(false); setConfirmed(false);
    if (!canRead || mock) {
      setStatusMessage(mock ? "État des listeners non disponible dans cette démonstration." : "Lecture réservée aux administrateurs autorisés.");
      setConfigMessage("Proposition indisponible.");
      return () => { active = false; controller.abort(); epoch.current += 1; };
    }
    setStatusMessage("Chargement de l’état…"); setConfigMessage(""); setBusy(true);
    void api.status(controller.signal).then(value => { if (active) { setStatus(value); setStatusMessage(""); loadConfig(value.configuration); } }).catch(error => { if (active) setStatusMessage(error instanceof Error ? error.message : "État moteur indisponible."); }).finally(() => { if (active) setBusy(false); });
    return () => { active = false; controller.abort(); epoch.current += 1; };
  }, [api, canRead, mock, reload, loadConfig]);

  function update(index: number, patch: Partial<ListenerConfigEntry>) {
    setConfig(current => current && ({ ...current, listeners: current.listeners.map((entry, i) => i === index ? { ...entry, ...patch } : entry) }));
    setDirty(true); setMessage("");
  }
  async function refreshStatus() {
    if (busy || !canRead || mock) return;
    const operation = epoch.current;
    setBusy(true);
    try {
      const observed = await api.status();
      if (operation === epoch.current) { setStatus(observed); setStatusMessage(""); if (!dirty) loadConfig(observed.configuration); else if (observed.configuration.revision !== config?.revision) setConfigMessage("La révision a changé : votre proposition est conservée, rechargez avant de l’enregistrer."); }
    } catch (error) { if (operation === epoch.current) { setStatus(null); setStatusMessage(error instanceof Error ? error.message : "État moteur indisponible."); } }
    finally { if (operation === epoch.current) setBusy(false); }
  }
  async function save(event: FormEvent) {
    event.preventDefault();
    if (!config || !status || typeof status.audit_error === "string" || !canWrite || busy || mock || !confirmed) return;
    const operation = epoch.current;
    setBusy(true); setMessage("");
    try {
      const observed = await api.save(config, reason);
      if (operation !== epoch.current) return;
      setStatus(observed);
      // Relire séparément : une réponse de PUT ne garantit pas l'état actuel au moment de l'affichage.
      setConfig(null); setDirty(false); setConfirmed(false);
      try {
        const latest = await api.status();
        if (operation !== epoch.current) return;
        setStatus(latest); loadConfig(latest.configuration); setConfigMessage("");
        setMessage(latest.configuration.revision === observed.configuration.revision && sameListenerEntries(latest.configuration, observed.configuration) ? "Configuration relue après enregistrement ; l’ouverture des ports dépend de l’état observé." : "Configuration relue différente de la réponse d’enregistrement : vérifiez la révision et le contenu avant de poursuivre.");
      } catch (error) {
        if (operation !== epoch.current) return;
        setConfigMessage("Enregistrement accepté, mais relecture de la configuration impossible. Actualisez avant toute nouvelle modification.");
        setMessage(error instanceof Error ? error.message : "Relecture indisponible.");
      }
    } catch (error) {
      if (operation !== epoch.current) return;
      const detail = error instanceof Error ? error.message : "Enregistrement indisponible.";
      setMessage(detail);
      // La tentative et le journal peuvent avoir changé même après un refus ou une réponse perdue.
      try {
        const latest = await api.status();
        if (operation === epoch.current) {
          setStatus(latest); setStatusMessage("");
          if (latest.configuration.revision !== config.revision) setConfigMessage("La révision a changé : votre proposition est conservée, rechargez avant de l’enregistrer.");
        }
      } catch { if (operation === epoch.current) { setStatus(null); setStatusMessage("Relecture de l’état moteur indisponible ; actualisez avant de poursuivre."); } }
    } finally { if (operation === epoch.current) setBusy(false); }
  }
  return <>
    <section className="panel" aria-labelledby="listener-state-title">
      <div className="panel-heading"><h2 id="listener-state-title">Listeners VPN — état observé</h2><button className="secondary" disabled={busy || !canRead || mock} onClick={() => void refreshStatus()}>Actualiser l’état</button></div>
      {dirty && <p className="panel-note">L’actualisation de l’état conserve votre proposition et sa révision initiale.</p>}
      {statusMessage && <p className="panel-note" role="status">{statusMessage}</p>}
      {status && <><p className="panel-note">Mode {status.mode} · Organisation {status.organization_id} · Révision moteur {status.revision}. Instantané, sans preuve de connectivité.</p>
        {typeof status.audit_error === "string" && <p role="alert">Journal moteur incertain : {status.audit_error || "erreur non détaillée"}. Résultat précédent potentiellement incertain ; configuration en lecture seule.</p>}
        {status.audit_error === undefined && <p className="panel-note">État du journal moteur non fourni.</p>}
        <h3>Instances effectives et entrées désactivées</h3>
        <div className="table-wrap"><table><thead><tr><th>Identifiant</th><th>Instance</th><th>Type</th><th>Adresse / port</th><th>État</th><th>Dernière erreur</th><th>Sessions actives</th><th>Trames émises / reçues</th><th>Octets émis / reçus</th></tr></thead><tbody>
          {status.listeners.length ? status.listeners.map(l => <tr key={l.instance_id}><td>{l.id}</td><td>{l.instance_id}</td><td>{l.type}</td><td>{l.bind} : {l.port}</td><td>{l.state}</td><td>{l.last_error ?? "—"}</td><td>{l.active_sessions}</td><td>{l.frames_sent} / {l.frames_received}</td><td>{l.bytes_sent} / {l.bytes_received}</td></tr>) : <tr><td colSpan={9}>Aucun listener dans cet instantané.</td></tr>}
        </tbody></table></div>
        <h3>Dernières tentatives de configuration</h3>
        <p className="panel-note">Ces tentatives décrivent des définitions candidates, séparées des instances effectives ci-dessus.</p>
        {status.last_attempts === undefined ? <p>Dernières tentatives non fournies par le moteur.</p> : <div className="table-wrap"><table><thead><tr><th>Révision candidate</th><th>Identifiant</th><th>Type</th><th>Adresse / port</th><th>Activé</th><th>Certificat</th><th>État</th><th>Phase</th><th>Dernière erreur</th></tr></thead><tbody>
          {status.last_attempts.length ? status.last_attempts.map((attempt, index) => <tr key={`${attempt.revision}:${attempt.listener.id}:${index}`}><td>{attempt.revision}</td><td>{attempt.listener.id}</td><td>{attempt.listener.type}</td><td>{attempt.listener.bind} : {attempt.listener.port}</td><td>{attempt.listener.enabled ? "Oui" : "Non"}</td><td>{attempt.listener.certificate_ref}</td><td>{attempt.state}</td><td>{attempt.phase}</td><td>{attempt.last_error ?? "—"}</td></tr>) : <tr><td colSpan={9}>Aucune tentative dans cet instantané.</td></tr>}
        </tbody></table></div>}</>}
    </section>
    <section className="panel" aria-labelledby="listener-config-title">
      <div className="panel-heading"><h2 id="listener-config-title">Proposition de remplacement intégral</h2></div>
      <p className="panel-note">La proposition est préremplie depuis la configuration lue, y compris les listeners désactivés. Remplacement intégral : les entrées retirées seront supprimées. Entre 1 et 32 listeners dont au moins un actif ; types quic_udp, tls_tcp ou wss_data ; certificat configured. {status?.mode === "ACTIVE_CANDIDATE" ? "Mode actif : IPv4 unicast explicite, hors loopback, link-local et plage de laboratoire ; aucune adresse générique." : "Laboratoire : IPv4 127.0.0.0/8 ou 198.18.0.0/15, ou IPv6 ::1. La plage 198.18/15 ne prouve pas à elle seule l’isolation réseau."}</p>
      <p className="panel-note">Transport principal proposé pour un nouveau listener : SSL/TLS sur TCP 443. QUIC sur UDP reste configurable ; ses améliorations sont suspendues. Les configurations existantes restent inchangées.</p>
      {!config && status && canWrite && <p className="panel-note"><button className="secondary" type="button" disabled={busy} onClick={() => setReload(v => v + 1)}>Nouvelle proposition</button></p>}
      {configMessage && <p className="panel-note" role="status">{configMessage}</p>}
      {message && <p className="panel-note" role="status">{message}</p>}
      {config && <form className="plan-form" onSubmit={event => void save(event)}>
        <fieldset disabled={!canWrite || busy || !status || typeof status.audit_error === "string" || typeof config.revision !== "number" || config.revision >= Number.MAX_SAFE_INTEGER}><legend>Révision moteur attendue {config.revision}</legend>
          {typeof status?.audit_error === "string" && <p>Modification désactivée : journal moteur incertain.</p>}
          {(!canWrite || typeof config.revision !== "number" || config.revision >= Number.MAX_SAFE_INTEGER) && <p>Consultation seule : droits ou révision modifiable indisponibles.</p>}
          {config.listeners.map((item, i) => <div className="policy-grant" key={rowKeys[i]}>
            <h3>Listener {i + 1}</h3>
            <label>Identifiant<input required value={item.id} onChange={e => update(i, { id: e.currentTarget.value })}/></label>
            <label className="plan-option"><input type="checkbox" checked={item.enabled} onChange={e => update(i, { enabled: e.currentTarget.checked })}/> Activé dans la configuration</label>
            <label>Type<select required value={item.type} onChange={e => update(i, { type: e.currentTarget.value })}><option value="">Sélectionner</option><option value="tls_tcp">SSL/TLS sur TCP — principal</option><option value="wss_data">WSS données — distinct de la gestion</option><option value="quic_udp">QUIC sur UDP — améliorations suspendues</option></select></label>
            <label>Adresse d’écoute<input required value={item.bind} placeholder={status?.mode === "ACTIVE_CANDIDATE" ? "IPv4 unicast explicite" : "127.0.0.1, 198.18.0.1 ou ::1"} onChange={e => update(i, { bind: e.currentTarget.value })}/></label>
            <label>Port<input required type="number" min="1" max="65535" value={Number.isNaN(item.port) ? "" : item.port} onChange={e => update(i, { port: e.currentTarget.valueAsNumber })}/></label>
            <label>Référence du certificat<select required value={item.certificate_ref} onChange={e => update(i, { certificate_ref: e.currentTarget.value })}><option value="">Sélectionner</option><option value="configured">configured</option></select></label>
            <button type="button" className="secondary" onClick={() => { setConfig(c => c && ({ ...c, listeners: c.listeners.filter((_, j) => j !== i) })); setRowKeys(keys => keys.filter((_, j) => j !== i)); setDirty(true); }}>Supprimer</button>
          </div>)}
          <button type="button" className="secondary" onClick={() => { setConfig(c => c && ({ ...c, listeners: [...c.listeners, newListenerDraft()] })); setRowKeys(keys => [...keys, `draft:${crypto.randomUUID()}`]); setDirty(true); }}>Ajouter un listener</button>
          <label>Motif obligatoire<input required minLength={3} maxLength={200} value={reason} onChange={e => setReason(e.currentTarget.value)}/></label>
          <label className="plan-option"><input type="checkbox" required checked={confirmed} onChange={e => setConfirmed(e.currentTarget.checked)}/> Je confirme que tous les listeners absents de cette proposition seront supprimés.</label>
          <div className="actions"><button type="submit" disabled={!confirmed} className="primary" >{busy ? "Enregistrement…" : "Remplacer toute la configuration"}</button><button type="button" className="secondary" onClick={() => setReload(v => v + 1)}>Abandonner les modifications et relire</button></div>
        </fieldset>
      </form>}
    </section>
  </>;
}
