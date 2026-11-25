import { useEffect, useRef, useState, type FormEvent } from "react";
import { fetchIngressVip, ingressVipOperations, runIngressVipOperation, type IngressVipOperation, type IngressVipStatus } from "./ingressVipHaApi";
import { useLanguage } from "./i18n";

type Props = { token: string; disabled: boolean; onBusyChange: (busy: boolean) => void };
export default function IngressVipHaPanel({ token, disabled, onBusyChange }: Props) {
  const { t } = useLanguage();
  const [status, setStatus] = useState<IngressVipStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [operation, setOperation] = useState<IngressVipOperation | "">("");
  const [reason, setReason] = useState("");
  const [result, setResult] = useState("");
  const request = useRef<AbortController | null>(null);
  const inFlight = useRef(false);
  useEffect(() => {
    const controller = new AbortController(); request.current = controller;
    fetchIngressVip(token, controller.signal).then(value => { if (!controller.signal.aborted) setStatus(value); }).catch(failure => { if (!controller.signal.aborted) setError(failure instanceof Error ? failure.message : "status"); }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => { request.current?.abort(); if (inFlight.current) { inFlight.current = false; onBusyChange(false); } };
  }, [token, onBusyChange]);
  function begin() { request.current?.abort(); const controller = new AbortController(); request.current = controller; inFlight.current = true; setBusy(true); onBusyChange(true); return controller.signal; }
  function end(signal: AbortSignal) { if (!signal.aborted) { inFlight.current = false; setBusy(false); onBusyChange(false); } }
  async function refresh(signal: AbortSignal) {
    try { const value = await fetchIngressVip(token, signal); if (!signal.aborted) { setStatus(value); return true; } }
    catch (failure) { if (!signal.aborted) { setStatus(null); setError(failure instanceof Error ? failure.message : "status"); } }
    return false;
  }
  async function reload() { if (busy) return; const signal = begin(); setOperation(""); setReason(""); setError(""); try { await refresh(signal); } finally { end(signal); } }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (!status || !operation || disabled || busy || !reason.trim()) return;
    const signal = begin(); setError(""); setResult("");
    try { const value = await runIngressVipOperation(token, operation, status, reason.trim(), signal); if (!signal.aborted) { setResult(value.operationId); setOperation(""); setReason(""); } }
    catch (failure) { if (!signal.aborted) setError(failure instanceof Error ? failure.message : "operation"); }
    finally { if (!signal.aborted) await refresh(signal); end(signal); }
  }
  const actions = status ? ingressVipOperations(status) : [];
  const selected = operation && actions.includes(operation) ? operation : "";
  const names: Record<IngressVipOperation, string> = { initialize: t("Initialiser le journal", "Initialize the journal"), acquire: t("Acquérir le permis VIP", "Acquire the VIP permit"), release: t("Céder le permis VIP", "Release the VIP permit"), "finish-release": t("Terminer la cession", "Finish the release") };
  const presence = status?.presence === "present" ? t("Présente", "Present") : status?.presence === "absent" ? t("Absente", "Absent") : status?.presence === "conflict" ? t("Conflit", "Conflict") : t("Indisponible", "Unavailable");
  const phases = [t("Initial", "Initial"), t("Titulaire enregistré", "Recorded holder"), t("Cession en cours", "Release in progress"), t("Cession enregistrée", "Release recorded")];
  return <section className="panel" aria-label={t("VIP d’entrée", "Ingress VIP")}>
    <div className="panel-heading"><h2>{t("VIP d’entrée", "Ingress VIP")}</h2><button type="button" className="secondary" disabled={loading || busy} onClick={() => void reload()}>{t("Actualiser l’état", "Refresh status")}</button></div>
    {loading ? <p role="status">{t("Lecture de l’état…", "Reading status…")}</p> : null}
    {error ? <p role="alert">{error === "ingress_vip_observation_unavailable" ? t("Observation Windows de la VIP indisponible. Actualisez avant toute action.", "Windows VIP observation unavailable. Refresh before acting.") : error === "ingress_vip_transition_refused" ? t("Transition VIP refusée par le serveur. Vérifiez l’état avant de réessayer.", "VIP transition refused by the server. Check the status before retrying.") : t("État ou résultat VIP indisponible ou incertain. Vérifiez l’état avant de réessayer.", "VIP status or outcome unavailable or uncertain. Check the status before retrying.")}</p> : null}
    {result ? <p role="status">{t("Transition confirmée par le serveur", "Transition confirmed by the server")} <code>{result}</code></p> : null}
    {status ? <><dl className="commercial-facts">
      <div><dt>{t("Adresse de service", "Service address")}</dt><dd>{status.serviceAddress}/{status.prefixLength}</dd></div>
      <div><dt>{t("Observation Windows de la VIP", "Windows VIP observation")}</dt><dd>{presence}</dd></div>
      <div><dt>{t("Permis VIP local", "Local VIP permit")}</dt><dd>{status.localPermit ? t("Actif", "Active") : t("Absent", "Absent")}</dd></div>
      <div><dt>{t("Autorisation du frontal publiée", "Relay admission published")}</dt><dd>{status.relayAdmissionPublished ? t("Oui", "Yes") : t("Non", "No")}</dd></div>
      <div><dt>{t("Écoute locale du canal de preuve", "Local evidence listener")}</dt><dd>{status.peerListenerRunning ? t("Active", "Running") : t("Arrêtée", "Stopped")}</dd></div>
      <div><dt>{t("Journal", "Journal")}</dt><dd>{status.state ? phases[status.state.phase - 1] : t("À initialiser", "Awaiting initialization")}</dd></div>
      {status.state ? <><div><dt>{t("Cluster et génération", "Cluster and generation")}</dt><dd>{status.state.clusterId} · {status.state.generation}</dd></div><div><dt>{t("Nœud local / pair", "Local node / peer")}</dt><dd>{status.state.localNode} / {status.state.peerNode}</dd></div><div><dt>{t("Titulaire et époque", "Holder and epoch")}</dt><dd>{status.state.holder} · {status.state.epoch}</dd></div></> : null}
    </dl>
    {status.state && !status.localPermit && (status.presence === null || status.presence === "conflict" || status.presence === "present" && status.state.phase !== 2) ? <p role="status">{t("Acquisition indisponible : observation Windows indisponible, conflictuelle ou incompatible avec le journal.", "Acquisition unavailable: Windows observation is unavailable, conflicting or incompatible with the journal.")}</p> : null}
    {actions.length ? <form onSubmit={e => void submit(e)}><fieldset disabled={disabled || busy}><label>{t("Opération", "Operation")} <select value={selected} onChange={e => { setOperation(actions.find(a => a === e.target.value) ?? ""); setReason(""); setError(""); setResult(""); }}><option value="">{t("Choisir", "Choose")}</option>{actions.map(action => <option key={action} value={action}>{names[action]}</option>)}</select></label>
      {selected === "release" || selected === "finish-release" ? <p role="alert">{t("La cession ferme les sessions en cours.", "Release closes active sessions.")}</p> : null}
      {selected === "finish-release" && status.state ? <p>{t("Cession en cours", "Pending release")} <code>{status.state.transfer}</code></p> : null}
      {selected ? <><label>{t("Motif", "Reason")} <input required maxLength={1024} value={reason} onChange={e => setReason(e.target.value)}/></label><button type="submit" className="primary" disabled={!reason.trim()}>{names[selected]}</button></> : null}
    </fieldset></form> : null}</> : null}
  </section>;
}
