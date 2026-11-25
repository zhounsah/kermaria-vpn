import { useEffect, useRef, useState, type FormEvent } from "react";
import {
  EngineAdmissionMaintenanceRefreshRequired,
  fetchEngineAdmissionMaintenance,
  updateEngineAdmissionMaintenance,
  type EngineAdmissionMaintenance,
} from "./engineAdmissionMaintenanceApi";
import { useLanguage } from "./i18n";

type Props = { token: string; disabled: boolean; onBusyChange: (busy: boolean) => void };
type Reviewed = { token: string; state: EngineAdmissionMaintenance };

export default function EngineAdmissionMaintenancePanel({ token, disabled, onBusyChange }: Props) {
  const { t } = useLanguage();
  const [reviewed, setReviewed] = useState<Reviewed | null>(null);
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [message, setMessage] = useState<"read-failed" | "write-failed" | "write-conflict" | "written" | "">("");
  const request = useRef<AbortController | null>(null);
  const inFlight = useRef(false);

  useEffect(() => {
    setBusy(false);
    setReviewed(null);
    setReason("");
    setConfirmed(false);
    setMessage("");
    return () => {
      request.current?.abort();
      request.current = null;
      if (inFlight.current) {
        inFlight.current = false;
        onBusyChange(false);
      }
    };
  }, [token, onBusyChange]);

  function begin(): AbortSignal | null {
    if (inFlight.current) return null;
    const controller = new AbortController();
    request.current = controller;
    inFlight.current = true;
    setBusy(true);
    onBusyChange(true);
    return controller.signal;
  }

  function end(signal: AbortSignal) {
    if (signal.aborted) return;
    request.current = null;
    inFlight.current = false;
    setBusy(false);
    onBusyChange(false);
  }

  async function review() {
    const signal = begin();
    if (!signal) return;
    setReviewed(null);
    setConfirmed(false);
    setReason("");
    setMessage("");
    try {
      const state = await fetchEngineAdmissionMaintenance(token, signal);
      if (!signal.aborted) setReviewed({ token, state });
    } catch {
      if (!signal.aborted) setMessage("read-failed");
    } finally { end(signal); }
  }

  const state = reviewed?.token === token ? reviewed.state : null;
  const target = state?.admission === "open" ? "draining" : "open";
  const validReason = !!reason.trim() && reason.length <= 1024 && !/[\x00-\x1f\x7f-\x9f]/.test(reason);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!state || disabled || busy || !confirmed || !validReason) return;
    const signal = begin();
    if (!signal) return;
    // A reviewed revision is single-use, including when the outcome is uncertain.
    setReviewed(null);
    setConfirmed(false);
    setMessage("");
    try {
      await updateEngineAdmissionMaintenance(token, state, target, crypto.randomUUID(), reason.trim(), signal);
      if (!signal.aborted) { setReason(""); setMessage("written"); }
    } catch (error) {
      if (!signal.aborted) setMessage(error instanceof EngineAdmissionMaintenanceRefreshRequired && error.kind === "conflict" ? "write-conflict" : "write-failed");
    } finally { end(signal); }
  }

  return <section className="panel" aria-label={t("Maintenance des admissions du moteur", "Engine admission maintenance")}>
    <div className="panel-heading">
      <h2>{t("Maintenance des admissions du moteur", "Engine admission maintenance")}</h2>
      <button type="button" className="secondary" disabled={busy} onClick={() => void review()}>{t("Lire et revoir l’état", "Read and review status")}</button>
    </div>
    <p>{t("Lisez l’état actuel avant chaque commande. Les compteurs reflètent l’instant de cette lecture.", "Read the current status before each command. The counters reflect that reading at the time it was taken.")}</p>
    {busy ? <p role="status">{t("Requête en cours…", "Request in progress…")}</p> : null}
    {message === "read-failed" ? <p role="alert">{t("Lecture indisponible ou non vérifiée. Relisez l’état avant toute commande.", "Status unavailable or unverified. Read it again before issuing a command.")}</p> : null}
    {message === "write-conflict" ? <p role="alert">{t("L’état a changé ou une autre opération est en cours. Relisez l’état avant toute nouvelle commande.", "The status has changed or another operation is in progress. Read the status again before another command.")}</p> : null}
    {message === "write-failed" ? <p role="alert">{t("Résultat de la commande indisponible ou invérifiable. Relisez l’état avant toute nouvelle commande.", "Command outcome unavailable or unverifiable. Read the status again before another command.")}</p> : null}
    {message === "written" ? <p role="status">{t("Commande confirmée par le serveur. Relisez l’état avant toute nouvelle commande.", "Command confirmed by the server. Read the status again before another command.")}</p> : null}
    {state ? <>
      <dl className="commercial-facts">
        <div><dt>{t("Organisation", "Organization")}</dt><dd>{state.organization}</dd></div>
        <div><dt>{t("Révision", "Revision")}</dt><dd>{state.revision}</dd></div>
        <div><dt>{t("Admission", "Admission")}</dt><dd>{state.admission === "open" ? t("Ouverte", "Open") : t("En drainage", "Draining")}</dd></div>
        <div><dt>{t("Sessions actives", "Active sessions")}</dt><dd>{state.activeSessions}</dd></div>
        <div><dt>{t("Sessions en attente", "Pending sessions")}</dt><dd>{state.pendingSessions}</dd></div>
      </dl>
      <form onSubmit={event => void submit(event)}>
        <fieldset disabled={disabled || busy}>
          <p>{target === "draining" ? t("Commande envisagée : mettre les admissions en drainage.", "Proposed command: drain admissions.") : t("Commande envisagée : rouvrir les admissions.", "Proposed command: reopen admissions.")}</p>
          <label>{t("Motif", "Reason")} <input required maxLength={1024} value={reason} onChange={event => { setReason(event.target.value); setConfirmed(false); }}/></label>
          <label><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/>{target === "draining" ? t("Je confirme la mise en drainage pour l’organisation et la révision affichées.", "I confirm draining admissions for the displayed organization and revision.") : t("Je confirme la réouverture pour l’organisation et la révision affichées.", "I confirm reopening admissions for the displayed organization and revision.")}</label>
          <button type="submit" className="primary" disabled={!confirmed || !validReason}>{target === "draining" ? t("Mettre en drainage", "Drain admissions") : t("Rouvrir les admissions", "Reopen admissions")}</button>
        </fieldset>
      </form>
    </> : null}
  </section>;
}
