import { useEffect, useRef, useState, type FormEvent } from "react";
import { fetchIngressPreference, updateIngressPreference, IngressPreferenceReadError, IngressPreferenceRefreshRequired, type IngressPreference } from "./ingressPreferenceApi";
import { useLanguage } from "./i18n";

type Props = { token: string; disabled: boolean; onBusyChange: (busy: boolean) => void };
type Message = "" | "read-failed" | "not-configured" | "ownership-missing" | "conflict" | "uncertain" | "written";

export default function IngressPreferencePanel({ token, disabled, onBusyChange }: Props) {
  const { t } = useLanguage();
  const [reviewed, setReviewed] = useState<{ token: string; state: IngressPreference } | null>(null);
  const [target, setTarget] = useState("");
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<Message>("");
  const request = useRef<AbortController | null>(null);
  const inFlight = useRef(false);

  useEffect(() => {
    setReviewed(null); setTarget(""); setReason(""); setConfirmed(false); setMessage(""); setBusy(false);
    return () => {
      request.current?.abort(); request.current = null;
      if (inFlight.current) { inFlight.current = false; onBusyChange(false); }
    };
  }, [token, onBusyChange]);

  function begin(): AbortSignal | null {
    if (inFlight.current) return null;
    const controller = new AbortController();
    request.current = controller; inFlight.current = true; setBusy(true); onBusyChange(true);
    return controller.signal;
  }
  function end(signal: AbortSignal) {
    if (signal.aborted) return;
    request.current = null; inFlight.current = false; setBusy(false); onBusyChange(false);
  }
  async function review() {
    if (disabled) return;
    const signal = begin(); if (!signal) return;
    setReviewed(null); setTarget(""); setReason(""); setConfirmed(false); setMessage("");
    try {
      const state = await fetchIngressPreference(token, signal);
      if (!signal.aborted) setReviewed({ token, state });
    } catch (error) {
      if (!signal.aborted) setMessage(error instanceof IngressPreferenceReadError && error.code === "dynamic_preference_not_configured" ? "not-configured" : error instanceof IngressPreferenceReadError && error.code === "ingress_ownership_missing" ? "ownership-missing" : "read-failed");
    } finally { end(signal); }
  }
  const state = reviewed?.token === token ? reviewed.state : null;
  const validReason = !!reason.trim() && reason.length <= 1024 && !/[\x00-\x1f\x7f-\x9f]/.test(reason);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!state || disabled || busy || !confirmed || !validReason || !state.allowedBackendIds.includes(target)) return;
    const signal = begin(); if (!signal) return;
    setReviewed(null); setConfirmed(false); setMessage("");
    try {
      await updateIngressPreference(token, state, target, crypto.randomUUID(), reason.trim(), signal);
      if (!signal.aborted) { setTarget(""); setReason(""); setMessage("written"); }
    } catch (error) {
      if (!signal.aborted) setMessage(error instanceof IngressPreferenceRefreshRequired && error.kind === "conflict" ? "conflict" : "uncertain");
    } finally { end(signal); }
  }
  return <section className="panel" aria-label={t("Préférence du frontal", "Frontend preference")}>
    <div className="panel-heading"><h2>{t("Préférence du frontal", "Frontend preference")}</h2>
      <button type="button" className="secondary" disabled={disabled || busy} onClick={() => void review()}>{t("Lire la préférence", "Read preference")}</button></div>
    <p>{t("La préférence oriente les nouvelles connexions. Le routage effectif dépend de l’éligibilité des moteurs.", "The preference guides new connections. Actual routing depends on backend eligibility.")}</p>
    {busy && <p role="status">{t("Requête en cours…", "Request in progress…")}</p>}
    {message === "not-configured" && <p role="status">{t("La préférence dynamique n’est pas configurée.", "Dynamic preference is not configured.")}</p>}
    {message === "ownership-missing" && <p role="status">{t("La console doit d’abord enregistrer le frontal TCP.", "The console must register the TCP frontend first.")}</p>}
    {message === "read-failed" && <p role="alert">{t("Lecture indisponible ou réponse non vérifiable. Relisez la préférence.", "Read unavailable or response unverifiable. Read the preference again.")}</p>}
    {message === "conflict" && <p role="alert">{t("La préférence a changé ou une opération est en cours. Relisez-la avant toute nouvelle commande.", "The preference changed or an operation is in progress. Read it again before another command.")}</p>}
    {message === "uncertain" && <p role="alert">{t("Résultat indisponible ou non vérifiable. Relisez la préférence avant toute nouvelle commande.", "Outcome unavailable or unverifiable. Read the preference again before another command.")}</p>}
    {message === "written" && <p role="status">{t("Préférence enregistrée. Relisez-la avant toute nouvelle commande.", "Preference saved. Read it again before another command.")}</p>}
    {state && <><dl className="commercial-facts"><div><dt>{t("Révision", "Revision")}</dt><dd>{state.revision}</dd></div><div><dt>{t("Moteur préféré enregistré", "Saved preferred backend")}</dt><dd>{state.preferredBackendId === null ? t("Aucun", "None") : state.preferredBackendId}</dd></div></dl>
      <form onSubmit={event => void submit(event)}><fieldset disabled={disabled || busy}>
        <label>{t("Choisir le moteur préféré", "Choose a preferred backend")} <select value={target} required onChange={event => { setTarget(event.target.value); setConfirmed(false); }}><option value="">{t("Sélectionner…", "Select…")}</option>{state.allowedBackendIds.map(id => <option key={id} value={id}>{id}</option>)}</select></label>
        <label>{t("Motif", "Reason")} <input required maxLength={1024} value={reason} onChange={event => { setReason(event.target.value); setConfirmed(false); }}/></label>
        <label><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/>{t("Je confirme le moteur sélectionné pour la révision affichée.", "I confirm the selected backend for the displayed revision.")}</label>
        <button type="submit" className="primary" disabled={!target || !confirmed || !validReason}>{t("Enregistrer la préférence", "Save preference")}</button>
      </fieldset></form></>}
  </section>;
}
