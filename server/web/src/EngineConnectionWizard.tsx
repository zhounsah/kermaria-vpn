import { auditHeaders } from "./auditReason";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import "./EngineConnectionWizard.css";

type Props = { organizationId: string; token?: string; disabled: boolean; onClose: (refreshSessions: boolean) => void };
type Inspection = { available: true; organizationId: string; serviceState: string; engineConfigSha256: string; linked: boolean; port?: number };
type ApplyResult = { applied: boolean | null; engineVerified: boolean | null; restartRequested: boolean; message?: string };
const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
function errorMessage(status: number): string {
  if (status === 401) return "Connexion administrateur requise. Reconnectez-vous.";
  if (status === 403) return "Accès refusé pour ce compte administrateur.";
  if (status === 409) return "L’opération a été refusée. Vérifiez à nouveau le moteur avant de continuer.";
  return `Service indisponible ou requête refusée (HTTP ${status}).`;
}
function unavailableReason(reason: unknown): string {
  switch (reason) {
    case "service_not_found": case "not_installed": case "engine_not_installed": case "engine_service_absent": return "Le service moteur Kermaria installé est introuvable. Un moteur configuré et autorisé est nécessaire.";
    case "engine_linked": return "Le moteur est raccordé à l’annuaire et la gestion des sessions est accessible.";
    case "configuration_applied_engine_not_verified": return "Le raccordement est enregistré. Le moteur est arrêté ou son API de contrôle ne répond pas encore.";
    case "engine_stop_timeout": return "Le moteur ne s’est pas arrêté dans le délai prévu. Aucune fermeture forcée n’a été demandée.";
    case "engine_start_timeout": return "Le raccordement est enregistré, mais le démarrage du moteur n’a pas été confirmé. Vérifiez ses autorisations et son état avant de réessayer.";
    case "configuration_write_incomplete_engine_stopped": return "L’écriture de la configuration a échoué. Le moteur reste arrêté ; la configuration précédente a été conservée pour récupération.";
    case "service_stopped": return "Le service moteur est arrêté ou indisponible.";
    case "engine_organization_mismatch": return "Le moteur appartient à une autre organisation. Sélectionnez cette organisation avant de le raccorder.";
    case "engine_authorization_expired": return "Le profil autorisé du moteur a expiré. Son autorisation doit être renouvelée avant le raccordement.";
    case "release_signer_mismatch": case "invalid_service_identity": return "Le service détecté ne correspond pas au moteur Kermaria de cette installation. Le raccordement est refusé.";
    case "invalid_configuration_permissions": return "Les permissions de la configuration du moteur ne permettent pas un raccordement sécurisé.";
    case "setup_in_progress": case "service_transition_in_progress": return "Une opération sur le moteur est déjà en cours. Patientez, puis vérifiez à nouveau.";
    case "engine_configuration_or_service_unavailable": return "Le service moteur ou son profil est inaccessible. Vérifiez sa configuration et son autorisation.";
    case "configuration_unavailable": case "invalid_configuration": return "La configuration du moteur est indisponible ou invalide.";
    case "restart_required": case "engine_running_restart_required": case "engine_config_locked": return "Le moteur fonctionne. Autorisez son redémarrage pour appliquer le raccordement.";
    case "config_changed": case "configuration_changed": case "config_conflict": return "La configuration a changé depuis la vérification. Vérifiez à nouveau le moteur.";
    default: return "Le moteur ne peut pas être vérifié. Vérifiez que son service est installé, configuré et accessible.";
  }
}
function backendMessage(data: unknown): string | undefined {
  if (!object(data)) return undefined;
  const messages = [data.reason, data.error, data.engineMessage, data.message]
    .filter((value): value is string => typeof value === "string" && value.trim().length > 0)
    .map(unavailableReason);
  return [...new Set(messages)].join(" ") || undefined;
}
async function post(path: string, body: object, token: string, reason?: string): Promise<{ ok: boolean; status: number; data: unknown }> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (reason) Object.assign(headers, auditHeaders(reason));
  const response = await fetch(path, { method: "POST", credentials: "same-origin", cache: "no-store", headers, body: JSON.stringify(body) });
  let data: unknown = null;
  try { data = await response.json(); } catch { /* A missing response is not an acknowledgement. */ }
  return { ok: response.ok, status: response.status, data };
}

export default function EngineConnectionWizard({ organizationId, token = "", disabled, onClose }: Props) {
  const [step, setStep] = useState<"inspect" | "confirm" | "result">("inspect");
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [result, setResult] = useState<ApplyResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("");
  const [restart, setRestart] = useState(false);
  const inspect = useCallback(async () => {
    setBusy(true); setError(""); setInspection(null); setResult(null); setStep("inspect");
    try {
      const response = await post("/api/v1/engine-setup/inspect", { organizationId }, token);
      const data = response.data;
      if (object(data) && data.available === false) { setError(backendMessage(data) ?? unavailableReason(data.reason)); return; }
      if (!response.ok) { setError(backendMessage(data) ?? errorMessage(response.status)); return; }
      if (!object(data) || data.available !== true || data.organizationId !== organizationId || typeof data.serviceState !== "string" || typeof data.engineConfigSha256 !== "string" || !/^[a-fA-F0-9]{64}$/.test(data.engineConfigSha256) || typeof data.linked !== "boolean") {
        setError("Réponse de vérification invalide ou contrat incompatible : état du moteur inconnu."); return;
      }
      setInspection(data as Inspection);
    } catch { setError("Impossible de joindre le service de gestion. État du moteur inconnu."); }
    finally { setBusy(false); }
  }, [organizationId, token]);
  useEffect(() => { void inspect(); }, [inspect]);

  async function apply(event: FormEvent) {
    event.preventDefault();
    if (!inspection || !reason.trim() || disabled || busy) return;
    setBusy(true); setError("");
    try {
      const response = await post("/api/v1/engine-setup/apply", { organizationId, expectedConfigSha256: inspection.engineConfigSha256, reason: reason.trim(), restart }, token, reason.trim());
      const data = response.data;
      if (object(data) && typeof data.applied === "boolean") {
        setResult({ applied: data.applied, engineVerified: typeof data.engineVerified === "boolean" ? data.engineVerified : null, restartRequested: restart, message: backendMessage(data) ?? (!response.ok ? errorMessage(response.status) : undefined) });
        setStep("result"); return;
      }
      if (response.status === 409) { setInspection(null); setStep("inspect"); setError(backendMessage(data) ?? errorMessage(response.status)); return; }
      setResult({ applied: null, engineVerified: null, restartRequested: restart, message: backendMessage(data) ?? (response.ok ? "Réponse d’application non reconnue." : errorMessage(response.status)) });
      setStep("result");
    } catch {
      setResult({ applied: null, engineVerified: null, restartRequested: restart, message: "La réponse du serveur n’a pas été reçue." }); setStep("result");
    } finally { setBusy(false); }
  }
  return <div className="ecw-overlay"><div className="ecw-dialog" role="dialog" aria-modal="true" aria-labelledby="ecw-title">
    <header><div><p className="ecw-eyebrow">Configuration du moteur</p><h3 id="ecw-title">Relier l’annuaire au moteur</h3></div><button type="button" disabled={busy} onClick={() => onClose(result?.applied === true)}>Fermer</button></header>
    <ol className="ecw-steps" aria-label="Étapes"><li aria-current={step === "inspect" ? "step" : undefined}>1. Vérifier le moteur</li><li aria-current={step === "confirm" ? "step" : undefined}>2. Confirmer</li><li aria-current={step === "result" ? "step" : undefined}>3. Résultat</li></ol>
    {step === "inspect" && <section><h4>Vérifier le moteur installé</h4><p>Recherchez le moteur Kermaria de cette organisation.</p>{busy && <p role="status">Vérification en cours…</p>}{error && <p className="ecw-error" role="alert">{error}</p>}{inspection && <div className="ecw-summary"><p><strong>Organisation :</strong> {inspection.organizationId}</p><p><strong>État du service :</strong> {inspection.serviceState}</p>{typeof inspection.port === "number" && <p><strong>Port détecté :</strong> {inspection.port}</p>}<p><strong>Annuaire :</strong> {inspection.linked ? "lié" : "non lié"}</p></div>}<div className="ecw-actions"><button type="button" disabled={busy} onClick={() => void inspect()}>Vérifier à nouveau</button><button type="button" disabled={busy || disabled || !inspection} onClick={() => setStep("confirm")}>Continuer</button></div></section>}
    {step === "confirm" && inspection && <section><h4>Confirmer le raccordement</h4><p>Le moteur sera raccordé à l’annuaire de cette installation. Si le moteur fonctionne, autorisez son redémarrage pour appliquer le raccordement.</p><form onSubmit={apply}><fieldset disabled={busy}><label>Motif de la modification<input value={reason} onChange={e => setReason(e.target.value)} required maxLength={1024} /></label><label className="ecw-check"><input type="checkbox" checked={restart} onChange={e => setRestart(e.target.checked)} /> Autoriser le redémarrage du moteur</label><p>Le redémarrage peut interrompre les sessions actives.</p>{error && <p className="ecw-error" role="alert">{error}</p>}<div className="ecw-actions"><button type="button" onClick={() => setStep("inspect")}>Retour</button><button type="submit" disabled={disabled || !reason.trim()}>{busy ? "Application en cours…" : "Appliquer"}</button></div></fieldset></form></section>}
    {step === "result" && result && <section><h4>Résultat</h4><div className="ecw-summary"><p><strong>Configuration :</strong> {result.applied === true ? "appliquée" : result.applied === false ? "non appliquée" : "résultat inconnu"}</p><p><strong>Moteur joignable :</strong> {result.engineVerified === true ? "oui" : result.engineVerified === false ? "non confirmé" : "inconnu"}</p><p><strong>Redémarrage :</strong> {result.restartRequested ? "demandé" : "non demandé"}</p></div>{result.message && <p role="status">{result.message}</p>}{result.applied === null && <p>Vérifiez à nouveau avant de réessayer.</p>}<div className="ecw-actions"><button type="button" disabled={busy} onClick={() => void inspect()}>Vérifier à nouveau</button><button type="button" onClick={() => onClose(true)}>Fermer et actualiser les sessions</button></div></section>}
  </div></div>;
}
