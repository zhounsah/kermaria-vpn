import { useLanguage, translate } from "./i18n";
import { auditHeaders } from "./auditReason";
import { lazy, Suspense, useCallback, useEffect, useState, type FormEvent } from "react";
import "./EngineConnectionWizard.css";

const EngineConfigurationWizard = lazy(() => import("./EngineConfigurationWizard"));

type Props = { organizationId: string; token?: string; disabled: boolean; onClose: (refreshSessions: boolean) => void };
type Inspection = { available: true; organizationId: string; serviceState: string; engineConfigSha256: string; linked: boolean; port?: number };
type ApplyResult = { applied: boolean | null; engineVerified: boolean | null; restartRequested: boolean; message?: string };
const object = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value);
function errorMessage(status: number): string {
  if (status === 401) return translate("Connexion administrateur requise. Reconnectez-vous.", "Administrator sign-in required. Please sign in again.");
  if (status === 403) return translate("Accès refusé pour ce compte administrateur.", "Access denied for this administrator account.");
  if (status === 409) return translate("L’opération a été refusée. Vérifiez à nouveau le moteur avant de continuer.", "The operation was refused. Check the engine again before continuing.");
  return `${translate("Service indisponible ou requête refusée", "Service unavailable or request denied")} (HTTP ${status}).`;
}
function unavailableReason(reason: unknown): string {
  switch (reason) {
    case "service_not_found": case "not_installed": case "engine_not_installed": case "engine_service_absent": return translate("Le service moteur Kermaria installé est introuvable. Un moteur configuré et autorisé est nécessaire.", "The installed Kermaria engine service could not be found. A configured and authorized engine is required.");
    case "engine_linked": return translate("Le moteur est raccordé à l’annuaire et la gestion des sessions est accessible.", "The engine is linked to the directory and session management is available.");
    case "configuration_applied_engine_not_verified": return translate("Le raccordement est enregistré. Le moteur est arrêté ou son API de contrôle ne répond pas encore.", "The link is saved. The engine is stopped or its control API is not responding yet.");
    case "engine_stop_timeout": return translate("Le moteur ne s’est pas arrêté dans le délai prévu. Aucune fermeture forcée n’a été demandée.", "The engine did not stop within the expected time. No forced shutdown was requested.");
    case "engine_start_timeout": return translate("Le raccordement est enregistré, mais le démarrage du moteur n’a pas été confirmé. Vérifiez ses autorisations et son état avant de réessayer.", "The link is saved, but engine startup was not confirmed. Check its authorization and status before retrying.");
    case "configuration_write_incomplete_engine_stopped": return translate("L’écriture de la configuration a échoué. Le moteur reste arrêté ; la configuration précédente a été conservée pour récupération.", "Configuration writing failed. The engine remains stopped; the previous configuration was retained for recovery.");
    case "service_stopped": return translate("Le service moteur est arrêté ou indisponible.", "The engine service is stopped or unavailable.");
    case "engine_organization_mismatch": return translate("Le moteur appartient à une autre organisation. Sélectionnez cette organisation avant de le raccorder.", "The engine belongs to another organization. Select that organization before linking it.");
    case "engine_authorization_expired": return translate("Le profil autorisé du moteur a expiré. Son autorisation doit être renouvelée avant le raccordement.", "The authorized engine profile has expired. Its authorization must be renewed before linking.");
    case "release_signer_mismatch": case "invalid_service_identity": return translate("Le service détecté ne correspond pas au moteur Kermaria de cette installation. Le raccordement est refusé.", "The detected service does not match this installation’s Kermaria engine. Linking is refused.");
    case "invalid_configuration_permissions": return translate("Les permissions de la configuration du moteur ne permettent pas un raccordement sécurisé.", "Engine configuration permissions do not allow secure linking.");
    case "setup_in_progress": case "service_transition_in_progress": return translate("Une opération sur le moteur est déjà en cours. Patientez, puis vérifiez à nouveau.", "An engine operation is already in progress. Wait, then check again.");
    case "engine_configuration_or_service_unavailable": return translate("Le service moteur ou son profil est inaccessible. Vérifiez sa configuration et son autorisation.", "The engine service or its profile is unavailable. Check configuration and authorization.");
    case "configuration_unavailable": case "invalid_configuration": return translate("La configuration du moteur est indisponible ou invalide.", "The engine configuration is unavailable or invalid.");
    case "restart_required": case "engine_running_restart_required": case "engine_config_locked": return translate("Le moteur fonctionne. Autorisez son redémarrage pour appliquer le raccordement.", "The engine is running. Authorize a restart to apply the link.");
    case "config_changed": case "configuration_changed": case "config_conflict": return translate("La configuration a changé depuis la vérification. Vérifiez à nouveau le moteur.", "Configuration changed since inspection. Check the engine again.");
    default: return translate("Le moteur ne peut pas être vérifié. Vérifiez que son service est installé, configuré et accessible.", "The engine cannot be checked. Ensure its service is installed, configured and reachable.");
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
  const { t } = useLanguage();
  const [configure,setConfigure]=useState(false);
  const [step, setStep] = useState<"inspect" | "confirm" | "result">("inspect");
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [result, setResult] = useState<ApplyResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const reason = "Raccordement du moteur et de l’annuaire depuis la console";
  const [restart, setRestart] = useState(false);
  const inspect = useCallback(async () => {
    setBusy(true); setError(""); setInspection(null); setResult(null); setStep("inspect");
    try {
      const response = await post("/api/v1/engine-setup/inspect", { organizationId }, token);
      const data = response.data;
      if (object(data) && data.available === false) { setError(backendMessage(data) ?? unavailableReason(data.reason)); return; }
      if (!response.ok) { setError(backendMessage(data) ?? errorMessage(response.status)); return; }
      if (!object(data) || data.available !== true || data.organizationId !== organizationId || typeof data.serviceState !== "string" || typeof data.engineConfigSha256 !== "string" || !/^[a-fA-F0-9]{64}$/.test(data.engineConfigSha256) || typeof data.linked !== "boolean") {
        setError(translate("Réponse de vérification invalide ou contrat incompatible : état du moteur inconnu.", "Invalid inspection response or incompatible contract: engine state unknown.")); return;
      }
      if(data.commercial===true){setConfigure(true);return;}
      setInspection(data as Inspection);
    } catch { setError(translate("Impossible de joindre le service de gestion. État du moteur inconnu.", "Unable to reach the management service. Engine state unknown.")); }
    finally { setBusy(false); }
  }, [organizationId, token]);
  useEffect(() => { void inspect(); }, [inspect]);

  async function apply(event: FormEvent) {
    event.preventDefault();
    if (!inspection || disabled || busy) return;
    setBusy(true); setError("");
    try {
      const response = await post("/api/v1/engine-setup/apply", { organizationId, expectedConfigSha256: inspection.engineConfigSha256, reason: reason.trim(), restart }, token, reason.trim());
      const data = response.data;
      if (object(data) && typeof data.applied === "boolean") {
        setResult({ applied: data.applied, engineVerified: typeof data.engineVerified === "boolean" ? data.engineVerified : null, restartRequested: restart, message: backendMessage(data) ?? (!response.ok ? errorMessage(response.status) : undefined) });
        setStep("result"); return;
      }
      if (response.status === 409) { setInspection(null); setStep("inspect"); setError(backendMessage(data) ?? errorMessage(response.status)); return; }
      setResult({ applied: null, engineVerified: null, restartRequested: restart, message: backendMessage(data) ?? (response.ok ? translate("Réponse d’application non reconnue.", "Unrecognized apply response.") : errorMessage(response.status)) });
      setStep("result");
    } catch {
      setResult({ applied: null, engineVerified: null, restartRequested: restart, message: translate("La réponse du serveur n’a pas été reçue.", "No response was received from the server.") }); setStep("result");
    } finally { setBusy(false); }
  }
  if(configure)return <Suspense fallback={<p role="status">{t("Ouverture de la configuration du moteur…", "Opening engine configuration…")}</p>}>
    <EngineConfigurationWizard organizationId={organizationId} token={token} disabled={disabled} onClose={refresh=>onClose(refresh)}/>
  </Suspense>;
  return <div className="ecw-overlay"><div className="ecw-dialog" role="dialog" aria-modal="true" aria-labelledby="ecw-title">
    <header><div><p className="ecw-eyebrow">{t("Configuration du moteur", "Engine configuration")}</p><h3 id="ecw-title">{t("Relier l’annuaire au moteur", "Link the directory to the engine")}</h3></div><button type="button" disabled={busy} onClick={() => onClose(result?.applied === true)}>{t("Fermer", "Close")}</button></header>
    <button type="button" className="primary" disabled={busy||disabled} onClick={()=>setConfigure(true)}>{t("Configurer ou installer le moteur VPN","Configure or install the VPN engine")}</button>
    <ol className="ecw-steps" aria-label={t("Étapes", "Steps")}><li aria-current={step === "inspect" ? "step" : undefined}>{t("1. Vérifier le moteur", "1. Check engine")}</li><li aria-current={step === "confirm" ? "step" : undefined}>{t("2. Confirmer", "2. Confirm")}</li><li aria-current={step === "result" ? "step" : undefined}>{t("3. Résultat", "3. Result")}</li></ol>
    {step === "inspect" && <section><h4>{t("Vérifier le moteur installé", "Check installed engine")}</h4><p>{t("Recherchez le moteur Kermaria de cette organisation.", "Find this organization’s Kermaria engine.")}</p>{busy && <p role="status">{t("Vérification en cours…", "Checking…")}</p>}{error && <p className="ecw-error" role="alert">{error}</p>}{inspection && <div className="ecw-summary"><p><strong>{t("Organisation :", "Organization:")}</strong> {inspection.organizationId}</p><p><strong>{t("État du service :", "Service state:")}</strong> {inspection.serviceState}</p>{typeof inspection.port === "number" && <p><strong>{t("Port détecté :", "Detected port:")}</strong> {inspection.port}</p>}<p><strong>{t("Annuaire :", "Directory:")}</strong> {inspection.linked ? translate("lié", "linked") : translate("non lié", "not linked")}</p></div>}<div className="ecw-actions"><button type="button" disabled={busy} onClick={() => void inspect()}>{t("Vérifier à nouveau", "Check again")}</button><button type="button" disabled={busy || disabled || !inspection} onClick={() => setStep("confirm")}>{t("Continuer", "Continue")}</button></div></section>}
    {step === "confirm" && inspection && <section><h4>{t("Confirmer le raccordement", "Confirm link")}</h4><p>{t("Le moteur sera raccordé à l’annuaire de cette installation. Si le moteur fonctionne, autorisez son redémarrage pour appliquer le raccordement.", "The engine will be linked to this installation’s directory. If it is running, authorize its restart to apply the link.")}</p><form onSubmit={apply}><fieldset disabled={busy}><label className="ecw-check"><input type="checkbox" checked={restart} onChange={e => setRestart(e.target.checked)} /> {t("Autoriser le redémarrage du moteur", "Authorize engine restart")}</label><p>{t("Le redémarrage peut interrompre les sessions actives.", "Restarting may interrupt active sessions.")}</p>{error && <p className="ecw-error" role="alert">{error}</p>}<div className="ecw-actions"><button type="button" onClick={() => setStep("inspect")}>{t("Retour", "Back")}</button><button type="submit" disabled={disabled}>{busy ? translate("Application en cours…", "Applying…") : translate("Appliquer", "Apply")}</button></div></fieldset></form></section>}
    {step === "result" && result && <section><h4>{t("Résultat", "Result")}</h4><div className="ecw-summary"><p><strong>{t("Configuration :", "Configuration:")}</strong> {result.applied === true ? translate("appliquée", "applied") : result.applied === false ? translate("non appliquée", "not applied") : translate("résultat inconnu", "outcome unknown")}</p><p><strong>{t("Moteur joignable :", "Engine reachable:")}</strong> {result.engineVerified === true ? translate("oui", "yes") : result.engineVerified === false ? translate("non confirmé", "unconfirmed") : translate("inconnu", "unknown")}</p><p><strong>{t("Redémarrage :", "Restart:")}</strong> {result.restartRequested ? translate("demandé", "requested") : translate("non demandé", "not requested")}</p></div>{result.message && <p role="status">{result.message}</p>}{result.applied === null && <p>{t("Vérifiez à nouveau avant de réessayer.", "Check again before retrying.")}</p>}<div className="ecw-actions"><button type="button" disabled={busy} onClick={() => void inspect()}>{t("Vérifier à nouveau", "Check again")}</button><button type="button" onClick={() => onClose(true)}>{t("Fermer et actualiser les sessions", "Close and refresh sessions")}</button></div></section>}
  </div></div>;
}
