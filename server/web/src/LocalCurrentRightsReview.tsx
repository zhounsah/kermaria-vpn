import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject, type LocalHubScope } from "./localHubAccountApi";
import LocalRightsPublicationReview, { localRightsPreview, type LocalRightsPreview } from "./LocalRightsPublicationReview";
import { applyPublishedPolicy, confirmReviewedLocalRights, readTransitionRecovery } from "./policyTransition";

export default function LocalCurrentRightsReview({ scope, token, disabled, onBusyChange }: { scope: LocalHubScope; token: string; disabled: boolean; onBusyChange: (busy: boolean) => void }) {
  const { t } = useLanguage();
  const [preview, setPreview] = useState<LocalRightsPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [uncertain, setUncertain] = useState(false);
  const [applyOnServer, setApplyOnServer] = useState(false);
  useEffect(() => { onBusyChange(busy); return () => onBusyChange(false); }, [busy, onBusyChange]);

  async function post(path: string, body: unknown): Promise<any> {
    const response = await fetch(`/api/v1/policy-authoring/${path}`, {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body)
    });
    if (!response.ok) {
      const problem: unknown = await response.json().catch(() => null);
      throw new Error(isObject(problem) && typeof problem.error === "string" ? problem.error : `HTTP ${response.status}`);
    }
    return response.json();
  }
  function failure(error: unknown): string {
    const code = error instanceof Error ? error.message : "error";
    if (code === "local_rights_engine_unavailable") return t("État de la politique du moteur indisponible. Vérifiez le moteur avant de préparer une revue.", "Engine policy state unavailable. Check the engine before preparing a review.");
    if (code === "local_binding_trunk_requires_managed_membership") return t("Autorisez l’accès au trunk depuis les liaisons VPN du hub.", "Authorize trunk access from the hub’s VPN attachments.");
    if (code === "local_rights_authority_unavailable") return t("Autorité ou historique signé indisponible pour la politique observée.", "Authority or signed history unavailable for the observed policy.");
    if (code === "local_rights_revision_changed") return t("Les comptes ont changé. Fermez la revue et rechargez les comptes du hub.", "Accounts changed. Close the review and reload the hub accounts.");
    return t("Revue refusée ou indisponible. Vérifiez les droits et l’état du moteur avant de réessayer.", "Review refused or unavailable. Check the rights and engine state before retrying.");
  }
  async function prepare() {
    if (disabled || busy || uncertain) return;
    setBusy(true); setNotice(""); setPreview(null);
    try {
      const result = await post("local-rights/prepare-current", { organizationId: scope.organizationId, hubId: scope.hubId, accountRevision: scope.revision });
      if (!isObject(result) || typeof result.baseRevision !== "number" || !Number.isSafeInteger(result.baseRevision) || result.baseRevision <= 0) throw new Error("invalid_review");
      const parsed = localRightsPreview(result, scope.hubId, scope.revision, result.baseRevision);
      if (parsed.review && (typeof parsed.review.authorityId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(parsed.review.authorityId) || typeof parsed.review.trustSha256 !== "string" || !/^[a-f0-9]{64}$/.test(parsed.review.trustSha256))) throw new Error("invalid_review");
      setPreview(parsed);
    } catch (error) { setNotice(failure(error)); }
    finally { setBusy(false); }
  }
  async function confirm() {
    const review = preview?.review;
    if (!review || disabled || busy || uncertain) return;
    setBusy(true); setPreview(null); setNotice("");
    let published = false;
    try {
      if (applyOnServer && (await readTransitionRecovery(token)).manualReviewRequired) throw new Error("policy_transition_recovery_required");
      const queued = await confirmReviewedLocalRights(review.confirmationSha256, review.policySha256, post, applyOnServer, applyOnServer);
      published = true;
      if (applyOnServer && review.authorityId && review.trustSha256) {
        const applied = queued ? null : await applyPublishedPolicy({ organizationId: scope.organizationId, authorityId: review.authorityId, revision: review.revision, policySha256: review.policySha256, trustSha256: review.trustSha256 }, token, "Local hub rights publication", post, true, true);
        setNotice(applied?.applicationState === "applied" ? t("Politique appliquée et vérifiée auprès du moteur.", "Policy applied and verified with the engine.") : t("Politique préparée. Son application par le moteur reste en attente.", "Policy staged. Engine application is pending."));
      } else setNotice(t("Politique publiée. L’application au moteur n’est pas confirmée : relisez son état depuis les comptes du hub.", "Policy published. Engine application is not confirmed: check its state from the hub accounts."));
      setUncertain(true);
    } catch (error) {
      setUncertain(true);
      setNotice(published ? t("Politique publiée ; application au moteur non confirmée. Vérifiez le moteur et le point de contrôle avant toute reprise.", "Policy published; engine application unconfirmed. Check the engine and checkpoint before resuming.") : t("Publication non confirmée. Vérifiez l’inventaire et l’état du moteur avant toute nouvelle revue.", "Publication unconfirmed. Check the inventory and engine state before another review."));
    } finally { setBusy(false); }
  }
  return <section aria-label={t("Publication des accès du hub", "Hub access publication")}>
    <p>{t("Préparez la revue des droits locaux, des liaisons et des règles réseau à partir de la politique observée et de la configuration enregistrée.", "Review local rights, attachments and network rules using the observed policy and saved configuration.")}</p>
    {notice && <p role="status">{notice}</p>}
    {!preview && <button type="button" disabled={disabled || busy || uncertain} onClick={() => void prepare()}>{t("Préparer la revue des droits", "Prepare rights review")}</button>}
    {preview && <><LocalRightsPublicationReview preview={preview} simple/>{preview.review && <><p>{t("La revue expire après deux minutes et nécessite une confirmation explicite.", "The review expires after two minutes and requires explicit confirmation.")}</p><label><input type="checkbox" checked={applyOnServer} disabled={disabled || busy} onChange={event => setApplyOnServer(event.target.checked)}/>{t("Appliquer aussi au moteur. J’autorise la déconnexion des sessions si nécessaire. Sur une installation historique, j’autorise la garde du checkpoint sur ce serveur et le redémarrage.", "Also apply to the engine. I authorize disconnecting sessions if needed. On a legacy installation, I authorize checkpoint custody on this server and a restart.")}</label><button type="button" className="primary" disabled={disabled || busy} onClick={() => void confirm()}>{applyOnServer ? t("Confirmer et appliquer", "Confirm and apply") : t("Confirmer la publication", "Confirm publication")}</button></>}<button type="button" disabled={busy} onClick={() => { setPreview(null); setApplyOnServer(false); }}>{t("Annuler la revue", "Cancel review")}</button></>}
  </section>;
}
