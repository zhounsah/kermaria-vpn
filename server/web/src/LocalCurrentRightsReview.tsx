import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject, type LocalHubScope } from "./localHubAccountApi";
import LocalRightsPublicationReview, { localRightsPreview, type LocalRightsPreview } from "./LocalRightsPublicationReview";
import { requestLocalRightsApplication } from "./policyTransition";

export default function LocalCurrentRightsReview({ scope, token, disabled, onBusyChange }: { scope: LocalHubScope; token: string; disabled: boolean; onBusyChange: (busy: boolean) => void }) {
  const { t } = useLanguage();
  const [preview, setPreview] = useState<LocalRightsPreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [uncertain, setUncertain] = useState(false);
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
    try {
      await requestLocalRightsApplication(review.confirmationSha256, review.policySha256, post,
        (preview?.physicalBridgeVlans?.length ?? 0) > 0);
      setNotice(t("Application demandée. Suivez l’état des accès dans les comptes du hub.",
        "Application requested. Follow access status in the hub accounts."));
      setUncertain(true);
    } catch (error) {
      if (error instanceof Error && error.message === "confirmed_rights_application_unavailable")
        setNotice(t("L’application automatique des accès est indisponible sur ce serveur.",
          "Automatic access application is unavailable on this server."));
      else {
        setUncertain(true);
        setNotice(t("Application non confirmée. Vérifiez l’état des accès du hub avant de réessayer.",
          "Application unconfirmed. Check the hub access status before retrying."));
      }
    } finally { setBusy(false); }
  }
  return <section aria-label={t("Application des accès du hub", "Hub access application")}>
    {notice && <p role="status">{notice}</p>}
    {!preview && <button type="button" disabled={disabled || busy || uncertain} onClick={() => void prepare()}>{t("Préparer la revue des droits", "Prepare rights review")}</button>}
    {preview && <>
      <LocalRightsPublicationReview preview={preview} simple/>
      {preview.review && <>
        <p>{t("L’application peut interrompre les sessions VPN actives.", "Applying access may interrupt active VPN sessions.")}</p>
        {preview.physicalBridgeVlans?.length ? <p>{t(
          `Les liaisons concernées pourront accéder aux réseaux physiques des VLAN ${preview.physicalBridgeVlans.join(", ")}.`,
          `The affected attachments may access the physical networks on VLANs ${preview.physicalBridgeVlans.join(", ")}.`)}</p> : null}
        <button type="button" className="primary" disabled={disabled || busy} onClick={() => void confirm()}>
          {t("Appliquer les accès", "Apply access")}
        </button>
      </>}
      <button type="button" disabled={busy} onClick={() => setPreview(null)}>{t("Annuler la revue", "Cancel review")}</button>
    </>}
  </section>;
}
