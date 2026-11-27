import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";
import { auditHeaders } from "./auditReason";

type Observation = { policyRevision: string; policySha256: string; observedAt: string; expired: boolean };

type RenewalState = "waiting" | "pending" | "observed" | "error" | "unavailable" | "not_configured" | "disabled";

export function AutomaticRenewalObservation({ organizationId, authorityId, token, disabled, expiredRevision, onRecovered }: {
  organizationId: string; authorityId?: string; token: string; disabled: boolean;
  expiredRevision?: string; onRecovered?: () => void;
}) {
  const { t } = useLanguage();
  const [state, setState] = useState<RenewalState | null>(null);
  const [canConfigure, setCanConfigure] = useState(false);
  const [activeAuthority, setActiveAuthority] = useState<string | null>(null);
  const [requiresServiceRestart, setRequiresServiceRestart] = useState(false);
  const [canAuthorizeRecovery, setCanAuthorizeRecovery] = useState(false);
  const [recoverAfterExpiry, setRecoverAfterExpiry] = useState(false);
  const [signingUnavailable, setSigningUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const path = "/api/v1/engine-setup/policy/automatic-renewal";
  useEffect(() => {
    const controller = new AbortController();
    let reading = false;
    setState(null);
    setCanConfigure(false);
    setActiveAuthority(null);
    setRequiresServiceRestart(false);
    setCanAuthorizeRecovery(false);
    setRecoverAfterExpiry(false);
    setSigningUnavailable(false);
    async function readStatus() {
      if (reading || document.hidden) return;
      reading = true;
      try {
        const query = new URLSearchParams({ organizationId, ...(authorityId ? { authorityId } : {}) });
        const response = await fetch(`${path}?${query}`, {
          credentials: "same-origin", cache: "no-store",
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]),
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (!response.ok) throw new Error("renewal_status_unavailable");
        const value: unknown = await response.json();
        if (!isObject(value) || typeof value.state !== "string") throw new Error("invalid_renewal_status");
        if (controller.signal.aborted) return;
        const returnedAuthority = typeof value.authorityId === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(value.authorityId) &&
          value.organizationId === organizationId && (!authorityId || authorityId === value.authorityId) ? value.authorityId : null;
        setRequiresServiceRestart(value.requiresServiceRestart === true);
        setCanAuthorizeRecovery(returnedAuthority !== null && value.canAuthorizeRecovery === true);
        setRecoverAfterExpiry(returnedAuthority !== null && value.recoverAfterExpiry === true);
        setSigningUnavailable(value.organizationId === organizationId && value.signingUnavailable === true);
        if (value.state === "unavailable" || value.state === "not_configured") {
          const selectable = value.state === "not_configured" && value.canConfigure === true && returnedAuthority !== null;
          setActiveAuthority(selectable ? returnedAuthority : null);
          setCanConfigure(selectable);
          setState(value.state);
        }
        else if (returnedAuthority === null) {
          setActiveAuthority(null); setCanConfigure(false); setState(null);
        }
        else if (value.state === "waiting" || value.state === "pending" || value.state === "observed" || value.state === "error" || value.state === "disabled") {
          setActiveAuthority(returnedAuthority);
          setCanConfigure(value.canConfigure !== false);
          setState(value.state);
          if (value.state === "observed" && value.recoverAfterExpiry === true && expiredRevision &&
              typeof value.revision === "number" && Number.isSafeInteger(value.revision) &&
              BigInt(value.revision) > BigInt(expiredRevision)) onRecovered?.();
        }
        else throw new Error("invalid_renewal_status");
      } catch {
        if (!controller.signal.aborted) {
          setCanConfigure(false); setCanAuthorizeRecovery(false); setSigningUnavailable(false); setState("unavailable");
        }
      } finally { reading = false; }
    }
    void readStatus();
    const cycle = window.setInterval(() => void readStatus(), 15_000);
    return () => { controller.abort(); window.clearInterval(cycle); };
  }, [organizationId, authorityId, token, refresh, expiredRevision, onRecovered]);
  async function configure(enabled: boolean) {
    if (disabled || busy || !activeAuthority ||
        (expiredRevision ? !enabled || !canAuthorizeRecovery : !canConfigure)) return;
    if (enabled && !window.confirm(requiresServiceRestart
      ? t("Autoriser la reprise et le renouvellement automatiques des accès VPN après vérification des droits ? Le service VPN pourra redémarrer.",
        "Allow automatic VPN access recovery and renewal after permissions are checked? The VPN service may restart.")
      : t("Autoriser ce serveur à renouveler cette politique avant son expiration, à droits inchangés ?",
        "Allow this server to renew this policy before expiry with the same permissions?"))) return;
    const reason = enabled ? t("Activation du renouvellement automatique", "Enable automatic renewal") :
      t("Désactivation du renouvellement automatique", "Disable automatic renewal");
    setBusy(true); setFailure(false);
    try {
      const response = await fetch(path, {
        method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...auditHeaders(reason), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ organizationId, authorityId: activeAuthority, enabled,
          ...(enabled && requiresServiceRestart ? { acceptServiceRestart: true, recoverAfterExpiry: true } : {}) }),
      });
      if (!response.ok) throw new Error("renewal_configuration_refused");
    } catch { setFailure(true); }
    finally { setRefresh(value => value + 1); setBusy(false); }
  }
  if (!state) return null;
  if (expiredRevision) return <div>
    {canAuthorizeRecovery ? <button type="button" className="primary" disabled={disabled || busy} onClick={() => void configure(true)}>
      {t("Rétablir les accès VPN", "Restore VPN access")}</button>
      : recoverAfterExpiry && state !== "error" && state !== "unavailable"
        ? <p role="status">{t("Le serveur vérifie et rétablit les accès VPN…", "The server is checking and restoring VPN access…")}</p>
        : signingUnavailable
        ? <p role="status">{t("Le service de signature doit être raccordé pour rétablir les accès VPN.", "Connect the signing service to restore VPN access.")}</p>
        : <p role="status">{t("Reprise automatique indisponible. Consultez les diagnostics du serveur.", "Automatic recovery is unavailable. Check server diagnostics.")}</p>}
    {failure && <p role="alert">{t("La reprise n’a pas pu être autorisée. Consultez les diagnostics du serveur.",
      "Recovery could not be authorized. Check server diagnostics.")}</p>}
  </div>;
  const message = {
    waiting: t("Programmation active.", "Schedule active."),
    pending: t("Renouvellement en attente de confirmation du moteur.", "Renewal awaiting engine confirmation."),
    observed: t("Dernier renouvellement confirmé par le moteur.", "Last renewal confirmed by the engine."),
    error: t("Échec de la dernière vérification. Consultez les journaux du serveur.", "The last check failed. Check the server logs."),
    unavailable: t("État indisponible.", "Status unavailable."),
    not_configured: t("Non configuré.", "Not configured."),
    disabled: t("Désactivé.", "Disabled."),
  }[state];
  const enable = state === "not_configured" || state === "disabled";
  return <section aria-label={t("Renouvellement automatique", "Automatic renewal")}>
    <h3>{t("Renouvellement automatique", "Automatic renewal")}</h3>
    <p role="status">{message}</p>
    {canConfigure && <button type="button" className="secondary" disabled={disabled || busy} onClick={() => void configure(enable)}>
      {enable ? t("Activer le renouvellement", "Enable renewal") : t("Désactiver le renouvellement", "Disable renewal")}
    </button>}
    {failure && <p role="alert">{t("Modification non confirmée. Vérifiez l’état du moteur et de la politique active.",
      "Change unconfirmed. Check the engine and active policy state.")}</p>}
  </section>;
}

export default function AuthorityEngineObservation({ organizationId, authorityId, token, published, disabled = false }: {
  organizationId: string; authorityId: string; token: string; published?: { revision: number; policySha256: string }; disabled?: boolean;
}) {
  const { t } = useLanguage();
  const [state, setState] = useState<{ status: "loading" } | { status: "unavailable" } | { status: "observed"; value: Observation }>({ status: "loading" });
  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading" });
    void (async () => {
      try {
        const response = await fetch(`/api/v1/policy-authoring/authorities/${encodeURIComponent(authorityId)}/engine-policy`, {
          credentials: "same-origin", cache: "no-store", signal: controller.signal, headers: token ? { Authorization: `Bearer ${token}` } : {}
        });
        if (!response.ok) throw new Error("unavailable");
        const value: unknown = await response.json();
        if (!isObject(value) || value.organizationId !== organizationId || value.authorityId !== authorityId || value.observationAvailable !== true ||
          typeof value.policyRevision !== "string" || !/^[1-9][0-9]*$/.test(value.policyRevision) ||
          typeof value.policySha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.policySha256) ||
          typeof value.observedAt !== "string" || !Number.isFinite(Date.parse(value.observedAt))) throw new Error("unavailable");
        if (!controller.signal.aborted) setState({ status: "observed", value: { policyRevision: value.policyRevision,
          policySha256: value.policySha256, observedAt: value.observedAt, expired: value.engineState === "administration_only" } });
      } catch { if (!controller.signal.aborted) setState({ status: "unavailable" }); }
    })();
    return () => controller.abort();
  }, [organizationId, authorityId, token]);
  return <><section aria-label={t("Observation de la politique du moteur", "Engine policy observation")}>
    <h3>{t("Politique observée dans le moteur", "Policy observed in the engine")}</h3>
    {state.status === "loading" ? <p role="status">{t("Lecture en cours…", "Reading…")}</p> : state.status === "unavailable" ?
      <p role="status">{t("Observation indisponible. Le moteur peut être arrêté ou détaché.", "Observation unavailable. The engine may be stopped or detached.")}</p> :
      <>{state.value.expired && <p role="alert">{t("Le moteur fonctionne en mode administration seule. Les connexions VPN sont suspendues car les autorisations ont expiré.", "The engine is in administration-only mode. VPN connections are suspended because access permissions have expired.")}</p>}
      <details><summary>{t("Détails de l’observation", "Observation details")}</summary><dl><dt>{t("Révision observée", "Observed revision")}</dt><dd>{state.value.policyRevision}</dd><dt>{t("Empreinte observée", "Observed fingerprint")}</dt><dd><code>{state.value.policySha256}</code></dd><dt>{t("Date de l’observation", "Observation time")}</dt><dd>{state.value.observedAt}</dd></dl></details>
      {!state.value.expired && published && Number.isSafeInteger(published.revision) && <p>{String(published.revision) === state.value.policyRevision &&
        published.policySha256 === state.value.policySha256 ? t("La dernière publication est chargée.", "The latest publication is loaded.") :
        t("Le moteur signale une version différente de la dernière publication.", "The engine reports a version different from the latest publication.")}</p>}</>}
  </section>{!(state.status === "observed" && state.value.expired) && <AutomaticRenewalObservation
    organizationId={organizationId} authorityId={authorityId} token={token} disabled={disabled}/>}</>;
}
