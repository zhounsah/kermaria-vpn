import { useEffect, useState } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";

const route = "/api/v1/engine-setup/provision/automatic-start";
type Status = { state: string; enabled: boolean; available: boolean };
type Props = { organizationId: string; token: string; reason: string; disabled: boolean; running: boolean };

export default function EngineStartupSettings({ organizationId, token, reason, disabled, running }: Props) {
  const { t } = useLanguage();
  const [status, setStatus] = useState<Status | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setStatus(null);
    void fetch(`${route}?organization=${encodeURIComponent(organizationId)}`, {
      credentials: "same-origin", cache: "no-store", headers: token ? { Authorization: `Bearer ${token}` } : {},
      signal: controller.signal,
    }).then(async response => {
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (!controller.signal.aborted) {
        setStatus({ state: typeof data.state === "string" ? data.state : "unavailable",
          available: data.available === true, enabled: data.enabled === true });
      }
    }).catch(() => {
      if (!controller.signal.aborted) setStatus({ state: "unavailable", available: false, enabled: false });
    });
    return () => controller.abort();
  }, [organizationId, token, refresh]);

  async function save(enabled: boolean) {
    setBusy(true);
    setError(false);
    try {
      const response = await fetch(route, {
        method: "PUT", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...auditHeaders(reason),
          ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ organizationId, enabled }),
      });
      if (!response.ok) throw new Error();
      const confirmed = await response.json();
      if (confirmed.enabled !== enabled || confirmed.state !== (enabled ? "scheduled" : "disabled")) throw new Error();
    } catch {
      setError(true);
    } finally {
      setStatus(null);
      setRefresh(value => value + 1);
      setBusy(false);
    }
  }

  const labels: Record<string, string> = {
    disabled: t("Désactivé", "Disabled"),
    scheduled: t("Activé pour le prochain démarrage de Windows", "Enabled for the next Windows startup"),
    pending: t("En attente de vérification", "Awaiting verification"),
    starting: t("Démarrage à vérifier", "Startup awaiting verification"),
    verified: t("Démarrage du moteur vérifié depuis le dernier démarrage de Windows", "Engine startup verified since Windows last booted"),
    already_running: t("Moteur déjà en cours d’exécution lors de la vérification", "Engine was already running when checked"),
    stopped_manually: t("Moteur arrêté depuis la console. Le démarrage automatique reste activé.", "Engine stopped from the console. Automatic startup is still enabled."),
    error: t("La reprise du moteur reste à vérifier. Consultez les diagnostics.", "Engine recovery still needs verification. Check Diagnostics."),
    unavailable: t("Indisponible sur cette installation", "Unavailable on this installation"),
  };

  return <section>
    <h5>{t("Démarrage du moteur avec Windows", "Start the engine with Windows")}</h5>
    <p aria-live="polite">{status ? (labels[status.state] ?? labels.unavailable) : t("Lecture de l’état…", "Checking status…")}</p>
    {error && <p role="alert">{t("Le changement n’a pas été confirmé. Vérifiez l’état du moteur et du service d’administration.",
      "The change was not confirmed. Check the engine and management service status.")}</p>}
    {(status?.available || status?.enabled) && <button type="button" className="secondary"
      disabled={disabled || busy || (!status.enabled && !running)} onClick={() => void save(!status.enabled)}>
      {status.enabled ? t("Désactiver le démarrage automatique", "Disable automatic startup") :
        t("Activer le démarrage automatique", "Enable automatic startup")}
    </button>}
  </section>;
}
