import { useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";

type Candidate = { sha256: string; subject: string; issuer: string; notAfter: string };
type Props = {
  organizationId: string; currentSha256: string; token: string; disabled: boolean;
  onBusy: (busy: boolean) => void; onActivated: () => void;
};
const inventoryPath = "/api/v1/engine-setup/server-certificates";
const hash = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/i.test(value);
function candidate(value: unknown): value is Candidate {
  return isObject(value) && hash(value.sha256) && typeof value.subject === "string" &&
    typeof value.issuer === "string" && typeof value.notAfter === "string" && Number.isFinite(Date.parse(value.notAfter));
}

export default function ServerCertificateActivation({ organizationId, currentSha256, token, disabled, onBusy, onActivated }: Props) {
  const { t, language } = useLanguage();
  const [candidates, setCandidates] = useState<Candidate[] | null>(null);
  const [selected, setSelected] = useState("");
  const [serverName, setServerName] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [message, setMessage] = useState("");
  const [requiresRefresh, setRequiresRefresh] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    void fetch(inventoryPath, { credentials: "same-origin", cache: "no-store",
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]), headers: token ? { Authorization: `Bearer ${token}` } : {} })
      .then(async response => {
        const result: unknown = await response.json();
        if (!response.ok || !isObject(result) || result.available !== true ||
          !Array.isArray(result.certificates) || result.certificates.length > 256 || !result.certificates.every(candidate))
          throw new Error();
        if (!controller.signal.aborted)
          setCandidates(result.certificates.filter(entry => entry.sha256.toLowerCase() !== currentSha256.toLowerCase()));
      }).catch(() => {
        if (!controller.signal.aborted) setMessage(t("Inventaire des certificats Windows indisponible.", "Windows certificate inventory unavailable."));
      });
    return () => controller.abort();
  }, [token, currentSha256, t]);

  async function activate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const certificate = candidates?.find(item => item.sha256 === selected);
    if (disabled || requiresRefresh || !accepted || !serverName.trim() || !certificate) return;
    setMessage("");
    onBusy(true);
    try {
      const response = await fetch(`${inventoryPath}/activate`, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...auditHeaders(t("Remplacement du certificat serveur VPN", "Replace VPN server certificate")) },
        body: JSON.stringify({ organizationId, expectedCurrentSha256: currentSha256, certificateSha256: certificate.sha256,
          serverName: serverName.trim(), acceptSessionInterruption: true }),
      });
      const result: unknown = await response.json();
      if (!isObject(result)) throw new Error();
      if (response.ok && result.ok === true && result.status === "applied" && result.certificateSha256 === certificate.sha256) {
        onActivated();
        return;
      }
      if (result.status === "restored") {
        setMessage(t("L’activation a échoué. Le moteur confirme la reprise avec le certificat précédent.",
          "Activation failed. The engine confirms it recovered with the previous certificate."));
      } else if (result.status === "manual_review") {
        setRequiresRefresh(true);
        setMessage(t("L’état du moteur doit être vérifié. Consultez les diagnostics avant de réessayer.",
          "Engine state requires verification. Check Diagnostics before retrying."));
      } else if (result.status === "refused") {
        setMessage(result.reason === "current_certificate_name_mismatch" || result.reason === "certificate_unsuitable_for_activation" ?
          t("Vérifiez que le nom DNS utilisé par les clients est couvert par les deux certificats et que le nouveau certificat convient aux profils VPN.",
            "Check that both certificates cover the clients’ DNS name and that the replacement is suitable for VPN profiles.") :
          t("Activation refusée. Actualisez l’état du moteur et vérifiez les diagnostics avant de réessayer.",
            "Activation refused. Refresh the engine state and check Diagnostics before retrying."));
      } else throw new Error();
    } catch {
      setRequiresRefresh(true);
      setMessage(t("Résultat de l’activation inconnu. Actualisez la page des certificats avant toute nouvelle tentative.",
        "Activation outcome unknown. Refresh the certificate page before trying again."));
    } finally {
      setAccepted(false);
      onBusy(false);
    }
  }

  return <form onSubmit={event => void activate(event)} className="sc-advanced">
    <label>{t("Nouveau certificat", "Replacement certificate")}
      <select required value={selected} disabled={disabled || requiresRefresh || !candidates?.length}
        onChange={event => { setSelected(event.target.value); setAccepted(false); }}>
        <option value="">{candidates?.length === 0 ? t("Aucun autre certificat disponible", "No other certificate available")
          : t("Choisir dans le magasin Windows", "Choose from the Windows certificate store")}</option>
        {candidates?.map(entry => <option key={entry.sha256} value={entry.sha256}>
          {entry.subject} · {entry.issuer} · {new Date(entry.notAfter).toLocaleDateString(language)}
        </option>)}
      </select>
    </label>
    <label>{t("Nom DNS utilisé par les clients VPN", "DNS name used by VPN clients")}
      <input required maxLength={253} autoComplete="off" disabled={disabled || requiresRefresh}
        value={serverName} onChange={event => { setServerName(event.target.value); setAccepted(false); }}/>
    </label>
    <p>{t("Les clients dont le profil est épinglé à l’ancien certificat auront besoin d’un profil mis à jour.",
      "Clients pinned to the previous certificate will need an updated profile.")}</p>
    <label className="sc-confirm"><input type="checkbox" required checked={accepted} disabled={disabled || requiresRefresh}
      onChange={event => setAccepted(event.target.checked)}/>
      {t("J’autorise le redémarrage du moteur VPN et l’interruption des sessions actives.",
        "I authorize restarting the VPN engine and interrupting active sessions.")}
    </label>
    <button className="primary" type="submit" disabled={disabled || requiresRefresh || !selected || !serverName.trim() || !accepted}>
      {t("Activer le nouveau certificat", "Activate the replacement certificate")}
    </button>
    {message && <p role="alert">{message}</p>}
  </form>;
}
