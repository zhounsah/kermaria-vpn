import { lazy, Suspense, useEffect, useState } from "react";
import { useLanguage, translate } from "./i18n";
import EngineConnectionWizard from "./EngineConnectionWizard";
import ServerCertificateRequest from "./ServerCertificateRequest";
import ServerCertificateActivation from "./ServerCertificateActivation";
import { isObject } from "./localHubAccountApi";
import "./SecurityCenter.css";

const EngineConfigurationWizard = lazy(() => import("./EngineConfigurationWizard"));

type Props = {
  organizations: { id: string; name: string }[];
  token?: string;
  canManageCertificates: boolean;
  disabled: boolean;
  onEditingChange: (editing: boolean) => void;
};
type Certificate = { available: false } | {
  available: true; subject: string; issuer: string; sha256: string; serialNumber: string; notBefore: string; notAfter: string; dateValid: boolean;
};
type Crl = { configured: boolean; available: boolean; sha256?: string };
type CertificateObservation = { sha256: string; matchesSaved: boolean | null; observedAt: string };
type Snapshot = {
  organizationId: string;
  serverCertificate: Certificate;
  clientAuthority: Certificate;
  baseCrl: Crl;
  deltaCrl: Crl;
  observation: CertificateObservation | null;
};

const fingerprint = (value: unknown): value is string => typeof value === "string" && /^[a-f0-9]{64}$/i.test(value);
const dateValue = (value: unknown): value is string => typeof value === "string" && Number.isFinite(Date.parse(value));
function validCertificate(value: unknown): value is Certificate {
  return isObject(value) && (value.available === false || (value.available === true && typeof value.subject === "string" &&
    typeof value.issuer === "string" && fingerprint(value.sha256) && typeof value.serialNumber === "string" &&
    dateValue(value.notBefore) && dateValue(value.notAfter) && typeof value.dateValid === "boolean"));
}
function validCrl(value: unknown): value is Crl {
  return isObject(value) && typeof value.configured === "boolean" && typeof value.available === "boolean" &&
    (!value.available || (value.configured && fingerprint(value.sha256)));
}
function readSnapshot(value: unknown, organization: string): Snapshot {
  if (!isObject(value) || value.available !== true || value.organizationId !== organization ||
    !validCertificate(value.serverCertificate) || !validCertificate(value.clientAuthority) ||
    !validCrl(value.baseCrl) || !validCrl(value.deltaCrl)) throw new Error("invalid_certificate_snapshot");
  const observed = value.serverCertificateObservation;
  if (observed != null && (!isObject(observed) || !fingerprint(observed.sha256) || !dateValue(observed.observedAt) ||
    (observed.matchesSaved !== null && typeof observed.matchesSaved !== "boolean") ||
    observed.matchesSaved !== (value.serverCertificate.available
      ? value.serverCertificate.sha256.toLowerCase() === observed.sha256.toLowerCase() : null)))
    throw new Error("invalid_certificate_observation");
  return {
    organizationId: organization, serverCertificate: value.serverCertificate, clientAuthority: value.clientAuthority,
    baseCrl: value.baseCrl, deltaCrl: value.deltaCrl,
    observation: (observed ?? null) as CertificateObservation | null,
  };
}
function unavailable(reason: unknown) {
  switch (reason) {
    case "engine_service_absent":
      return translate("Configurez le moteur pour enregistrer le certificat des écoutes VPN.", "Configure the engine to save the VPN listeners’ certificate.");
    case "engine_organization_mismatch":
      return translate("Le moteur est raccordé à une autre organisation.", "The engine belongs to another organization.");
    case "engine_authorization_expired":
      return translate("Le profil du moteur a expiré.", "The engine profile has expired.");
    default:
      return translate("Les informations de certificat du moteur sont indisponibles.", "Engine certificate information is unavailable.");
  }
}

function CertificateSummary({ certificate }: { certificate: Certificate }) {
  const { t, language } = useLanguage();
  if (!certificate.available) return <p>{t("Certificat du profil indisponible.", "Profile certificate unavailable.")}</p>;
  const localDate = (value: string) => new Date(value).toLocaleDateString(language === "fr" ? "fr-FR" : "en-GB");
  return <>
    <dl className="sc-certificate-summary">
      <div><dt>{t("Délivré à", "Subject")}</dt><dd>{certificate.subject || "—"}</dd></div>
      <div><dt>{t("Délivré par", "Issuer")}</dt><dd>{certificate.issuer || "—"}</dd></div>
      <div><dt>{t("Date d’expiration", "Expiry date")}</dt><dd>{localDate(certificate.notAfter)}</dd></div>
    </dl>
    {!certificate.dateValid &&
      <p role="alert">{t("Le certificat du profil est hors de sa période de validité.", "The profile certificate is outside its validity period.")}</p>}
  </>;
}

export default function SecurityCenter({ organizations, token = "", canManageCertificates, disabled, onEditingChange }: Props) {
  const { t, language } = useLanguage();
  const [selection, setSelection] = useState("");
  const organization = organizations.find(item => item.id === selection)?.id ?? organizations[0]?.id ?? "";
  const [loadedSnapshot, setSnapshot] = useState<Snapshot | null>(null);
  const snapshot = loadedSnapshot?.organizationId === organization ? loadedSnapshot : null;
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  const [requestOpen, setRequestOpen] = useState(false);
  const [requestBusy, setRequestBusy] = useState(false);
  const [activationOpen, setActivationOpen] = useState(false);
  const [activationNotice, setActivationNotice] = useState("");
  const [wizard, setWizard] = useState<"configuration" | "connection" | null>(null);
  const locked = disabled || requestBusy || wizard !== null;

  useEffect(() => {
    onEditingChange(requestBusy || wizard !== null);
    return () => onEditingChange(false);
  }, [requestBusy, wizard, onEditingChange]);

  useEffect(() => {
    setSnapshot(null);
    setError("");
    if (!organization) { setLoading(false); return; }
    const controller = new AbortController();
    setLoading(true);
    void fetch("/api/v1/engine-setup/security", {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ organizationId: organization }),
      signal: AbortSignal.any([controller.signal, AbortSignal.timeout(10000)]),
    }).then(async response => {
      if (response.status === 401) throw new Error("sign_in_required");
      if (!response.ok) throw new Error("certificate_snapshot_unavailable");
      const result: unknown = await response.json();
      if (controller.signal.aborted) return;
      if (isObject(result) && result.available === false) {
        setError(unavailable(result.reason));
        return;
      }
      setSnapshot(readSnapshot(result, organization));
    }).catch(error => {
      if (!controller.signal.aborted) setError(error instanceof Error && error.message === "sign_in_required" ?
        translate("Reconnectez-vous avec votre accès administrateur.", "Sign in again with administrator access.") : unavailable(null));
    }).finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [organization, token, refresh]);

  const observation = snapshot?.observation;
  function closeWizard() { setWizard(null); setRefresh(value => value + 1); }
  return <>
    <div inert={wizard !== null || undefined}>
      <section className="panel sc-section" aria-labelledby="sc-engine-certificate">
        <h2 id="sc-engine-certificate">{t("Certificat des écoutes VPN", "VPN listener certificate")}</h2>
        {organizations.length > 1 && <label>{t("Organisation", "Organization")}
          <select value={organization} disabled={locked} onChange={event => {
            setSelection(event.target.value); setActivationOpen(false); setActivationNotice("");
          }}>
            {organizations.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
          </select>
        </label>}
        <div className="sm-actions sc-controls">
          {canManageCertificates && <button type="button" className="primary" disabled={locked}
            aria-expanded={requestOpen} onClick={() => setRequestOpen(value => !value)}>
            {requestOpen ? t("Fermer la demande", "Close certificate request") : t("Demander un certificat", "Request a certificate")}
          </button>}
          {canManageCertificates && organization && <button type="button" className="secondary" disabled={locked}
            onClick={() => setWizard("configuration")}>{t("Configuration du moteur", "Engine configuration")}</button>}
          {canManageCertificates && observation?.matchesSaved === true && <button type="button" className="secondary"
            aria-expanded={activationOpen} disabled={locked} onClick={() => { setActivationOpen(value => !value); setActivationNotice(""); }}>
            {activationOpen ? t("Fermer le remplacement", "Close replacement") : t("Remplacer le certificat actif", "Replace active certificate")}
          </button>}
          {organization && <button type="button" className="secondary" disabled={loading || locked}
            onClick={() => { setActivationOpen(false); setActivationNotice(""); setRefresh(value => value + 1); }}>{t("Actualiser", "Refresh")}</button>}
        </div>
        {!organization && <p>{t("Créez un hub pour configurer les écoutes de son organisation.", "Create a hub to configure its organization’s listeners.")}</p>}
        {loading && <p role="status">{t("Lecture du certificat du moteur…", "Reading the engine certificate…")}</p>}
        {error && <p role="status">{error}</p>}
        {activationNotice && <p role="status">{activationNotice}</p>}
        {snapshot && <>
          {observation && observation.matchesSaved === false ? <p role="alert">
            {t("Le certificat chargé sur les écoutes actives diffère du profil enregistré.",
              "The certificate loaded on active listeners differs from the saved profile.")}
          </p> : <p role="status">{observation?.matchesSaved === true ?
            t("Le certificat du profil est chargé sur les écoutes actives.", "The profile certificate is loaded on active listeners.") :
            observation ? t("Certificat chargé sur les écoutes actives. Profil enregistré indisponible.",
              "A certificate is loaded on active listeners. The saved profile is unavailable.") :
              t("Chargement du certificat sur les écoutes à vérifier.", "Certificate loading on the listeners remains to be verified.")}
          </p>}
          <CertificateSummary certificate={snapshot.serverCertificate}/>
          {canManageCertificates && activationOpen && observation?.matchesSaved === true &&
            <ServerCertificateActivation key={`${organization}:${observation.sha256}`} organizationId={organization}
              currentSha256={observation.sha256} token={token} disabled={locked} onBusy={setRequestBusy}
              onActivated={() => {
                setActivationOpen(false); setRefresh(value => value + 1);
                setActivationNotice(t("Le moteur confirme le nouveau certificat sur les écoutes VPN.",
                  "The engine confirms the new certificate on the VPN listeners."));
              }}/>}
          <details className="sc-advanced"><summary>{t("Détails du certificat et révocation", "Certificate and revocation details")}</summary>
            {snapshot.serverCertificate.available && <>
              <p>{t("Numéro de série du profil", "Profile serial number")} <code>{snapshot.serverCertificate.serialNumber}</code></p>
              <p>{t("Empreinte du profil", "Profile fingerprint")} <code>{snapshot.serverCertificate.sha256}</code></p>
            </>}
            {observation && <p>{t("Empreinte chargée par le moteur", "Fingerprint loaded by the engine")} <code>{observation.sha256}</code>
              {" · "}<time dateTime={observation.observedAt}>{new Date(observation.observedAt).toLocaleString(language)}</time></p>}
            <h3>{t("Autorité des certificats clients dans le profil", "Client certificate authority in the profile")}</h3>
            <CertificateSummary certificate={snapshot.clientAuthority}/>
            <dl className="sc-certificate-summary">
              {([[t("Liste de révocation principale", "Base revocation list"), snapshot.baseCrl],
                [t("Liste complémentaire", "Delta revocation list"), snapshot.deltaCrl]] as const).map(([label, list]) =>
                <div key={label}><dt>{label}</dt><dd>{list.available ? <code>{list.sha256}</code> :
                  list.configured ? t("Fichier indisponible", "File unavailable") : t("Non configurée", "Not configured")}</dd></div>)}
            </dl>
            <p>{t("Le moteur indique l’identité publique chargée. La validation TLS et la révocation se vérifient à la connexion.",
              "The engine reports its loaded public identity. TLS validation and revocation are checked when connecting.")}</p>
          </details>
        </>}
        {canManageCertificates && organization && <details className="sc-advanced">
          <summary>{t("Raccordement du moteur", "Engine connection")}</summary>
          <button type="button" className="secondary" disabled={locked} onClick={() => setWizard("connection")}>
            {t("Vérifier le raccordement", "Check engine connection")}
          </button>
        </details>}
      </section>
      {canManageCertificates && requestOpen && <section className="panel sc-section" aria-labelledby="sc-certificate-request">
        <h2 id="sc-certificate-request">{t("Demande de certificat serveur", "Server certificate request")}</h2>
        <ServerCertificateRequest token={token} disabled={locked} reason={t("Demande de certificat depuis la console", "Certificate request from the console")}
          onBusy={setRequestBusy}/>
      </section>}
    </div>
    {wizard === "connection" && <EngineConnectionWizard organizationId={organization} token={token} disabled={disabled} onClose={closeWizard}/>}
    {wizard === "configuration" && <Suspense fallback={<p role="status">{t("Ouverture de la configuration du moteur…", "Opening engine configuration…")}</p>}>
      <EngineConfigurationWizard organizationId={organization} token={token} disabled={disabled} onClose={closeWizard}/>
    </Suspense>}
  </>;
}
