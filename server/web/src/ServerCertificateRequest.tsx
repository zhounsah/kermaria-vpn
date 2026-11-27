import { useEffect, useRef, useState } from "react";
import { auditHeaders } from "./auditReason";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";

const path = "/api/v1/engine-setup/server-certificates/requests";
type PendingRequest = { requestId: string; dnsName: string; createdAt: string; requestPem: string | null };
function pendingRequest(value: unknown): value is PendingRequest {
  return isObject(value) && typeof value.requestId === "string" && /^[0-9a-f-]{36}$/.test(value.requestId) &&
    typeof value.dnsName === "string" && /^[a-z0-9.-]{1,253}$/.test(value.dnsName) &&
    typeof value.createdAt === "string" && Number.isFinite(Date.parse(value.createdAt)) &&
    (value.requestPem === null || typeof value.requestPem === "string" && value.requestPem.length <= 8192 &&
      value.requestPem.startsWith("-----BEGIN CERTIFICATE REQUEST-----"));
}

export default function ServerCertificateRequest({ token, disabled, reason, onBusy, onSelected }: {
  token: string; disabled: boolean; reason: string; onBusy: (busy: boolean) => void;
  onSelected?: (path: string, sha256: string) => Promise<void>;
}) {
  const { t } = useLanguage();
  const [requests, setRequests] = useState<PendingRequest[]>([]);
  const [selection, setSelection] = useState("");
  const [dnsName, setDnsName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(true);
  const retry = useRef<string | null>(null);
  const selected = requests.find(request => request.requestId === selection);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    void fetch(path, { credentials: "same-origin", cache: "no-store", signal: controller.signal,
      headers: token ? { Authorization: `Bearer ${token}` } : {} }).then(async response => {
      const value: unknown = await response.json();
      if (!response.ok || !isObject(value) || !Array.isArray(value.requests) || value.requests.length > 64 || !value.requests.every(pendingRequest))
        throw new Error();
      setRequests(value.requests);
    }).catch(() => { if (!controller.signal.aborted) setError(t("Demandes de certificat indisponibles.", "Certificate requests are unavailable.")); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [token, t]);

  async function post(route: string, body: unknown) {
    const response = await fetch(route, { method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...auditHeaders(reason), "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const value: unknown = await response.json();
    if (!response.ok) throw new Error(isObject(value) && typeof value.error === "string" ? value.error : "unknown");
    return value;
  }

  async function create(resume?: PendingRequest) {
    if (disabled || loading || (!resume && !dnsName.trim())) return;
    onBusy(true); setError(""); setNotice("");
    try {
      retry.current ??= crypto.randomUUID();
      const requestId = resume?.requestId ?? retry.current;
      const result = await post(path, { requestId, dnsName: resume?.dnsName ?? dnsName.trim() });
      if (!pendingRequest(result) || result.requestId !== requestId || !result.requestPem) throw new Error();
      setRequests(current => [...current.filter(request => request.requestId !== result.requestId), result]);
      setSelection(result.requestId); setDnsName(""); setFile(null); retry.current = null;
    } catch (failure) {
      setError(failure instanceof Error && failure.message === "invalid_certificate_request"
        ? t("Saisissez le nom DNS exact utilisé par les clients VPN.", "Enter the exact DNS name used by VPN clients.")
        : t("La demande n’a pas pu être confirmée. Réessayez pour reprendre la même demande.", "The request could not be confirmed. Try again to resume the same request."));
    } finally { onBusy(false); }
  }

  function download() {
    if (!selected?.requestPem) return;
    const url = URL.createObjectURL(new Blob([selected.requestPem], { type: "application/pkcs10" }));
    const link = document.createElement("a");
    link.href = url; link.download = `${selected.dnsName}.csr`;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function install() {
    if (disabled || loading || !selected?.requestPem || !file) return;
    onBusy(true); setError(""); setNotice("");
    try {
      if (file.size < 1 || file.size > 24_576) throw new Error("invalid_issued_certificate");
      const bytes = new Uint8Array(await file.arrayBuffer());
      const binary = String.fromCharCode(...bytes);
      const pem = binary.trim().match(/^-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----$/);
      const der = pem ? atob(pem[1].replace(/\s/g, "")) : binary;
      if (der.length < 1 || der.length > 16_384) throw new Error("invalid_issued_certificate");
      const result = await post(`${path}/${selected.requestId}/certificate`, { certificateBase64: btoa(der) });
      if (!isObject(result) || result.available !== true || result.activated !== false || result.chainValidationPerformed !== true ||
          typeof result.certificatePath !== "string" || typeof result.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(result.sha256)) throw new Error();
      if (onSelected) await onSelected(result.certificatePath, result.sha256);
      else setNotice(t("Certificat ajouté au magasin Windows. Il est disponible pour une prochaine configuration du moteur.",
        "Certificate added to the Windows certificate store. It is available for a subsequent engine configuration."));
      setRequests(current => current.filter(request => request.requestId !== selected.requestId));
      setSelection(""); setFile(null);
    } catch (failure) {
      const code = failure instanceof Error ? failure.message : "";
      setError(code === "issued_certificate_trust_unavailable"
        ? t("L’autorité directement émettrice doit être approuvée sur ce serveur et le certificat doit indiquer un point de révocation HTTP.",
          "The issuing root must be trusted on this server and the certificate must include an HTTP revocation point.")
        : code === "issued_certificate_does_not_match_request" || code === "invalid_issued_certificate"
        ? t("Choisissez le certificat public émis pour cette demande et ce nom DNS.", "Choose the public certificate issued for this request and DNS name.")
        : t("L’installation du certificat n’a pas pu être confirmée. Relisez l’inventaire du serveur.", "Certificate installation could not be confirmed. Reload the server certificate inventory."));
    } finally { onBusy(false); }
  }

  return <section>
    <p>{t("Téléchargez la demande publique, transmettez-la à votre autorité de certification et ajoutez ici le certificat émis. La clé privée reste sur ce serveur.",
      "Download the public request, send it to your certificate authority, then add the issued certificate here. The private key stays on this server.")}</p>
    <label>{t("Nom DNS utilisé par les clients VPN", "DNS name used by VPN clients")}<input value={dnsName} maxLength={253}
      onKeyDown={event => { if (event.key === "Enter") event.preventDefault(); }}
      onChange={event => { setDnsName(event.target.value); retry.current = null; }}/></label>
    <button type="button" className="secondary" disabled={disabled || loading || !dnsName.trim()} onClick={() => void create()}>
      {t("Créer la demande", "Create request")}</button>
    {requests.length > 0 && <label>{t("Demande en cours", "Pending request")}<select value={selection} onChange={event => { setSelection(event.target.value); setFile(null); }}>
      <option value="">{t("Choisir une demande", "Choose a request")}</option>
      {requests.map(request => <option key={request.requestId} value={request.requestId}>
        {request.dnsName} · {new Date(request.createdAt).toLocaleString()}</option>)}
    </select></label>}
    {selected && (selected.requestPem ? <>
      <button type="button" className="secondary" disabled={disabled} onClick={download}>{t("Télécharger la demande", "Download request")}</button>
      <label>{t("Certificat public émis", "Issued public certificate")}<input key={selection} type="file" accept=".cer,.der,.crt,.pem"
        onChange={event => setFile(event.target.files?.[0] ?? null)}/></label>
      <button type="button" className="secondary" disabled={disabled || !file} onClick={() => void install()}>
        {onSelected ? t("Installer et sélectionner le certificat", "Install and select certificate")
          : t("Ajouter au magasin Windows", "Add to the Windows store")}</button>
    </> : <button type="button" className="secondary" disabled={disabled} onClick={() => void create(selected)}>
      {t("Reprendre la demande", "Resume request")}</button>)}
    {error && <p role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
  </section>;
}
