import { useState, type FormEvent } from "react";
import { useLanguage } from "./i18n";
import { isObject, type LocalMode } from "./localHubAccountApi";

export type ProfileExportTarget = { id: string; name: string; modes: LocalMode[]; usesClientCertificate: boolean;
  directoryAccount?: boolean; sourceMac?: string; directoryGroup?: { sid: string; revision: string } };

async function publicCertificate(file: File | null, limit: number, error: string): Promise<string | undefined> {
  if (!file) return undefined;
  if (file.size < 1 || file.size > limit) throw new Error(error);
  return btoa(Array.from(new Uint8Array(await file.arrayBuffer()), value => String.fromCharCode(value)).join(""));
}

export default function HubProfileExport({ organizationId, hubId, target, token, disabled, onClose }: {
  organizationId: string; hubId: string; target: ProfileExportTarget; token: string; disabled: boolean; onClose: () => void;
}) {
  const { t } = useLanguage();
  const [mode, setMode] = useState<LocalMode>(target.modes[0]);
  const [address, setAddress] = useState("");
  const [serverName, setServerName] = useState("");
  const [adapter, setAdapter] = useState("Kermaria VPN");
  const [port, setPort] = useState("");
  const [useWss, setUseWss] = useState(false);
  const [wssListenerPort, setWssListenerPort] = useState("");
  const [root, setRoot] = useState<File | null>(null);
  const [revocationUrl, setRevocationUrl] = useState("");
  const [clientCertificate, setClientCertificate] = useState<File | null>(null);
  const [clientRevocationUrl, setClientRevocationUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [failed, setFailed] = useState(false);

  function exportError(code: unknown) {
    switch (code) {
      case "profile_engine_unavailable": return t("L’observation du moteur VPN est indisponible.", "The observed VPN engine state is unavailable.");
      case "profile_access_not_applied": return t("Le moteur doit confirmer les droits de ce compte et de ce mode avant l’export.",
        "The engine must confirm access for this account and mode before export.");
      case "profile_listener_unavailable": return t("L’écoute correspondant au type d’authentification est indisponible.",
        "The listener for this authentication type is unavailable.");
      case "profile_server_name_mismatch": return t("Le nom DNS doit correspondre au certificat présenté par le moteur.",
        "The DNS name must match the engine’s configured certificate.");
      case "profile_server_chain_unverified": return t("La chaîne du serveur n’a pas été vérifiée. Sélectionnez son autorité racine publique.",
        "The server certificate chain could not be verified. Select its public root certificate.");
      case "profile_revocation_url_unavailable": return t("Sélectionnez un point de distribution HTTP inscrit dans le certificat du serveur.",
        "Select an HTTP revocation distribution point listed in the server certificate.");
      case "profile_client_certificate_required": return t("Ajoutez le certificat client public associé à ce compte dans les options avancées.",
        "Add the account’s public client certificate in advanced options.");
      case "profile_client_certificate_mismatch": return t("Le certificat fourni doit correspondre au certificat associé au compte.",
        "The uploaded certificate must match the account’s configured certificate.");
      case "profile_client_chain_unverified": return t("La chaîne du certificat client ne correspond pas à l’autorité configurée sur l’écoute VPN.",
        "The client certificate chain does not match the authority configured on the VPN listener.");
      case "profile_client_revocation_url_unavailable": return t("Vérifiez le point HTTP de révocation inscrit dans le certificat client.",
        "Check the HTTP revocation distribution point listed in the client certificate.");
      case "profile_network_not_supported": return t("Le réseau de ce compte doit fournir un segment Ethernet ou une liaison IPv4 L3 /30.",
        "The account network must provide an Ethernet segment or an IPv4 L3 /30 link.");
      case "profile_radius_unavailable": return t("Configurez le fournisseur RADIUS de ce hub avant l’export.", "Configure the hub’s RADIUS provider before export.");
      case "profile_directory_unavailable": return t("L’annuaire n’a pas pu confirmer ce compte. Vérifiez la configuration Active Directory du hub.",
        "The directory could not confirm this account. Check the hub’s Active Directory settings.");
      case "profile_group_membership_changed": return t("Le membre ou les liaisons du groupe ont changé. Choisissez de nouveau le membre depuis le hub.",
        "The member or group attachments changed. Select the member again from the hub.");
      case "profile_wss_listener_unavailable": return t("Vérifiez le port WSS actif et sa méthode d’authentification sur le moteur.",
        "Check the active WSS listener port and its authentication method on the engine.");
      case "profile_endpoint_invalid": return t("Vérifiez l’adresse IPv4, le port et le nom DNS.", "Check the IPv4 address, port and DNS name.");
      default: return t("Le profil n’a pas pu être exporté. Vérifiez l’état du moteur et les réglages du compte.",
        "The profile could not be exported. Check the engine state and account settings.");
    }
  }

  async function download(event: FormEvent) {
    event.preventDefault();
    if (busy || disabled) return;
    setBusy(true); setNotice(""); setFailed(false);
    try {
      const [rootCertificateDerBase64, clientCertificateDerBase64] = await Promise.all([
        publicCertificate(root, 12288, "profile_server_chain_unverified"),
        publicCertificate(clientCertificate, 8192, "profile_client_certificate_mismatch")
      ]);
      const path = `/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/users/${encodeURIComponent(target.id)}/profile`;
      const response = await fetch(path, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        signal: AbortSignal.timeout(20000),
        headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ mode, serverAddress: address.trim(), serverName: serverName.trim(), adapterName: adapter.trim(),
          externalPort: port === "" ? undefined : Number(port), wssListenerPort: useWss ? Number(wssListenerPort) : undefined,
          rootCertificateDerBase64,
          revocationListUrl: revocationUrl.trim() || undefined, clientCertificateDerBase64,
          clientRevocationListUrl: clientRevocationUrl.trim() || undefined, directoryAccount: target.directoryAccount || undefined,
          directoryGroupSid: target.directoryGroup?.sid, managedAttachmentRevision: target.directoryGroup?.revision })
      });
      if (!response.ok) {
        const error: unknown = await response.json().catch(() => null);
        throw new Error(isObject(error) && typeof error.error === "string" ? error.error : "profile_unavailable");
      }
      const file = await response.blob();
      if (file.size < 1 || file.size > 65536 || !file.type.startsWith("application/json")) throw new Error("profile_invalid");
      const value: unknown = JSON.parse(await file.text());
      if (!isObject(value) || value.Mode !== "ACTIVE_CANDIDATE" || !Array.isArray(value.Profiles) || value.Profiles.length !== 1)
        throw new Error("profile_invalid");
      const profile: unknown = value.Profiles[0];
      const expectedPort = port !== "" ? Number(port) : useWss ? Number(wssListenerPort) : undefined;
      const expectedWss = useWss ? new URL(`wss://${serverName.trim()}:${expectedPort}/kermaria/data/v1`).href : undefined;
      if (!isObject(profile) || profile.Organization !== organizationId || profile.Hub !== hubId ||
          profile.TransportRemoteIp !== address.trim() || profile.ServerName !== serverName.trim() ||
          profile.AdapterName !== adapter.trim() || (profile.EthernetDhcp === true) !== (mode === "l2") ||
          target.directoryAccount && (profile.Authentication !== "DirectoryPassword" || profile.ClientSha256 !== "") ||
          target.sourceMac && (typeof profile.LocalMac !== "string" || profile.LocalMac.toLowerCase() !== target.sourceMac.replace(/:/g, "").toLowerCase()) ||
          expectedPort !== undefined && profile.TransportRemotePort !== expectedPort ||
          (useWss ? typeof profile.WssEndpoint !== "string" || new URL(profile.WssEndpoint).href !== expectedWss :
            profile.WssEndpoint != null))
        throw new Error("profile_invalid");
      const url = URL.createObjectURL(file);
      const link = document.createElement("a");
      link.href = url; link.download = "kermaria-profile.json";
      document.body.appendChild(link); link.click(); link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setNotice(t("Profil téléchargé. Importez-le dans le client Kermaria VPN.", "Profile downloaded. Import it into the Kermaria VPN client."));
    } catch (error) {
      setFailed(true);
      setNotice(exportError(error instanceof Error ? error.message : null));
    } finally { setBusy(false); }
  }

  return <div className="ham-overlay"><div role="dialog" aria-modal="true" aria-labelledby="hub-profile-title" className="ham-dialog">
    <h3 id="hub-profile-title">{t("Exporter le profil VPN", "Export VPN profile")} · {target.name}</h3>
    <form onSubmit={event => void download(event)}><fieldset disabled={disabled || busy}>
      <label>{t("Mode", "Mode")}<select value={mode} onChange={event => setMode(event.target.value as LocalMode)}>
        {target.modes.includes("l2") && <option value="l2">{t("Ethernet L2 avec DHCP", "L2 Ethernet with DHCP")}</option>}
        {target.modes.includes("l3") && <option value="l3">{t("Réseau IP L3", "L3 IP network")}</option>}
      </select></label>
      <label>Transport<select value={useWss ? "wss_data" : "tls_tcp"} onChange={event => setUseWss(event.target.value === "wss_data")}>
        <option value="tls_tcp">TLS/TCP</option>
        <option value="wss_data">{t("WSS de données", "WSS data")}</option>
      </select></label>
      {useWss && <label>{t("Port d’écoute WSS du moteur", "Engine WSS listening port")}
        <input type="number" min={1} max={65535} value={wssListenerPort} required onChange={event => setWssListenerPort(event.target.value)}/></label>}
      <label>{t("Adresse IPv4 du serveur utilisée par le client", "Server IPv4 address used by the client")}
        <input value={address} maxLength={15} required onChange={event => setAddress(event.target.value)}/></label>
      <label>{t("Nom DNS du certificat serveur", "Server certificate DNS name")}
        <input value={serverName} maxLength={253} required onChange={event => setServerName(event.target.value)}/></label>
      <label>{t("Nom de l’adaptateur VPN du client", "Client VPN adapter name")}
        <input value={adapter} maxLength={127} required onChange={event => setAdapter(event.target.value)}/></label>
      <details><summary>{t("Options avancées de connexion", "Advanced connection options")}</summary>
        <label>{t("Port TCP externe si différent du port d’écoute", "External TCP port if different from the listening port")}
          <input type="number" min={1} max={65535} value={port} onChange={event => setPort(event.target.value)}/></label>
        <label>{t("Autorité racine publique DER, si nécessaire", "Public DER root certificate, if needed")}
          <input type="file" accept=".cer,.der,application/pkix-cert" onChange={event => setRoot(event.target.files?.[0] ?? null)}/></label>
        <label>{t("Point de distribution HTTP si le certificat en indique plusieurs", "HTTP revocation URL when the certificate lists several")}
          <input type="url" maxLength={2048} value={revocationUrl} onChange={event => setRevocationUrl(event.target.value)}/></label>
        {target.usesClientCertificate && <>
          <label>{t("Certificat client public DER, si nécessaire", "Public DER client certificate, if needed")}
            <input type="file" accept=".cer,.der,application/pkix-cert" onChange={event => setClientCertificate(event.target.files?.[0] ?? null)}/></label>
          <label>{t("Point HTTP de révocation du certificat client, si nécessaire", "HTTP revocation URL for the client certificate, if needed")}
            <input type="url" maxLength={2048} value={clientRevocationUrl} onChange={event => setClientRevocationUrl(event.target.value)}/></label>
        </>}
      </details>
      <button className="primary" type="submit">{t("Télécharger le profil VPN", "Download VPN profile")}</button>
    </fieldset></form>
    {notice && <p role={failed ? "alert" : "status"}>{notice}</p>}
    <button type="button" className="secondary" disabled={busy} onClick={onClose}>{t("Fermer", "Close")}</button>
  </div></div>;
}
