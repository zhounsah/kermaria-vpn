import { useEffect, useRef, useState, type FormEvent } from "react";
import { useLanguage } from "./i18n";
import { changeTunnelRuntime, readTunnelRuntime, deleteTunnelDraft, downloadTunnelDraft, readTunnelDrafts, saveTunnelDraft, SiteToSiteError, type Cipher, type Group, type IkeVersion, type Integrity, type ManualProfile, type TunnelConfiguration, type TunnelDraft, type TunnelSnapshot, type RuntimeSnapshot, type RuntimeTunnel } from "./siteToSiteApi";
import "./SiteToSiteSection.css";

type Organization = { id: string; name: string };
type LocalNetwork = { id: string; organizationId: string; prefix: string; name?: string };
type Props = {
  token: string; organizations: Organization[]; networks: LocalNetwork[]; disabled: boolean;
  onEditingChange: (editing: boolean) => void; onReview?: (organizationId: string, tunnelId?: string) => void;
};

type Fields = {
  id: string; label: string; localAddress: string; wanInterface: string; endpoint: string; localIdentity: string; remoteIdentity: string; localIkePort: string; localNattPort: string;
  ike: IkeVersion; auth: "pre_shared_key" | "certificate"; credential: string; certificate: string; remoteCa: string;
  method: "policy_based" | "route_based"; local: string; remote: string; tunnelAddress: string; manualRoutes: boolean;
  profileMode: "auto" | "manual"; manual: ManualProfile; requestId: string; interfaceId: string; mtu: string; mss: string; mssMode: "auto" | "manual" | "off";
};

const manualDefaults: ManualProfile = {
  mode: "manual", ike_cipher: "aes256", ike_integrity: "sha256", ike_group: "modp2048", ike_lifetime_seconds: 28800,
  esp_cipher: "aes256", esp_integrity: "sha256", esp_pfs_group: "modp2048", esp_lifetime_seconds: 3600,
};
const ciphers: Cipher[] = ["aes128", "aes256"];
const groups: Group[] = ["modp2048", "modp3072", "ecp256", "ecp384"];
const splitPrefixes = (value: string) => value.split(/[\s,;]+/).filter(Boolean);
const newNumber = () => String((crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fff_ffff) || 1);

function formFields(draft?: TunnelDraft): Fields {
  const c = draft?.configuration;
  return {
    id: c?.tunnel_id ?? "", label: draft?.label ?? "", localAddress: c?.local_address ?? "", wanInterface: c?.wan_interface ?? "",
    endpoint: c?.remote_endpoint ?? "", localIdentity: c?.local_identity ?? "", remoteIdentity: c?.remote_identity ?? "",
    localIkePort: c?.local_ike_port == null ? "" : String(c.local_ike_port), localNattPort: c?.local_natt_port == null ? "" : String(c.local_natt_port),
    ike: c?.ike_version ?? "ikev2", auth: c?.authentication.type ?? "pre_shared_key",
    credential: c?.authentication.type === "pre_shared_key" ? c.authentication.credential : "",
    certificate: c?.authentication.type === "certificate" ? c.authentication.certificate : "",
    remoteCa: c?.authentication.type === "certificate" ? c.authentication.remote_ca : "",
    method: c?.network.mode ?? "policy_based", local: c?.local_subnets.join("\n") ?? "", remote: c?.remote_subnets.join("\n") ?? "",
    tunnelAddress: c?.network.mode === "route_based" ? c.network.tunnel_address ?? "" : "",
    manualRoutes: c?.network.mode === "route_based" && c.network.manual_routes,
    profileMode: c?.profile.mode ?? "auto", manual: c?.profile.mode === "manual" ? { ...c.profile } : { ...manualDefaults },
    requestId: c ? String(c.request_id_base) : newNumber(),
    interfaceId: c?.network.mode === "route_based" ? String(c.network.interface_id) : newNumber(),
    mtu: c?.mtu == null ? "" : String(c.mtu), mss: c?.mss ? String(c.mss) : "",
    mssMode: c?.mss == null ? "auto" : c.mss === 0 ? "off" : "manual",
  };
}

export default function SiteToSiteSection({ token, organizations, networks, disabled, onEditingChange, onReview }: Props) {
  const { t } = useLanguage();
  const [organization, setOrganization] = useState(() => organizations.length === 1 ? organizations[0].id : "");
  const [refresh, setRefresh] = useState(0);
  const [read, setRead] = useState<{ organization: string; token: string; refresh: number; snapshot: TunnelSnapshot | null }>();
  const [edit, setEdit] = useState<{ data?: TunnelDraft; revision: number }>();
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [runtimeRefresh, setRuntimeRefresh] = useState(0);
  const [runtimeRead, setRuntimeRead] = useState<{ organization: string; token: string; snapshot: RuntimeSnapshot | null }>();
  const runtimeRequest = useRef<AbortController | null>(null);
  const runtimeCommandPending = useRef(false);
  const activeOrganization = organizations.some(org => org.id === organization) ? organization : "";
  const current = read?.organization === activeOrganization && read.token === token && read.refresh === refresh ? read.snapshot : undefined;
  const runtime = runtimeRead?.organization === activeOrganization && runtimeRead.token === token ? runtimeRead.snapshot : undefined;
  const runtimeTunnels = runtime?.available ? runtime.tunnels : [];
  const options = networks.filter(network => network.organizationId === activeOrganization && /^\d+(\.\d+){3}\/[1-9]\d?$/.test(network.prefix));

  useEffect(() => {
    if (!activeOrganization) return;
    const controller = new AbortController();
    void readTunnelDrafts(token, activeOrganization, controller.signal).then(snapshot => {
      if (!controller.signal.aborted) setRead({ organization: activeOrganization, token, refresh, snapshot });
    }).catch(() => {
      if (!controller.signal.aborted) setRead({ organization: activeOrganization, token, refresh, snapshot: null });
    });
    return () => controller.abort();
  }, [activeOrganization, refresh, token]);

  useEffect(() => {
    if (!activeOrganization || busy) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      const controller = new AbortController();
      runtimeRequest.current = controller;
      try {
        const snapshot = await readTunnelRuntime(token, activeOrganization, controller.signal);
        if (!stopped && !controller.signal.aborted) setRuntimeRead({ organization: activeOrganization, token, snapshot });
      } catch {
        if (!stopped && !controller.signal.aborted) setRuntimeRead({ organization: activeOrganization, token, snapshot: null });
      } finally {
        if (runtimeRequest.current === controller) runtimeRequest.current = null;
        if (!stopped) timer = setTimeout(() => void poll(), 5000);
      }
    };
    void poll();
    return () => { stopped = true; if (timer) clearTimeout(timer); runtimeRequest.current?.abort(); };
  }, [activeOrganization, token, refresh, runtimeRefresh, busy]);

  useEffect(() => () => onEditingChange(false), [onEditingChange]);

  function fail(error: unknown) {
    if (error instanceof SiteToSiteError) {
      if (error.status === 409) return t("Les brouillons ont changé depuis l’ouverture. Fermez le formulaire puis actualisez la liste.", "Drafts changed since opening. Close the form and refresh the list.");
      if ([400, 422].includes(error.status)) return t("Configuration refusée. Vérifiez les adresses, les sous-réseaux, la version IKE et les paramètres cryptographiques.", "Configuration rejected. Check addresses, subnets, the IKE version and cryptographic settings.");
      if (error.status === 503) return t("Le validateur IPsec est indisponible sur ce serveur.", "The IPsec validator is unavailable on this server.");
    }
    return t("L’opération de configuration a échoué.", "The configuration operation failed.");
  }

  async function save(label: string, configuration: TunnelConfiguration, secret?: string) {
    if (!edit || !current || !activeOrganization || busy || disabled) return false;
    const reason = edit.data
      ? t("Modification d’un brouillon de tunnel IPsec", "Edited an IPsec tunnel draft")
      : t("Création d’un brouillon de tunnel IPsec", "Created an IPsec tunnel draft");
    setBusy(true); setNotice("");
    try {
      const snapshot = await saveTunnelDraft(token, activeOrganization, edit.revision, label, configuration, reason, edit.data?.configurationSha256 ?? null, secret);
      setRead({ organization: activeOrganization, token, refresh, snapshot });
      setEdit(undefined); onEditingChange(false);
      setNotice(t("Brouillon enregistré. L’autorisation se prépare dans les politiques signées.", "Draft saved. Prepare its authorization under Signed policies."));
      return true;
    } catch (error) { setNotice(fail(error)); return false; }
    finally { setBusy(false); }
  }

  async function remove(draft: TunnelDraft) {
    if (disabled || busy || !current) return;
    const reason = window.prompt(t(`Supprimer le brouillon « ${draft.label} » ? Saisissez le motif. Pour retirer son autorisation, utilisez Politiques signées.`, `Delete the draft “${draft.label}”? Enter a reason. To remove its authorization, use Signed policies.`));
    if (!reason?.trim()) return;
    setBusy(true); setNotice("");
    try {
      const snapshot = await deleteTunnelDraft(token, activeOrganization, current.revision, draft.configuration.tunnel_id, reason.trim());
      setRead({ organization: activeOrganization, token, refresh, snapshot });
      setNotice(t("Brouillon supprimé.", "Draft deleted."));
    } catch (error) { setNotice(fail(error)); }
    finally { setBusy(false); }
  }

  async function changeRuntime(tunnelId: string, label: string, hash: string, action: "activate" | "deactivate") {
    if (disabled || busy || runtimeCommandPending.current || !runtime?.available || !activeOrganization) return;
    const reason = window.prompt(action === "activate"
      ? t(`Activer « ${label} » ? Saisissez le motif.`, `Activate “${label}”? Enter a reason.`)
      : t(`Désactiver « ${label} » (configuration observée ${hash}) ? Saisissez le motif.`, `Deactivate “${label}” (observed configuration ${hash})? Enter a reason.`));
    if (!reason?.trim()) return;
    runtimeCommandPending.current = true;
    runtimeRequest.current?.abort();
    setRuntimeRead(undefined); setBusy(true); setNotice("");
    try {
      await changeTunnelRuntime(token, activeOrganization, tunnelId, hash, action, reason.trim());
      setNotice(t("Commande acceptée. Actualisation de l’état observé…", "Command accepted. Refreshing observed status…"));
    } catch (error) {
      const message = error instanceof SiteToSiteError ? ({
        tunnel_not_authorized: t("Cette révision du tunnel requiert une autorisation signée.", "This tunnel revision requires a signed authorization."),
        site_ipsec_policy_expired: t("La politique signée est expirée. Effectuez la reprise autorisée de la politique, puis vérifiez son application au moteur.", "The signed policy has expired. Perform the authorized policy recovery, then verify its application to the engine."),
        site_ipsec_policy_not_applied: t("La politique autorisant ce tunnel n'est pas confirmée sur le moteur. Vérifiez son application avant de réessayer.", "The policy authorizing this tunnel is not confirmed on the engine. Verify its application before retrying."),
        operation_in_progress: t("Une opération de politique est en cours. Attendez sa fin avant d'activer le tunnel.", "A policy operation is in progress. Wait for it to finish before activating the tunnel."),
        deactivate_old_revision_first: t("Désactivez la révision actuellement chargée avant d’activer ce brouillon.", "Deactivate the loaded revision before activating this draft."),
        windows_ipsec_forwarding_required: t("Activez le transfert IPv4 sur l’interface Windows choisie pour acheminer le trafic d’autres hôtes.", "Enable IPv4 forwarding on the selected Windows interface to route other hosts' traffic."),
        linux_ipsec_local_ports_unsupported: t("Le moteur Linux ne prend pas en charge les ports IKE locaux configurés. Laissez les deux champs vides pour utiliser 500 et 4500.", "The Linux engine does not support configured local IKE ports. Leave both fields empty to use 500 and 4500."),
        windows_ipsec_local_address_unavailable: t("L’adresse IPv4 du service doit être présente sur l’interface Windows choisie.", "The service IPv4 address must be assigned to the selected Windows interface."),
        windows_ipsec_single_prefix_required: t("Sur Windows, indiquez un préfixe IPv4 local et un préfixe IPv4 distant.", "On Windows, specify one local and one remote IPv4 prefix."),
        windows_ipsec_selector_invalid: t("Saisissez l’adresse réseau de chaque préfixe IPv4 en notation CIDR.", "Enter each IPv4 network address in CIDR notation."),
        windows_ipsec_selectors_overlap: t("Les préfixes IPv4 local et distant se chevauchent.", "The local and remote IPv4 prefixes overlap."),
        windows_ipsec_profile_unsupported: t("Sur Windows, utilisez une clé prépartagée, le mode basé sur les politiques et le MTU et MSS automatiques. IKEv2 nécessite le moteur Windows empaqueté.", "On Windows, use a pre-shared key, policy-based mode, and automatic MTU and MSS. IKEv2 requires the packaged Windows engine."),
        windows_ipsec_esp_integrity_unsupported: t("Le moteur Windows ne prend pas en charge SHA‑384 pour l’intégrité ESP en IKEv2. Choisissez SHA‑256 pour ESP ; SHA‑384 reste disponible pour IKE.", "The Windows engine does not support SHA-384 for ESP integrity with IKEv2. Choose SHA-256 for ESP; SHA-384 remains available for IKE."),
      } as Record<string, string>)[error.code] : undefined;
      setNotice(message ?? t("Commande refusée ou non confirmée. Vérifiez l’état observé avant de réessayer.", "Command refused or unconfirmed. Check the observed status before retrying."));
    } finally {
      runtimeCommandPending.current = false;
      setRuntimeRefresh(value => value + 1); setBusy(false);
    }
  }

  function runtimeStatus(observed?: RuntimeTunnel) {
    if (!observed) return runtime?.available ? t("Non chargé", "Not loaded") : t("Aucune observation", "No observation");
    switch (observed.state) {
      case "inactive": return t("Inactif", "Inactive");
      case "negotiating": return t("Négociation", "Negotiating");
      case "established": return t("Établi", "Established");
      case "partial": return t("Partiel", "Partial");
      case "unavailable": return t("Indisponible", "Unavailable");
    }
  }

  function open(data?: TunnelDraft) {
    if (!current || disabled || busy) return;
    setNotice(""); setEdit({ data, revision: current.revision }); onEditingChange(true);
  }

  return <section className="panel s2s-panel" aria-label={t("Tunnels IPsec", "IPsec tunnels")}>
    <div className="panel-heading"><h2>{t("Tunnels IPsec", "IPsec tunnels")}</h2>
      <button className="primary" type="button" disabled={!current || !!edit || disabled || busy} onClick={() => open()}>{t("Créer un tunnel", "Create tunnel")}</button>
    </div>
    <div className="s2s-body">
      <div className="s2s-toolbar">
        <label>{t("Organisation", "Organization")}<select value={activeOrganization} disabled={!!edit || busy || disabled} onChange={event => { setRuntimeRead(undefined); setOrganization(event.target.value); setNotice(""); }}>
          <option value="">{t("Sélectionner…", "Select…")}</option>{organizations.map(org => <option key={org.id} value={org.id}>{org.name}</option>)}
        </select></label>
        <button type="button" className="secondary" disabled={!activeOrganization || !!edit || busy || disabled} onClick={() => { setRuntimeRead(undefined); setRefresh(value => value + 1); setNotice(""); }}>{t("Actualiser", "Refresh")}</button>
      </div>
      {notice && <p className="message" role="status">{notice}</p>}
      {current === null && <p role="alert">{t("Impossible de charger les brouillons site‑à‑site.", "Unable to load site-to-site drafts.")}</p>}
      {activeOrganization && current === undefined && <p role="status">{t("Chargement des tunnels…", "Loading tunnels…")}</p>}
      {!organizations.length && <p>{t("Créez une organisation pour configurer ses tunnels.", "Create an organization to configure its tunnels.")}</p>}
      {current && !edit && <>
        <p className="s2s-hint">{t("Les paramètres affichés sont ceux des brouillons. L’état provient du moteur et peut concerner une autre révision.", "The settings shown are drafts. Engine status may refer to a different revision.")}</p>
        <p className="s2s-hint" role="status">{runtime === undefined ? t("Lecture de l’état du moteur…", "Reading engine status…") : !runtime?.available ? t("État du moteur indisponible.", "Engine status unavailable.") : <>{runtime.engineState === "stopped" ? t("Le moteur démarrera à l’activation d’un tunnel autorisé.", "The engine starts when an authorized tunnel is activated.") : t("État du moteur disponible", "Engine status available")}{runtime.ownerNode ? ` · ${t("Nœud propriétaire", "Owner node")}: ${runtime.ownerNode}` : ""}</>}</p>
        {current.tunnels.length > 0 ? <div className="s2s-table"><table>
          <thead><tr><th>{t("Tunnel", "Tunnel")}</th><th>{t("Protocole et méthode", "Protocol and method")}</th><th>{t("Interface et IPv4 locales", "Local interface and IPv4")}</th><th>{t("Pair distant (brouillon)", "Remote peer (draft)")}</th><th>{t("État observé", "Observed status")}</th><th>{t("Actions", "Actions")}</th></tr></thead>
          <tbody>{current.tunnels.map(draft => {
            const observed = runtimeTunnels.find(tunnel => tunnel.tunnelId === draft.configuration.tunnel_id);
            const sameRevision = observed?.configurationSha256 === draft.configurationSha256;
            const canActivate = runtime?.available && (!observed || observed.state === "inactive");
            const canDeactivate = !!observed?.configurationSha256 && ["negotiating", "established", "partial"].includes(observed.state);
            return <tr key={draft.configuration.tunnel_id}>
            <td><strong>{draft.label}</strong><div className="s2s-hint">{draft.configuration.tunnel_id}</div></td>
            <td>{draft.configuration.ike_version === "ikev1" ? "IKEv1" : "IKEv2"}<div className="s2s-hint">{draft.configuration.network.mode === "policy_based" ? t("Politiques", "Policy-based") : t("Routes", "Route-based")}</div></td>
            <td>{draft.configuration.wan_interface}<div className="s2s-hint">{draft.configuration.local_address}</div></td><td>{draft.configuration.remote_endpoint}</td>
            <td><div className={`s2s-runtime s2s-runtime--${observed?.state ?? "unknown"}`}>
              <strong>{runtimeStatus(observed)}</strong>
              {observed && <>
                <div className="s2s-hint">{observed.configurationSha256 ? (sameRevision ? t("Révision du brouillon", "Draft revision") : t("Révision différente du brouillon", "Different revision from draft")) : t("Révision observée inconnue", "Observed revision unknown")}</div>
                {observed.configurationSha256 && <div className="s2s-hint s2s-hash">{observed.configurationSha256}</div>}
                {observed.uptimeSeconds != null && <div className="s2s-hint">{t("Durée", "Uptime")}: {observed.uptimeSeconds} s</div>}
                {(observed.bytesIn != null || observed.bytesOut != null) && <div className="s2s-hint">{t("Entrée / sortie", "In / out")}: {observed.bytesIn ?? "—"} / {observed.bytesOut ?? "—"} {t("octets", "bytes")}</div>}
              </>}
            </div></td>
            <td><div className="s2s-actions">
              {canActivate && <button type="button" className="secondary" disabled={busy || disabled} onClick={() => void changeRuntime(draft.configuration.tunnel_id, draft.label, draft.configurationSha256, "activate")}>{t("Activer", "Activate")}</button>}
              {canDeactivate && <button type="button" className="secondary" disabled={busy || disabled} onClick={() => void changeRuntime(observed.tunnelId, draft.label, observed.configurationSha256!, "deactivate")}>{t("Désactiver", "Deactivate")}</button>}
              <button type="button" className="secondary" disabled={busy || disabled} onClick={() => open(draft)}>{t("Modifier", "Edit")}</button>
              {onReview && <button type="button" className="secondary" disabled={busy || disabled} onClick={() => onReview(activeOrganization, draft.configuration.tunnel_id)}>{t("Revoir l’autorisation", "Review authorization")}</button>}
              <button type="button" className="secondary" disabled={busy || disabled} onClick={() => void downloadTunnelDraft(token, activeOrganization, draft).catch(error => setNotice(fail(error)))}>{t("Exporter", "Export")}</button>
              <button type="button" className="secondary" disabled={busy || disabled} onClick={() => void remove(draft)}>{t("Supprimer", "Delete")}</button>
            </div></td>
          </tr>; })}</tbody>
        </table></div> : <p>{t("Aucun tunnel enregistré.", "No saved tunnels.")}</p>}
        {runtimeTunnels.filter(observed => !current.tunnels.some(draft => draft.configuration.tunnel_id === observed.tunnelId)).map(observed => <div className="s2s-actions" key={observed.tunnelId}>
          <p className="s2s-hint">{t("Tunnel observé sans brouillon", "Observed tunnel without a draft")} · {observed.tunnelId} · {runtimeStatus(observed)}</p>
          {observed.configurationSha256 && ["negotiating", "established", "partial"].includes(observed.state) && <button type="button" className="secondary" disabled={busy || disabled}
            onClick={() => void changeRuntime(observed.tunnelId, observed.tunnelId, observed.configurationSha256!, "deactivate")}>{t("Désactiver", "Deactivate")}</button>}
        </div>)}
        {onReview && <button type="button" className="secondary" disabled={busy || disabled} onClick={() => onReview(activeOrganization)}>{t("Gérer les autorisations IPsec", "Manage IPsec authorizations")}</button>}
      </>}
      {edit && <TunnelEditor draft={edit.data} networks={options} disabled={busy || disabled} onSave={save} onCancel={() => { setEdit(undefined); onEditingChange(false); setNotice(""); }} />}
    </div>
  </section>;
}

function TunnelEditor({ draft, networks, disabled, onSave, onCancel }: {
  draft?: TunnelDraft; networks: LocalNetwork[]; disabled: boolean;
  onSave: (label: string, config: TunnelConfiguration, secret?: string) => Promise<boolean>; onCancel: () => void;
}) {
  const { t } = useLanguage();
  const [fields, setFields] = useState(() => formFields(draft));
  const [secret, setSecret] = useState("");
  const [addingNetwork, setAddingNetwork] = useState("");
  const [allNetworks, setAllNetworks] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const integrity: Integrity[] = fields.ike === "ikev1" ? ["sha1", "sha256", "sha384"] : ["sha256", "sha384"];

  function setField<K extends keyof Fields>(key: K, value: Fields[K]) { setFields(previous => ({ ...previous, [key]: value })); }
  function setManual<K extends keyof ManualProfile>(key: K, value: ManualProfile[K]) { setFields(previous => ({ ...previous, manual: { ...previous.manual, [key]: value } })); }
  function changeIke(ike: IkeVersion) {
    setFields(previous => ({ ...previous, ike,
      auth: ike === "ikev1" ? "pre_shared_key" : previous.auth,
      manual: ike === "ikev1" ? previous.manual : { ...previous.manual,
        ike_integrity: previous.manual.ike_integrity === "sha1" ? "sha256" : previous.manual.ike_integrity,
        esp_integrity: previous.manual.esp_integrity === "sha1" ? "sha256" : previous.manual.esp_integrity },
    }));
  }
  function appendNetworks(prefixes: string[]) {
    setFields(previous => ({ ...previous, local: [...new Set([...splitPrefixes(previous.local), ...prefixes])].join("\n") }));
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (disabled) return;
    setError("");
    const local = splitPrefixes(fields.local);
    const remote = splitPrefixes(fields.remote);
    if (!local.length || !remote.length || !fields.label.trim() || (fields.auth === "pre_shared_key" && !fields.credential.trim() && !secret)) {
      setError(t("Renseignez les deux listes de préfixes, le nom et le moyen d’authentification.", "Enter both prefix lists, the name and the authentication settings."));
      return;
    }
    const ikePort = fields.localIkePort ? Number(fields.localIkePort) : 500;
    const nattPort = fields.localNattPort ? Number(fields.localNattPort) : 4500;
    if (![ikePort, nattPort].every(port => Number.isInteger(port) && port >= 1 && port <= 65535) || ikePort === nattPort || ikePort === 4500 || nattPort === 500) {
      setError(t("Les ports locaux doivent être distincts ; 4500 est réservé au NAT-T et 500 à IKE.", "Local ports must be different; 4500 is reserved for NAT-T and 500 for IKE."));
      return;
    }
    const configuration: TunnelConfiguration = {
      tunnel_id: fields.id.trim(), local_address: fields.localAddress.trim(), wan_interface: fields.wanInterface.trim(), remote_endpoint: fields.endpoint.trim(),
      ...(fields.localIkePort ? { local_ike_port: ikePort } : {}), ...(fields.localNattPort ? { local_natt_port: nattPort } : {}),
      local_identity: fields.localIdentity.trim() || null, remote_identity: fields.remoteIdentity.trim() || null, request_id_base: Number(fields.requestId), ike_version: fields.ike,
      authentication: fields.auth === "certificate" ? { type: "certificate", certificate: fields.certificate.trim(), remote_ca: fields.remoteCa.trim() }
        : { type: "pre_shared_key", credential: secret ? `psk-${crypto.randomUUID()}` : fields.credential.trim() },
      network: fields.method === "route_based" ? { mode: "route_based", interface_id: Number(fields.interfaceId), tunnel_address: fields.tunnelAddress.trim() || null, manual_routes: fields.manualRoutes } : { mode: "policy_based" },
      local_subnets: local, remote_subnets: remote, profile: fields.profileMode === "manual" ? fields.manual : { mode: "auto" },
      mtu: fields.mtu ? Number(fields.mtu) : null, mss: fields.mssMode === "off" ? 0 : fields.mssMode === "manual" ? Number(fields.mss) : null,
    };
    const suppliedSecret = fields.auth === "pre_shared_key" && secret ? secret : undefined;
    if (await onSave(fields.label.trim(), configuration, suppliedSecret)) setSecret("");
  }

  return <form className="s2s-editor" onSubmit={event => void submit(event)}>
    <h3>{draft ? t("Modifier le tunnel", "Edit tunnel") : t("Nouveau tunnel IPsec", "New IPsec tunnel")}</h3>
    {error && <p role="alert">{error}</p>}
    <fieldset disabled={disabled}>
      <legend>{t("Passerelles", "Gateways")}</legend>
      <div className="s2s-grid">
        <label>{t("Nom du tunnel", "Tunnel name")}<input required maxLength={128} value={fields.label} onChange={event => setField("label", event.target.value)} /></label>
        <label>{t("Identifiant du tunnel", "Tunnel ID")}<input required maxLength={48} pattern="[A-Za-z0-9](?:[A-Za-z0-9_]|-){0,47}" readOnly={!!draft} value={fields.id} onChange={event => setField("id", event.target.value)} /></label>
        <label>{t("Interface WAN", "WAN interface")}<input required maxLength={15} value={fields.wanInterface} onChange={event => setField("wanInterface", event.target.value)} /></label>
        <label>{t("IPv4 locale du service", "Local service IPv4")}<input required maxLength={15} value={fields.localAddress} onChange={event => setField("localAddress", event.target.value)} /></label>
        <label>{t("IP ou nom d’hôte distant", "Remote IP or hostname")}<input required maxLength={253} value={fields.endpoint} onChange={event => setField("endpoint", event.target.value)} /></label>
        <label>{t("Port IKE local", "Local IKE port")}<input type="number" min={1} max={65535} placeholder="500" value={fields.localIkePort} onChange={event => setField("localIkePort", event.target.value)} /></label>
        <label>{t("Port NAT-T local", "Local NAT-T port")}<input type="number" min={1} max={65535} placeholder="4500" value={fields.localNattPort} onChange={event => setField("localNattPort", event.target.value)} /></label>
        <label>{t("Version IKE", "IKE version")}<select value={fields.ike} onChange={event => changeIke(event.target.value as IkeVersion)}><option value="ikev2">IKEv2</option><option value="ikev1">IKEv1</option></select></label>
        <label>{t("Identité IKE locale", "Local IKE identity")}<input required={fields.auth === "certificate"} placeholder={t("Auto", "Auto")} value={fields.localIdentity} onChange={event => setField("localIdentity", event.target.value)} /></label>
        <label>{t("Identité IKE distante", "Remote IKE identity")}<input required={fields.auth === "certificate"} placeholder={t("Auto", "Auto")} value={fields.remoteIdentity} onChange={event => setField("remoteIdentity", event.target.value)} /></label>
      </div>
    </fieldset>
    <fieldset disabled={disabled}>
      <legend>{t("Authentification", "Authentication")}</legend>
      <div className="s2s-grid">
        <label>{t("Méthode d’authentification", "Authentication method")}<select value={fields.auth} onChange={event => { setSecret(""); setField("auth", event.target.value as Fields["auth"]); }}>
          <option value="pre_shared_key">{t("Clé prépartagée", "Pre-shared key")}</option>{fields.ike === "ikev2" && <option value="certificate">{t("Certificat", "Certificate")}</option>}
        </select></label>
        {fields.auth === "pre_shared_key" ? <>
          <label>{t("Référence de la clé", "Key reference")}<input maxLength={64} value={fields.credential} disabled={!!secret} onChange={event => setField("credential", event.target.value)} /></label>
          <label>{t(draft?.hasPreSharedKey ? "Remplacer la clé prépartagée" : "Saisir une clé prépartagée", draft?.hasPreSharedKey ? "Replace pre-shared key" : "Enter pre-shared key")}<input type="password" autoComplete="new-password" maxLength={512} value={secret} onChange={event => setSecret(event.target.value)} /></label>
        </> : <>
          <label>{t("Fichier du certificat local", "Local certificate file")}<input required maxLength={68} value={fields.certificate} onChange={event => setField("certificate", event.target.value)} /></label>
          <label>{t("Fichier de l’autorité distante", "Remote CA file")}<input required maxLength={68} value={fields.remoteCa} onChange={event => setField("remoteCa", event.target.value)} /></label>
        </>}
      </div>
      {fields.auth === "pre_shared_key" && <p className="s2s-hint">{t("Saisissez une nouvelle clé pour créer une référence, ou indiquez une référence déjà provisionnée.", "Enter a new key to create a reference, or specify an existing provisioned reference.")}</p>}
    </fieldset>
    <fieldset disabled={disabled}>
      <legend>{t("Réseaux et routage", "Networks and routing")}</legend>
      <div className="s2s-grid">
        <label>{t("Méthode VPN", "VPN method")}<select value={fields.method} onChange={event => setField("method", event.target.value as Fields["method"])}>
          <option value="policy_based">{t("Basé sur les politiques", "Policy-based")}</option><option value="route_based">{t("Basé sur les routes", "Route-based")}</option>
        </select></label>
        {fields.method === "route_based" && <>
          <label>{t("Adresse IPv4 du tunnel (CIDR)", "Tunnel IPv4 address (CIDR)")}<input value={fields.tunnelAddress} placeholder={t("Facultative", "Optional")} onChange={event => setField("tunnelAddress", event.target.value)} /></label>
          <label>{t("Routes vers le site distant", "Routes to remote site")}<select value={String(fields.manualRoutes)} onChange={event => setField("manualRoutes", event.target.value === "true")}>
            <option value="false">{t("Routes statiques pour les préfixes déclarés", "Static routes for declared prefixes")}</option><option value="true">{t("Aucune installation automatique", "No automatic installation")}</option>
          </select></label>
        </>}
        <label>{t("Sous-réseaux IPv4 locaux (CIDR)", "Local IPv4 subnets (CIDR)")}<textarea rows={3} required value={fields.local} onChange={event => setField("local", event.target.value)} /></label>
        <label>{t("Sous-réseaux IPv4 distants (CIDR)", "Remote IPv4 subnets (CIDR)")}<textarea rows={3} required value={fields.remote} onChange={event => setField("remote", event.target.value)} /></label>
      </div>
      {networks.length > 0 && <>
        <div className="s2s-toolbar"><label>{t("Réseau local déclaré", "Configured local network")}<select value={addingNetwork} onChange={event => setAddingNetwork(event.target.value)}>
          <option value="">{t("Sélectionner…", "Select…")}</option>{networks.map(network => <option key={network.id} value={network.prefix}>{network.name ?? network.id} · {network.prefix}</option>)}
        </select></label><button type="button" className="secondary" disabled={!addingNetwork} onClick={() => { appendNetworks([addingNetwork]); setAddingNetwork(""); }}>{t("Ajouter le réseau", "Add network")}</button>
          <button type="button" className="secondary" onClick={() => setAllNetworks([...new Set(networks.map(network => network.prefix))])}>{t("Sélectionner tous les réseaux", "Select all networks")}</button></div>
        {allNetworks && <div className="s2s-subnets"><p>{t("Préfixes à ajouter à ce brouillon", "Prefixes to add to this draft")}</p>
          <ul>{allNetworks.map(prefix => <li key={prefix}>{prefix}</li>)}</ul>
          <div className="s2s-actions"><button type="button" className="primary" onClick={() => { appendNetworks(allNetworks); setAllNetworks(null); }}>{t("Confirmer les préfixes", "Confirm prefixes")}</button>
          <button type="button" className="secondary" onClick={() => setAllNetworks(null)}>{t("Annuler la sélection", "Cancel selection")}</button></div></div>}
      </>}
    </fieldset>
    <fieldset disabled={disabled}>
      <legend>{t("Réglages avancés", "Advanced settings")}</legend>
      <div className="s2s-grid">
        <label>{t("Profil cryptographique", "Cryptographic profile")}<select value={fields.profileMode} onChange={event => setField("profileMode", event.target.value as Fields["profileMode"])}>
          <option value="auto">{t("Auto", "Auto")}</option><option value="manual">{t("Manuel", "Manual")}</option>
        </select></label>
        <label>{t("MTU (octets)", "MTU (bytes)")}<input type="number" min={576} max={9000} placeholder={t("Auto", "Auto")} value={fields.mtu} onChange={event => setField("mtu", event.target.value)} /></label>
        <label>{t("Ajustement MSS", "MSS adjustment")}<select value={fields.mssMode} onChange={event => setField("mssMode", event.target.value as Fields["mssMode"])}>
          <option value="auto">{t("Auto", "Auto")}</option><option value="manual">{t("Personnalisé", "Custom")}</option><option value="off">{t("Désactivé", "Disabled")}</option>
        </select></label>
        {fields.mssMode === "manual" && <label>{t("MSS (octets)", "MSS (bytes)")}<input required type="number" min={536} max={8960} value={fields.mss} onChange={event => setField("mss", event.target.value)} /></label>}
      </div>
      {fields.profileMode === "auto" ? <p className="s2s-hint">{fields.ike === "ikev1" ? "IKE / ESP · AES‑256 · SHA‑256 · MODP 2048" : "IKE · AES‑256‑GCM · PRF SHA‑256 · ECP 256. ESP · AES‑256‑GCM · ECP 256"}</p> : <div className="s2s-grid s2s-manual">
        <label>{t("Chiffrement IKE", "IKE encryption")}<select value={fields.manual.ike_cipher} onChange={event => setManual("ike_cipher", event.target.value as Cipher)}>{ciphers.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>{t("Intégrité IKE", "IKE integrity")}<select value={fields.manual.ike_integrity} onChange={event => setManual("ike_integrity", event.target.value as Integrity)}>{integrity.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>{t("Groupe DH IKE", "IKE DH group")}<select value={fields.manual.ike_group} onChange={event => setManual("ike_group", event.target.value as Group)}>{groups.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>{t("Durée IKE (s)", "IKE lifetime (s)")}<input required type="number" min={300} max={86400} value={fields.manual.ike_lifetime_seconds || ""} onChange={event => setManual("ike_lifetime_seconds", Number(event.target.value))} /></label>
        <label>{t("Chiffrement ESP", "ESP encryption")}<select value={fields.manual.esp_cipher} onChange={event => setManual("esp_cipher", event.target.value as Cipher)}>{ciphers.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>{t("Intégrité ESP", "ESP integrity")}<select value={fields.manual.esp_integrity} onChange={event => setManual("esp_integrity", event.target.value as Integrity)}>{integrity.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>{t("Groupe PFS ESP", "ESP PFS group")}<select value={fields.manual.esp_pfs_group ?? ""} onChange={event => setManual("esp_pfs_group", event.target.value as Group || null)}><option value="">{t("Désactivé", "Disabled")}</option>{groups.map(value => <option key={value}>{value}</option>)}</select></label>
        <label>{t("Durée ESP (s)", "ESP lifetime (s)")}<input required type="number" min={120} max={86400} value={fields.manual.esp_lifetime_seconds || ""} onChange={event => setManual("esp_lifetime_seconds", Number(event.target.value))} /></label>
      </div>}
      <details className="s2s-identifiers"><summary>{t("Identifiants techniques", "Technical identifiers")}</summary><div className="s2s-grid">
        <label>{t("Premier identifiant de requête IPsec", "First IPsec request ID")}<input required type="number" min={1} max={4294967231} value={fields.requestId} onChange={event => setField("requestId", event.target.value)} /></label>
        {fields.method === "route_based" && <label>{t("Identifiant d’interface XFRM", "XFRM interface ID")}<input required type="number" min={1} max={4294967295} value={fields.interfaceId} onChange={event => setField("interfaceId", event.target.value)} /></label>}
      </div></details>
    </fieldset>
    <div className="s2s-toolbar">
      <button className="primary" disabled={disabled || !!allNetworks}>{t("Enregistrer le brouillon", "Save draft")}</button>
      <button type="button" className="secondary" disabled={disabled} onClick={onCancel}>{t("Annuler", "Cancel")}</button>
    </div>
  </form>;
}
