import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";
import { auditHeaders } from "./auditReason";
import { localRightsPreview, type LocalRightsPreview } from "./LocalRightsPublicationReview";
import { applyPublishedPolicy, confirmReviewedLocalRights } from "./policyTransition";
import { bridgeObserved, parseBridgeOptions, type BridgeOptions, type BridgeTrunk } from "./bridgeOptions";

type Target = { organizationId: string; hubId: string; interfaceId: string; vlanId: number; trunk?: BridgeTrunk;
  authorityId: string; revision: number; policySha256: string };

export default function BridgeAuthoring({ organizationId, hubId, token = "", disabled = false, onEditingChange }: {
  organizationId: string; hubId: string; token?: string; disabled?: boolean; onEditingChange?: (editing: boolean) => void;
}) {
  const { t } = useLanguage();
  const [options, setOptions] = useState<BridgeOptions | null>(null);
  const [vlan, setVlan] = useState("");
  const [mode, setMode] = useState<"access" | "trunk">("access");
  const [trunkVlans, setTrunkVlans] = useState<number[]>([]);
  const [nativeVlan, setNativeVlan] = useState("");
  const [adapter, setAdapter] = useState("");
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState<LocalRightsPreview | null>(null);
  const [target, setTarget] = useState<Target | null>(null);
  const [opened, setOpened] = useState(false);
  const [message, setMessage] = useState("");
  const segments = (options?.segments ?? []).filter(item => mode === "access" ? String(item.vlanId) === vlan : trunkVlans.includes(item.vlanId))
    .sort((left, right) => left.vlanId - right.vlanId);
  const anchor = segments[0];
  const trunk: BridgeTrunk | undefined = mode === "trunk"
    ? { allowedVlans: segments.map(item => item.vlanId), nativeVlan: nativeVlan === "" ? null : Number(nativeVlan) } : undefined;
  const selectedAdapter = options?.interfaces.find(item => item.interfaceId === adapter);
  const reason = "Physical bridge configuration";
  useEffect(() => { onEditingChange?.(!!options || !!review || busy); return () => onEditingChange?.(false); }, [options, review, busy, onEditingChange]);

  async function json(path: string, init: RequestInit = {}): Promise<unknown> {
    const response = await fetch(path, { ...init, credentials: "same-origin", cache: "no-store",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(init.method === "POST" ? { "Content-Type": "application/json", ...auditHeaders(reason) } : {}) } });
    const data: unknown = await response.json();
    if (!response.ok) throw new Error(isObject(data) && typeof data.error === "string" ? data.error : "request_failed");
    return data;
  }
  const post = (path: string, body: unknown) => json(`/api/v1/policy-authoring/${path}`, { method: "POST", body: JSON.stringify(body) });
  async function load() {
    setBusy(true); setMessage(""); setReview(null); setConsent(false); setVlan(""); setAdapter("");
    setMode("access"); setTrunkVlans([]); setNativeVlan("");
    try { setOptions(parseBridgeOptions(await json(`/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/bridge-options`), organizationId, hubId)); }
    catch (error) {
      setOptions(null);
      setMessage(error instanceof Error && error.message === "bridge_engine_unavailable"
        ? t("Options indisponibles. Configurez et démarrez le moteur VPN avant de créer le pont.",
          "Bridge options are unavailable. Configure and start the VPN engine before creating the bridge.")
        : t("Options indisponibles. Vérifiez que le moteur utilise une politique vérifiée, puis réessayez.",
          "Bridge options are unavailable. Check that the engine uses a verified policy, then retry."));
    }
    finally { setBusy(false); }
  }
  async function prepare() {
    if (!options || !anchor || !selectedAdapter || !consent || busy || disabled) return;
    setBusy(true); setMessage("");
    try {
      const value = await post("local-rights/prepare-current", { organizationId, hubId, accountRevision: options.accountRevision,
        expectedPolicySha256: options.policySha256,
        bridge: { hubId, vlanId: anchor.vlanId, interfaceId: selectedAdapter.interfaceId,
          acknowledgedClientPorts: segments.flatMap(item => item.clients.map(client => client.portId)), acknowledgedNetworkConnection: true,
          ...(trunk ? { trunk } : {}) } });
      const parsed = localRightsPreview(value, hubId, options.accountRevision, Number(options.policyRevision));
      if (!parsed.bridgeChanged || parsed.renewalReviewedHubs != null || !parsed.review?.authorityId || !parsed.review.trustSha256 || parsed.changes.length || parsed.blockers.length ||
          parsed.addedBindings.length || parsed.addedRules.length || parsed.removedRules.length ||
          parsed.managedChanges && (parsed.managedChanges.bindingsChanged || parsed.managedChanges.bindingsRemoved ||
            parsed.managedChanges.vlanSegmentsChanged || parsed.managedChanges.ipAclChanged)) throw new Error("bridge_review_outside_scope");
      setReview(parsed);
    } catch { setOptions(null); setMessage(t("La préparation a échoué ou la configuration a changé. Rechargez les options.", "Preparation failed or the configuration changed. Reload the options.")); }
    finally { setBusy(false); }
  }
  async function confirm() {
    if (!review?.review || !selectedAdapter || !anchor || busy || disabled) return;
    const chosen = review.review;
    if (!chosen.authorityId || !chosen.trustSha256) return;
    if (!window.confirm(t(
      "Appliquer la création du pont ? Le service peut redémarrer et interrompre les sessions actives.",
      "Apply the bridge configuration? The service may restart and interrupt active sessions."
    ))) return;
    setBusy(true); setReview(null); setMessage("");
    let published = false;
    try {
      const queued = await confirmReviewedLocalRights(chosen.confirmationSha256, chosen.policySha256, post, true);
      published = true;
      const next: Target = { organizationId, hubId, interfaceId: selectedAdapter.interfaceId, authorityId: chosen.authorityId,
        vlanId: anchor.vlanId, trunk, revision: chosen.revision, policySha256: chosen.policySha256 };
      setTarget(next); setOpened(false); setOptions(null);
      if (!queued) await applyPublishedPolicy({ organizationId, authorityId: chosen.authorityId, revision: chosen.revision,
        policySha256: chosen.policySha256, trustSha256: chosen.trustSha256 }, token, reason, post, false, true);
      setMessage(t("Configuration publiée. Vérification de l’ouverture du pont en cours.", "Configuration published. Checking whether the bridge opened."));
    } catch {
      setOptions(null);
      setMessage(published ? t("Configuration publiée, application non confirmée. Vérifiez les diagnostics avant de réessayer.", "Configuration published, application unconfirmed. Check diagnostics before retrying.") :
        t("Publication non confirmée. Vérifiez l’état du moteur avant de réessayer.", "Publication unconfirmed. Check engine status before retrying."));
    } finally { setBusy(false); }
  }
  useEffect(() => {
    if (!target) return;
    let cancelled = false, generation = 0;
    async function observe() {
      const request = ++generation;
      try {
        const path = `/api/v1/policy-authoring/authorities/${encodeURIComponent(target!.authorityId)}/engine-policy`;
        const first = await json(path);
        const ports = await json("/api/v1/administration/ports");
        const last = await json(path);
        if (!cancelled && request === generation) setOpened(bridgeObserved(first, ports, target!) && bridgeObserved(last, ports, target!));
      } catch { if (!cancelled && request === generation) setOpened(false); }
    }
    void observe();
    const timer = window.setInterval(() => void observe(), 5000);
    return () => { cancelled = true; window.clearInterval(timer); };
  }, [target, token]);

  return <section aria-label={t("Créer un pont physique", "Create a physical bridge")}>
    {message && <p role="status">{message}</p>}
    {target && <p role="status">{opened ? t("Pont ouvert par le moteur pour la politique attendue.", "Bridge opened by the engine for the expected policy.") : t("Pont en attente de confirmation par le moteur.", "Bridge awaiting engine confirmation.")}</p>}
    {!options && !review && <button type="button" disabled={disabled || busy || !!target} onClick={() => void load()}>{t("Créer un pont", "Create bridge")}</button>}
    {options && !review && <div>
      {options.segments.length === 0 ? <p>{t("Aucun segment Ethernet existant ne peut recevoir ce pont.", "No existing Ethernet segment can receive this bridge.")}</p> : <>
        <label>{t("Mode du pont", "Bridge mode")} <select value={mode} disabled={busy || disabled} onChange={event => {
          setMode(event.target.value === "trunk" ? "trunk" : "access"); setVlan(""); setTrunkVlans([]); setNativeVlan(""); setConsent(false);
        }}><option value="access">Access</option><option value="trunk">Trunk 802.1Q</option></select></label>
        {mode === "access" ? <label>VLAN <select value={vlan} disabled={busy || disabled} onChange={event => { setVlan(event.target.value); setConsent(false); }}><option value="">{t("Choisir", "Choose")}</option>{options.segments.map(item => <option key={item.vlanId} value={item.vlanId}>{item.vlanId}</option>)}</select></label> : <>
          <fieldset disabled={busy || disabled}><legend>{t("VLAN autorisés", "Allowed VLANs")}</legend>
            {options.segments.map(item => <label key={item.vlanId}><input type="checkbox" checked={trunkVlans.includes(item.vlanId)} onChange={event => {
              setTrunkVlans(event.target.checked ? [...trunkVlans, item.vlanId] : trunkVlans.filter(id => id !== item.vlanId));
              if (!event.target.checked && nativeVlan === String(item.vlanId)) setNativeVlan("");
              setConsent(false);
            }}/> VLAN {item.vlanId}</label>)}
          </fieldset>
          <label>{t("VLAN natif", "Native VLAN")} <select value={nativeVlan} disabled={busy || disabled} onChange={event => { setNativeVlan(event.target.value); setConsent(false); }}>
            <option value="">{t("Aucun · refuser les trames non taggées", "None · reject untagged frames")}</option>
            {segments.map(item => <option key={item.vlanId} value={item.vlanId}>{item.vlanId}</option>)}</select></label>
        </>}
        <label>{t("Carte réseau", "Network adapter")} <select value={adapter} disabled={busy || disabled} onChange={event => { setAdapter(event.target.value); setConsent(false); }}><option value="">{t("Choisir", "Choose")}</option>{options.interfaces.map(item => <option key={item.interfaceId} value={item.interfaceId}>{item.name} · {item.state}</option>)}</select></label>
        {options.interfaces.length === 0 && <p>{t("Aucune carte Ethernet disponible dans l’inventaire du serveur.", "No Ethernet adapter is available in the server inventory.")}</p>}
        {anchor && <><p>{t("Comptes et certificats raccordés au réseau physique", "Accounts and certificates connected to the physical network")}</p>
          <ul>{segments.flatMap(item => item.clients.map(client => <li key={client.portId}>{client.name} · VLAN {item.vlanId}</li>))}</ul></>}
        <p>{t("Le réseau physique sera accessible aux ports affichés. Une liaison redondante peut créer une boucle Ethernet. La disponibilité de la carte et de Npcap sera vérifiée par le moteur.", "The physical network will be accessible to the listed ports. A redundant path can create an Ethernet loop. Adapter and Npcap availability will be checked by the engine.")}</p>
        <label><input type="checkbox" checked={consent} disabled={!anchor || !selectedAdapter || busy || disabled} onChange={event => setConsent(event.target.checked)}/>{t("Je confirme le raccordement de ces ports au réseau physique choisi.", "I confirm connecting these ports to the selected physical network.")}</label>
        <button type="button" disabled={!anchor || !selectedAdapter || !consent || busy || disabled} onClick={() => void prepare()}>{t("Préparer", "Prepare")}</button>
      </>}
      <button type="button" disabled={busy} onClick={() => setOptions(null)}>{t("Annuler", "Cancel")}</button>
    </div>}
    {review && anchor && selectedAdapter && <div><p>{t("Confirmer la création du pont", "Confirm bridge creation")} · {trunk ? "Trunk 802.1Q" : "Access"} · VLAN {segments.map(item => item.vlanId).join(", ")} · {selectedAdapter.name}</p>
      {trunk && <p>{trunk.nativeVlan === null ? t("Trames non taggées refusées", "Untagged frames rejected") :
        t(`VLAN natif ${trunk.nativeVlan}`, `Native VLAN ${trunk.nativeVlan}`)}</p>}
      <ul>{segments.flatMap(item => item.clients.map(client => <li key={client.portId}>{client.name} · VLAN {item.vlanId}</li>))}</ul>
      <button type="button" disabled={busy || disabled} onClick={() => void confirm()}>{t("Confirmer et appliquer", "Confirm and apply")}</button>
      <button type="button" disabled={busy} onClick={() => setReview(null)}>{t("Modifier", "Edit")}</button></div>}
  </section>;
}
