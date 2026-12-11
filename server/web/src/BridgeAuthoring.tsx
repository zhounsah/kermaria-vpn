import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import { isObject } from "./localHubAccountApi";
import { auditHeaders } from "./auditReason";
import { localRightsPreview, type LocalRightsPreview } from "./LocalRightsPublicationReview";
import { requestLocalRightsApplication } from "./policyTransition";
import { bridgeObserved, parseBridgeOptions, validBridgeUnicastQuota, type BridgeOptions, type BridgeTrunk } from "./bridgeOptions";

type Target = { organizationId: string; hubId: string; interfaceId: string; vlanId: number; trunk?: BridgeTrunk;
  portId?: number; removed?: boolean; authorityId: string; revision: number; policySha256: string };

export default function BridgeAuthoring({ organizationId, hubId, token = "", disabled = false, onEditingChange }: {
  organizationId: string; hubId: string; token?: string; disabled?: boolean; onEditingChange?: (editing: boolean) => void;
}) {
  const { t } = useLanguage();
  const [options, setOptions] = useState<BridgeOptions | null>(null);
  const [manageExisting, setManageExisting] = useState(false);
  const [existingPort, setExistingPort] = useState("");
  const [removeExisting, setRemoveExisting] = useState(false);
  const [vlan, setVlan] = useState("");
  const [mode, setMode] = useState<"access" | "trunk">("access");
  const [trunkVlans, setTrunkVlans] = useState<number[]>([]);
  const [nativeVlan, setNativeVlan] = useState("");
  const [unicastQuota, setUnicastQuota] = useState("");
  const [adapter, setAdapter] = useState("");
  const [consent, setConsent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [review, setReview] = useState<LocalRightsPreview | null>(null);
  const [target, setTarget] = useState<Target | null>(null);
  const [opened, setOpened] = useState(false);
  const [message, setMessage] = useState("");
  const existing = options?.existingBridges.find(item => String(item.portId) === existingPort);
  const availableSegments = [...(options?.segments ?? []), ...(existing?.segments ?? [])];
  const segments = availableSegments.filter(item => mode === "access" ? String(item.vlanId) === vlan : trunkVlans.includes(item.vlanId))
    .sort((left, right) => left.vlanId - right.vlanId);
  const anchor = removeExisting ? existing : segments.find(item => item.vlanId === existing?.vlanId) ?? segments[0];
  const trunk: BridgeTrunk | undefined = mode === "trunk" && !removeExisting
    ? { allowedVlans: segments.map(item => item.vlanId), nativeVlan: nativeVlan === "" ? null : Number(nativeVlan) } : undefined;
  const affectedSegments = [...new Map([...(existing?.segments ?? []), ...(removeExisting ? [] : segments)].map(item => [item.vlanId, item])).values()]
    .sort((left, right) => left.vlanId - right.vlanId);
  const availableAdapters = [...(options?.interfaces ?? []), ...(existing?.currentInterface ? [existing.currentInterface] : [])];
  const selectedAdapter = availableAdapters.find(item => item.interfaceId === adapter);
  const targetInterface = removeExisting ? existing?.interfaceId : selectedAdapter?.interfaceId;
  const quota = Number(unicastQuota);
  const canPrepare = !!anchor && !!targetInterface && (!manageExisting || !!existing) &&
    (removeExisting || unicastQuota === "" || validBridgeUnicastQuota(quota));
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
  async function load(manage = false) {
    setBusy(true); setMessage(""); setReview(null); setConsent(false); setVlan(""); setAdapter("");
    setMode("access"); setTrunkVlans([]); setNativeVlan(""); setUnicastQuota("");
    setManageExisting(manage); setExistingPort(""); setRemoveExisting(false); setTarget(null); setOpened(false);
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
  function selectExisting(portId: string) {
    const selected = options?.existingBridges.find(item => String(item.portId) === portId);
    setExistingPort(portId); setRemoveExisting(false); setConsent(false);
    setVlan(selected ? String(selected.vlanId) : "");
    setAdapter(selected?.currentInterface?.interfaceId ?? "");
    setMode(selected?.trunk ? "trunk" : "access");
    setTrunkVlans(selected?.trunk?.allowedVlans ?? []);
    setNativeVlan(selected?.trunk?.nativeVlan == null ? "" : String(selected.trunk.nativeVlan));
    setUnicastQuota(selected?.maxUnicastFramesPerSecond == null ? "" : String(selected.maxUnicastFramesPerSecond));
  }
  async function prepare() {
    if (!options || !anchor || !targetInterface || !canPrepare || !consent || busy || disabled) return;
    setBusy(true); setMessage("");
    try {
      const value = await post("local-rights/prepare-current", { organizationId, hubId, accountRevision: options.accountRevision,
        expectedPolicySha256: options.policySha256,
        bridge: { hubId, vlanId: anchor.vlanId, interfaceId: targetInterface,
          acknowledgedClientPorts: affectedSegments.flatMap(item => item.clients.map(client => client.portId)), acknowledgedNetworkConnection: true,
          ...(existing ? { existingPortId: existing.portId, ...(removeExisting ? { remove: true } : {}) } : {}),
          ...(!removeExisting && (unicastQuota !== "" || existing?.maxUnicastFramesPerSecond != null)
            ? { maxUnicastFramesPerSecond: quota } : {}),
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
    if (!review?.review || !targetInterface || !anchor || !canPrepare || busy || disabled) return;
    const chosen = review.review;
    if (!chosen.authorityId || !chosen.trustSha256) return;
    if (!window.confirm(removeExisting ? t("Retirer le pont et couper l’accès à ce réseau physique ? Le service peut redémarrer et interrompre les sessions actives.",
      "Remove the bridge and disconnect access to this physical network? The service may restart and interrupt active sessions.") :
      t("Appliquer la configuration du pont ? Le service peut redémarrer et interrompre les sessions actives.",
        "Apply the bridge configuration? The service may restart and interrupt active sessions."))) return;
    setBusy(true); setReview(null); setMessage("");
    try {
      await requestLocalRightsApplication(chosen.confirmationSha256, chosen.policySha256, post);
      const next: Target = { organizationId, hubId, interfaceId: targetInterface, authorityId: chosen.authorityId,
        vlanId: anchor.vlanId, trunk, portId: existing?.portId, removed: removeExisting, revision: chosen.revision, policySha256: chosen.policySha256 };
      setTarget(next); setOpened(false); setOptions(null);
      setMessage(t("Application demandée. Vérification de l’état du pont en cours.", "Application requested. Checking the bridge state."));
    } catch {
      setOptions(null);
      setMessage(t("Application du pont non confirmée. Vérifiez l’état du moteur avant de réessayer.",
        "Bridge application is unconfirmed. Check engine status before retrying."));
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

  return <section aria-label={manageExisting ? t("Gérer un pont physique", "Manage a physical bridge") : t("Créer un pont physique", "Create a physical bridge")}>
    {message && <p role="status">{message}</p>}
    {target && <p role="status">{opened ? target.removed ? t("Retrait du pont confirmé par le moteur.", "The engine confirmed the bridge removal.") :
      t("Pont ouvert par le moteur pour la politique attendue.", "Bridge opened by the engine for the expected policy.") :
      t("Pont en attente de confirmation par le moteur.", "Bridge awaiting engine confirmation.")}</p>}
    {!options && !review && <>
      <button type="button" disabled={disabled || busy || !!target && !opened} onClick={() => void load()}>{t("Créer un pont", "Create bridge")}</button>{" "}
      <button type="button" disabled={disabled || busy || !!target && !opened} onClick={() => void load(true)}>{t("Modifier ou retirer un pont", "Edit or remove a bridge")}</button>
    </>}
    {options && !review && <div>
      {manageExisting && (options.existingBridges.length === 0 ? <p>{t("Aucun pont configuré dans ce hub.", "No bridge is configured in this hub.")}</p> : <>
        <label>{t("Pont à gérer", "Bridge to manage")} <select value={existingPort} disabled={busy || disabled} onChange={event => selectExisting(event.target.value)}>
          <option value="">{t("Choisir", "Choose")}</option>
          {options.existingBridges.map(item => <option key={item.portId} value={item.portId}>{item.trunk ? "Trunk" : "Access"} · VLAN {item.segments.map(segment => segment.vlanId).join(", ")} · {item.currentInterface?.name ?? t("Carte indisponible", "Adapter unavailable")}</option>)}
        </select></label>
        {existing && <label>{t("Action sur le pont", "Bridge action")} <select value={removeExisting ? "remove" : "replace"} disabled={busy || disabled}
          onChange={event => { setRemoveExisting(event.target.value === "remove"); setConsent(false); }}>
          <option value="replace">{t("Modifier", "Edit")}</option><option value="remove">{t("Retirer", "Remove")}</option>
        </select></label>}
      </>)}
      {!manageExisting && availableSegments.length === 0 && <p>{t("Aucun segment Ethernet existant ne peut recevoir ce pont.", "No existing Ethernet segment can receive this bridge.")}</p>}
      {(!manageExisting || existing) && availableSegments.length > 0 && <>
        {!removeExisting && <>
        <label>{t("Mode du pont", "Bridge mode")} <select value={mode} disabled={busy || disabled} onChange={event => {
          setMode(event.target.value === "trunk" ? "trunk" : "access"); setVlan(""); setTrunkVlans([]); setNativeVlan(""); setConsent(false);
        }}><option value="access">Access</option><option value="trunk">Trunk 802.1Q</option></select></label>
        {mode === "access" ? <label>VLAN <select value={vlan} disabled={busy || disabled} onChange={event => { setVlan(event.target.value); setConsent(false); }}><option value="">{t("Choisir", "Choose")}</option>{availableSegments.map(item => <option key={item.vlanId} value={item.vlanId}>{item.vlanId}</option>)}</select></label> : <>
          <fieldset disabled={busy || disabled}><legend>{t("VLAN autorisés", "Allowed VLANs")}</legend>
            {availableSegments.map(item => <label key={item.vlanId}><input type="checkbox" checked={trunkVlans.includes(item.vlanId)} onChange={event => {
              setTrunkVlans(event.target.checked ? [...trunkVlans, item.vlanId] : trunkVlans.filter(id => id !== item.vlanId));
              if (!event.target.checked && nativeVlan === String(item.vlanId)) setNativeVlan("");
              setConsent(false);
            }}/> VLAN {item.vlanId}</label>)}
          </fieldset>
          <label>{t("VLAN natif", "Native VLAN")} <select value={nativeVlan} disabled={busy || disabled} onChange={event => { setNativeVlan(event.target.value); setConsent(false); }}>
            <option value="">{t("Aucun · refuser les trames non taggées", "None · reject untagged frames")}</option>
            {segments.map(item => <option key={item.vlanId} value={item.vlanId}>{item.vlanId}</option>)}</select></label>
        </>}
        <label>{t("Carte réseau", "Network adapter")} <select value={adapter} disabled={busy || disabled} onChange={event => { setAdapter(event.target.value); setConsent(false); }}><option value="">{t("Choisir", "Choose")}</option>{availableAdapters.map(item => <option key={item.interfaceId} value={item.interfaceId}>{item.name} · {item.state}</option>)}</select></label>
        <label>{t("Quota entrant unicast admis (trames/s)", "Admitted unicast ingress quota (frames/s)")}
          <input type="number" min={1} max={65536} step={1} value={unicastQuota} disabled={busy || disabled}
            placeholder={t("Quota ordinaire", "Ordinary quota")} onChange={event => { setUnicastQuota(event.target.value); setConsent(false); }}/>
        </label>
        {availableAdapters.length === 0 && <p>{t("Aucune carte Ethernet disponible dans l’inventaire du serveur.", "No Ethernet adapter is available in the server inventory.")}</p>}
        </>}
        {anchor && <><p>{t("Accès concernés par la modification du pont", "Access affected by the bridge change")}</p>
          <ul>{affectedSegments.flatMap(item => item.clients.map(client => <li key={client.portId}>{client.name} · VLAN {item.vlanId}</li>))}</ul></>}
        <label><input type="checkbox" checked={consent} disabled={!canPrepare || busy || disabled} onChange={event => setConsent(event.target.checked)}/>{removeExisting ?
          t("Je confirme la coupure du raccordement au réseau physique.", "I confirm disconnecting the physical network.") :
          t("Je confirme le raccordement de ces ports au réseau physique choisi.", "I confirm connecting these ports to the selected physical network.")}</label>
        <button type="button" disabled={!canPrepare || !consent || busy || disabled} onClick={() => void prepare()}>{t("Préparer", "Prepare")}</button>
      </>}
      <button type="button" disabled={busy} onClick={() => setOptions(null)}>{t("Annuler", "Cancel")}</button>
    </div>}
    {review && anchor && targetInterface && <div><p>{removeExisting ? t("Retrait du pont", "Bridge removal") : existing ? t("Modification du pont", "Bridge reconfiguration") :
      t("Création du pont", "Bridge creation")} · VLAN {affectedSegments.map(item => item.vlanId).join(", ")}{selectedAdapter && ` · ${selectedAdapter.name}`}</p>
      {trunk && <p>{trunk.nativeVlan === null ? t("Trames non taggées refusées", "Untagged frames rejected") :
        t(`VLAN natif ${trunk.nativeVlan}`, `Native VLAN ${trunk.nativeVlan}`)}</p>}
      {!removeExisting && <p>{unicastQuota === "" ? t("Unicast entrant au quota ordinaire", "Ingress unicast uses the ordinary quota") :
        t(`Quota entrant unicast admis : ${quota} trames/s`, `Admitted unicast ingress quota: ${quota} frames/s`)}</p>}
      <ul>{affectedSegments.flatMap(item => item.clients.map(client => <li key={client.portId}>{client.name} · VLAN {item.vlanId}</li>))}</ul>
      <button type="button" disabled={busy || disabled} onClick={() => void confirm()}>{t("Confirmer et appliquer", "Confirm and apply")}</button>
      <button type="button" disabled={busy} onClick={() => setReview(null)}>{t("Modifier", "Edit")}</button></div>}
  </section>;
}
