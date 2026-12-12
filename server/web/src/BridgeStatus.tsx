import { useEffect, useState } from "react";
import { useLanguage } from "./i18n";
import BridgeAuthoring from "./BridgeAuthoring";

type Counters = {
  policyRevision: string;
  capturedFrames: string;
  injectedFrames: string;
  oversizedCaptureRejections?: string;
  ingressRateLimitRejections?: string;
  deliveryQueue?: { policyRevision: string; full: string; closed: string };
};
type Bridge = { hubId: string; portId: number; interfaceId: string; vlanId?: number | null;
  state: "open" | "blocked" | "unavailable" | "idle"; counters?: Counters | null;
  trunk?: { allowedVlans: number[]; nativeVlan: number | null } | null };
type Organization = { organizationId: string; state: string; data: { bridges: Bridge[] | null } | null };

function validOrganization(row: Organization) {
  if (!row || typeof row.organizationId !== "string" || typeof row.state !== "string") return false;
  const bridges = row.data?.bridges;
  return bridges == null || Array.isArray(bridges) && bridges.every(bridge =>
    bridge && typeof bridge.hubId === "string" && typeof bridge.interfaceId === "string"
    && Number.isSafeInteger(bridge.portId) && bridge.portId > 0
    && ["open", "blocked", "unavailable", "idle"].includes(bridge.state)
    && (bridge.vlanId == null || Number.isInteger(bridge.vlanId) && bridge.vlanId >= 1 && bridge.vlanId <= 4094)
    && (bridge.trunk == null || bridge.vlanId != null && Array.isArray(bridge.trunk.allowedVlans) &&
      bridge.trunk.allowedVlans.length > 0 && bridge.trunk.allowedVlans.length <= 256 &&
      bridge.trunk.allowedVlans.every(vlan => Number.isInteger(vlan) && vlan >= 1 && vlan <= 4094) &&
      new Set(bridge.trunk.allowedVlans).size === bridge.trunk.allowedVlans.length && bridge.trunk.allowedVlans.includes(bridge.vlanId) &&
      (bridge.trunk.nativeVlan === null || bridge.trunk.allowedVlans.includes(bridge.trunk.nativeVlan)))
    && (bridge.state !== "idle" || bridge.vlanId != null && bridge.counters == null)
    && validCounters(bridge.counters));
}

function validCounters(counters: Counters | null | undefined) {
  if (counters == null) return true;
  const values = [counters.policyRevision, counters.capturedFrames, counters.injectedFrames];
  if (counters.oversizedCaptureRejections !== undefined) values.push(counters.oversizedCaptureRejections);
  if (counters.ingressRateLimitRejections !== undefined) values.push(counters.ingressRateLimitRejections);
  if (counters.deliveryQueue !== undefined) {
    if (!counters.deliveryQueue || counters.deliveryQueue.policyRevision !== counters.policyRevision) return false;
    values.push(counters.deliveryQueue.full, counters.deliveryQueue.closed);
  }
  return counters.policyRevision !== "0" && values.every(value =>
    typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value)
    && (value.length < 20 || value <= "18446744073709551615"));
}

export default function BridgeStatus({ token, organizationId, hubId, disabled, onEditingChange }: { token?: string; organizationId?: string; hubId?: string; disabled?: boolean; onEditingChange?: (editing: boolean) => void }) {
  const { t, language } = useLanguage();
  const count = (value: string) => BigInt(value).toLocaleString(language === "fr" ? "fr-FR" : "en-GB");
  const [attempt, setAttempt] = useState(0);
  const [observed, setObserved] = useState<Organization[] | null>();
  useEffect(() => {
    const controller = new AbortController();
    setObserved(undefined);
    async function observe() {
      try {
        const response = await fetch("/api/v1/administration/ports", {
          cache: "no-store", credentials: "same-origin", signal: controller.signal,
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (!response.ok) throw new Error("unavailable");
        const snapshot = await response.json();
        if (snapshot.available !== true || snapshot.source !== "engine_status"
          || !Array.isArray(snapshot.organizations) || !snapshot.organizations.every(validOrganization)) throw new Error("unavailable");
        if (!controller.signal.aborted) setObserved(snapshot.organizations);
      } catch {
        if (!controller.signal.aborted) setObserved(null);
      }
    }
    void observe();
    return () => controller.abort();
  }, [token, attempt]);
  const organizations = observed?.filter(row => !organizationId || row.organizationId === organizationId);
  return <section className="sm-other-functions">
    <div className="sm-section-heading">
      <h3>{t("Ponts physiques", "Physical bridges")}</h3>
      <button type="button" className="secondary" disabled={observed === undefined} onClick={() => setAttempt(value => value + 1)}>{t("Actualiser", "Refresh")}</button>
    </div>
    <p>{t("Le pont prolonge le hub vers le réseau de l’interface choisie. Le réseau raccordé fournit le DHCP et le routage. Une liaison redondante peut former une boucle Ethernet.", "A bridge extends the hub to the selected interface's network. The attached network supplies DHCP and routing. A redundant path can form an Ethernet loop.")}</p>
    {organizationId && hubId && <BridgeAuthoring key={`${organizationId}:${hubId}`} token={token} organizationId={organizationId} hubId={hubId} disabled={disabled} onEditingChange={onEditingChange}/>}
    <div aria-live="polite">
      {observed === undefined ? <p>{t("Lecture du moteur…", "Reading engine state…")}</p>
        : observed?.length === 0 ? <p>{t("Aucun moteur associé à la configuration.", "No engine is associated with the configuration.")}</p>
        : !organizations?.length ? <p>{t("État des ponts indisponible.", "Bridge status unavailable.")}</p>
        : organizations.map(row => {
          const bridges = row.state === "observed" ? row.data?.bridges?.filter(bridge => !hubId || bridge.hubId === hubId) : undefined;
          return <div key={row.organizationId}>
            {!organizationId && <h4>{row.organizationId}</h4>}
            {!bridges ? <p>{t("État des ponts indisponible.", "Bridge status unavailable.")}</p>
              : bridges.length === 0 ? <p>{t("Aucun pont dans la politique effective.", "The effective policy contains no bridge.")}</p>
              : <ul>{bridges.map(bridge => <li key={bridge.interfaceId}>
                {!hubId && <strong>{bridge.hubId} · </strong>}
                {bridge.trunk ? <strong>Trunk · VLAN {bridge.trunk.allowedVlans.join(", ")}</strong> :
                  bridge.vlanId == null ? <code>{bridge.interfaceId}</code> : <strong>VLAN {bridge.vlanId}</strong>} · {bridge.state === "open"
                  ? t("Interface ouverte par le moteur", "Interface opened by the engine")
                  : bridge.state === "blocked" ? t("Commutation bloquée", "Forwarding blocked")
                  : bridge.state === "idle" ? t("En veille, aucun accès rattaché", "Idle, no access bindings")
                  : t("Interface indisponible", "Interface unavailable")}
                {bridge.trunk && <p>{bridge.trunk.nativeVlan === null ? t("Trames non taggées refusées.", "Untagged frames are refused.") :
                  t(`VLAN natif ${bridge.trunk.nativeVlan}`, `Native VLAN ${bridge.trunk.nativeVlan}`)}</p>}
                {bridge.counters
                  ? <p>{t("Révision", "Revision")} {count(bridge.counters.policyRevision)} · {t("Trames capturées vers le hub", "Frames captured for the hub")} {count(bridge.counters.capturedFrames)} · {t("Trames injectées vers le réseau", "Frames injected into the network")} {count(bridge.counters.injectedFrames)}
                    {bridge.counters.oversizedCaptureRejections !== undefined && <> · {t("Captures hors limite refusées", "Oversized captures refused")} {count(bridge.counters.oversizedCaptureRejections)}</>}
                    {bridge.counters.ingressRateLimitRejections !== undefined && <> · {t("Trames refusées par le quota entrant", "Frames refused by the ingress quota")} {count(bridge.counters.ingressRateLimitRejections)}</>}
                    {bridge.counters.deliveryQueue && <>
                      <br/><span style={{ display: "inline-block" }}>{t("Rejets vers le pont, file pleine", "Dropped for full bridge queue")} {count(bridge.counters.deliveryQueue.full)}</span>
                      {" · "}<span style={{ display: "inline-block" }}>{t("Rejets vers le pont, file fermée", "Dropped for closed bridge queue")} {count(bridge.counters.deliveryQueue.closed)}</span>
                    </>}</p>
                  : bridge.state !== "idle" && <p>{t("Compteurs indisponibles.", "Frame counters unavailable.")}</p>}
                {bridge.vlanId != null && <details><summary>{t("Détails de l’interface", "Adapter details")}</summary><code>{bridge.interfaceId}</code></details>}
              </li>)}</ul>}
          </div>;
        })}
    </div>
  </section>;
}
