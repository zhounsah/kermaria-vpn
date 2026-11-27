import { useLanguage } from "./i18n";
import { isObject, type LocalMode } from "./localHubAccountApi";
import { isLocalPasswordSubject } from "./passwordSubject";

type Change = { subjectId: string; username: string | null; portId: number; previousModes: LocalMode[]; nextModes: LocalMode[] };
type Blocker = { subjectId: string; username: string; modes: LocalMode[]; reason: "binding_missing" | "subject_revoked" };
type Rule = { fromPort: number; toPort: number };
type Attachment = { subjectId: string; portId: number; vlanId: number; sourceMac: string; joinsEthernetSegment: boolean;
  routerPortId: number | null; neighborAddress: string | null };
export type ManagedChanges = { bindingsChanged: number; bindingsRemoved: number; vlanSegmentsChanged: boolean; ipAclChanged: boolean };
export type LocalRightsPreview = {
  hubId: string;
  accountRevision: string;
  baseRevision: number;
  changes: Change[];
  blockers: Blocker[];
  removedRules: Rule[];
  addedRules: Rule[];
  addedBindings: Attachment[];
  createdLocalVlan?: number | null;
  retiredLocalVlan?: number | null;
  managedChanges?: ManagedChanges | null;
  bridgeChanged?: boolean;
  physicalBridgeVlans?: number[] | null;
  renewalReviewedHubs?: number | null;
  review: { revision: number; expiresAt: number; policySha256: string; confirmationSha256: string; authorityId?: string; trustSha256?: string } | null;
};

const hex = (value: unknown) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const positive = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const port = (value: unknown) => positive(value) && value <= 0xffffffff;
const modes = (value: unknown) => Array.isArray(value) && value.length <= 2 && new Set(value).size === value.length
  && value.every(mode => mode === "l2" || mode === "l3");
const subject = (value: unknown) => typeof value === "string" && isLocalPasswordSubject(value);

export function localRightsPreview(value: unknown, hubId: string, accountRevision: string, baseRevision: number): LocalRightsPreview {
  const rules = (entries: unknown): entries is Rule[] => Array.isArray(entries) && entries.length <= 4096 && entries.every(rule => isObject(rule)
    && rule.hubId === hubId && port(rule.fromPort) && port(rule.toPort));
  if (!isObject(value) || value.hubId !== hubId || value.accountRevision !== accountRevision || value.baseRevision !== baseRevision ||
      !Array.isArray(value.changes) || value.changes.length > 256 || !value.changes.every(change => isObject(change) && subject(change.subjectId)
        && (change.username === null || typeof change.username === "string") && port(change.portId) && modes(change.previousModes) && modes(change.nextModes)) ||
      !Array.isArray(value.blockers) || value.blockers.length > 128 || !value.blockers.every(entry => isObject(entry) && subject(entry.subjectId)
        && typeof entry.username === "string" && modes(entry.modes) && (entry.reason === "binding_missing" || entry.reason === "subject_revoked")) ||
      !rules(value.removedRules)) throw new Error("invalid_review");
  const addedRules = value.addedRules === undefined ? [] : value.addedRules;
  const addedBindings = value.addedBindings === undefined ? [] : value.addedBindings;
  if (!rules(addedRules) || !Array.isArray(addedBindings) || addedBindings.length > 128 || !addedBindings.every(item => isObject(item)
      && subject(item.subjectId) && port(item.portId) && positive(item.vlanId) && item.vlanId <= 4094
      && typeof item.sourceMac === "string" && /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/.test(item.sourceMac)
      && typeof item.joinsEthernetSegment === "boolean" && (item.routerPortId === null ? item.neighborAddress === null
        : port(item.routerPortId) && typeof item.neighborAddress === "string" && /^\d{1,3}(\.\d{1,3}){3}$/.test(item.neighborAddress))))
    throw new Error("invalid_review");
  const managedChanges = value.managedChanges;
  if (managedChanges != null && (!isObject(managedChanges) || !Number.isSafeInteger(managedChanges.bindingsChanged) || Number(managedChanges.bindingsChanged) < 0 ||
      !Number.isSafeInteger(managedChanges.bindingsRemoved) || Number(managedChanges.bindingsRemoved) < 0 ||
      typeof managedChanges.vlanSegmentsChanged !== "boolean" || typeof managedChanges.ipAclChanged !== "boolean")) throw new Error("invalid_review");
  const managedChanged = isObject(managedChanges) && (Number(managedChanges.bindingsChanged) > 0 || Number(managedChanges.bindingsRemoved) > 0 || managedChanges.vlanSegmentsChanged === true || managedChanges.ipAclChanged === true);
  const created = value.createdLocalVlan, retired = value.retiredLocalVlan;
  if (value.bridgeChanged !== undefined && typeof value.bridgeChanged !== "boolean" ||
      value.physicalBridgeVlans != null && (!Array.isArray(value.physicalBridgeVlans) || value.physicalBridgeVlans.length < 1 ||
        value.physicalBridgeVlans.length > 128 || new Set(value.physicalBridgeVlans).size !== value.physicalBridgeVlans.length ||
        !value.physicalBridgeVlans.every(vlan => positive(vlan) && vlan <= 4094) ||
        (!isObject(managedChanges) || Number(managedChanges.bindingsChanged) === 0) &&
          !value.changes.some(change => !change.previousModes.includes("l2") && change.nextModes.includes("l2")) ||
        value.bridgeChanged === true) ||
      created != null && (!positive(created) || created > 4094 || retired != null ||
        !addedBindings.some(binding => binding.vlanId === created && binding.joinsEthernetSegment)) ||
      retired != null && (!positive(retired) || retired > 4094 || !value.changes.some(change => change.nextModes.length === 0)) ||
      value.renewalReviewedHubs != null && (!positive(value.renewalReviewedHubs) || value.renewalReviewedHubs > 1024))
    throw new Error("invalid_review");
  const hasReviewableChange = value.changes.length > 0 || managedChanged || value.bridgeChanged === true || value.renewalReviewedHubs != null;
  const review = value.review;
  if (!hasReviewableChange ? review !== null || value.removedRules.length > 0 || addedRules.length > 0 || addedBindings.length > 0 :
    !isObject(review) || !positive(review.revision) || review.revision !== baseRevision + 1 || !positive(review.expiresAt) ||
    review.expiresAt > 253402300799 || !hex(review.policySha256) || !hex(review.confirmationSha256)) throw new Error("invalid_review");
  return { ...value, addedRules, addedBindings } as LocalRightsPreview;
}

export default function LocalRightsPublicationReview({ preview, simple = false }: { preview: LocalRightsPreview; simple?: boolean }) {
  const { t, language } = useLanguage();
  const displayModes = (values: LocalMode[]) => values.length ? values.join(" / ").toUpperCase() : t("aucun", "none");
  const attachments = new Map(preview.addedBindings.map(binding => [binding.subjectId, binding]));
  return <section aria-label={t("Revue des droits locaux", "Local rights review")}>
    <h3>{t("Droits locaux du hub", "Local rights for the hub")}{!simple && <> · {preview.hubId}</>}</h3>
    {!simple && <p>{t("Révision des comptes", "Account revision")} {preview.accountRevision} · {t("Politique de départ", "Base policy")} {preview.baseRevision}</p>}
    {preview.bridgeChanged && <p>{t("Raccordement à une interface physique", "Connection to a physical interface")}</p>}
    {preview.physicalBridgeVlans?.length && <p>{t("Accès aux réseaux physiques reliés", "Access to bridged physical networks")} · VLAN {preview.physicalBridgeVlans.join(", ")}</p>}
    {preview.createdLocalVlan != null && <p>{t("Création du segment Ethernet", "Create Ethernet segment")} · VLAN {preview.createdLocalVlan}</p>}
    {preview.retiredLocalVlan != null && <p>{t("Fermeture du segment Ethernet vide", "Close empty Ethernet segment")} · VLAN {preview.retiredLocalVlan}</p>}
    {preview.renewalReviewedHubs && <p>{t("Hubs contrôlés pour le renouvellement", "Hubs checked for renewal")} {preview.renewalReviewedHubs}</p>}
    {preview.changes.length === 0 ? <p>{t("Aucun changement de droits locaux.", "No local rights changes.")}</p> :
      <ul>{preview.changes.map(change => {
        const binding = attachments.get(change.subjectId);
        return <li key={change.subjectId}>
          {change.username ?? (simple ? t("Compte sans nom disponible", "Account name unavailable") : change.subjectId)}{!simple && <> · {t("port", "port")} {change.portId}</>} · {displayModes(change.previousModes)} → {displayModes(change.nextModes)}
          {binding && !simple && <div>VLAN {binding.vlanId} · MAC {binding.sourceMac}
            {binding.joinsEthernetSegment && <> · {preview.createdLocalVlan === binding.vlanId
              ? t("nouveau segment Ethernet", "new Ethernet segment")
              : t("segment Ethernet existant", "existing Ethernet segment")}</>}
            {binding.routerPortId !== null && <> · {t("port de routage", "routing port")} {binding.routerPortId} · IPv4 {binding.neighborAddress}</>}
          </div>}
        </li>;
      })}</ul>}
    {preview.managedChanges && <section aria-label={t("Résumé des changements réseau", "Network changes summary")}>
      <h4>{t("Changements réseau proposés", "Proposed network changes")}</h4>
      <ul>
        <li>{t("Liaisons ajoutées ou modifiées", "Attachments added or changed")} : {preview.managedChanges.bindingsChanged}</li>
        <li>{t("Liaisons retirées", "Attachments removed")} : {preview.managedChanges.bindingsRemoved}</li>
        <li>{t("Segments VLAN", "VLAN segments")} : {preview.managedChanges.vlanSegmentsChanged ? t("modifiés", "changed") : t("inchangés", "unchanged")}</li>
        <li>{t("Règles ACL IP des hubs", "Hub IP ACL rules")} : {preview.managedChanges.ipAclChanged ? t("modifiées", "changed") : t("inchangées", "unchanged")}</li>
      </ul>
    </section>}
    {!simple && preview.addedRules.length > 0 && <details open><summary>{t("Règles ajoutées", "Added rules")} ({preview.addedRules.length})</summary>
      <ul>{preview.addedRules.map(rule => <li key={`${rule.fromPort}:${rule.toPort}`}>{rule.fromPort} → {rule.toPort}</li>)}</ul>
    </details>}
    {simple && preview.removedRules.length > 0 && <p>{t("Des règles de trafic seront retirées avec les liaisons concernées.", "Traffic rules will be removed with the affected bindings.")}</p>}
    {!simple && preview.removedRules.length > 0 && <details><summary>{t("Règles retirées avec les liaisons", "Rules removed with the bindings")} ({preview.removedRules.length})</summary>
      <ul>{preview.removedRules.map(rule => <li key={`${rule.fromPort}:${rule.toPort}`}>{rule.fromPort} → {rule.toPort}</li>)}</ul>
    </details>}
    {preview.blockers.length > 0 && <><p>{t("Droits qui resteront en attente", "Permissions that will remain pending")}</p>
      <ul>{preview.blockers.map(entry => <li key={entry.subjectId}>
        {entry.username} · {displayModes(entry.modes)} · {entry.reason === "binding_missing" ? t("Liaison réseau à définir", "Network binding required") : t("Identité révoquée", "Revoked identity")}
      </li>)}</ul></>}
    {preview.review && <><p>{!simple && <>{t("Révision proposée", "Proposed revision")} {preview.review.revision} · </>}{preview.renewalReviewedHubs ? t("Nouvelle échéance", "New expiry") : t("Échéance conservée", "Expiry retained")} {new Date(preview.review.expiresAt * 1000).toLocaleString(language)}</p>
      {!simple && <p>{t("Empreinte de politique", "Policy fingerprint")} <code>{preview.review.policySha256}</code></p>}</>}
  </section>;
}
