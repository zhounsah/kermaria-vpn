import { useLanguage } from "./i18n";
import { isObject, type LocalMode } from "./localHubAccountApi";
import { isLocalPasswordSubject } from "./passwordSubject";

type Change = { subjectId: string; username: string | null; portId: number; previousModes: LocalMode[]; nextModes: LocalMode[] };
type Blocker = { subjectId: string; username: string; modes: LocalMode[]; reason: "binding_missing" | "subject_revoked" };
type RemovedRule = { fromPort: number; toPort: number };
export type LocalRightsPreview = {
  hubId: string;
  accountRevision: string;
  baseRevision: number;
  changes: Change[];
  blockers: Blocker[];
  removedRules: RemovedRule[];
  review: { revision: number; expiresAt: number; policySha256: string; confirmationSha256: string } | null;
};

const hex = (value: unknown) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const positive = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const port = (value: unknown) => positive(value) && value <= 0xffffffff;
const modes = (value: unknown) => Array.isArray(value) && value.length <= 2 && new Set(value).size === value.length
  && value.every(mode => mode === "l2" || mode === "l3");
const subject = (value: unknown) => typeof value === "string" && isLocalPasswordSubject(value);

export function localRightsPreview(value: unknown, hubId: string, accountRevision: string, baseRevision: number): LocalRightsPreview {
  if (!isObject(value) || value.hubId !== hubId || value.accountRevision !== accountRevision || value.baseRevision !== baseRevision ||
      !Array.isArray(value.changes) || value.changes.length > 256 || !value.changes.every(change => isObject(change) && subject(change.subjectId)
        && (change.username === null || typeof change.username === "string") && port(change.portId) && modes(change.previousModes) && modes(change.nextModes)) ||
      !Array.isArray(value.blockers) || value.blockers.length > 128 || !value.blockers.every(entry => isObject(entry) && subject(entry.subjectId)
        && typeof entry.username === "string" && modes(entry.modes) && (entry.reason === "binding_missing" || entry.reason === "subject_revoked")) ||
      !Array.isArray(value.removedRules) || value.removedRules.length > 4096 || !value.removedRules.every(rule => isObject(rule)
        && rule.hubId === hubId && port(rule.fromPort) && port(rule.toPort))) throw new Error("invalid_review");
  const review = value.review;
  if (value.changes.length === 0 ? review !== null || value.removedRules.length > 0 :
    !isObject(review) || !positive(review.revision) || review.revision !== baseRevision + 1 || !positive(review.expiresAt) ||
    review.expiresAt > 253402300799 || !hex(review.policySha256) || !hex(review.confirmationSha256)) throw new Error("invalid_review");
  return value as LocalRightsPreview;
}

export default function LocalRightsPublicationReview({ preview }: { preview: LocalRightsPreview }) {
  const { t, language } = useLanguage();
  const displayModes = (values: LocalMode[]) => values.length ? values.join(" / ").toUpperCase() : t("aucun", "none");
  return <section aria-label={t("Revue des droits locaux", "Local rights review")}>
    <h3>{t("Droits locaux du hub", "Local rights for the hub")} · {preview.hubId}</h3>
    <p>{t("Révision des comptes", "Account revision")} {preview.accountRevision} · {t("Politique de départ", "Base policy")} {preview.baseRevision}</p>
    {preview.changes.length === 0 ? <p>{t("Aucune modification de liaison locale à publier.", "There are no local binding changes to publish.")}</p> :
      <ul>{preview.changes.map(change => <li key={change.subjectId}>
        {change.username ?? change.subjectId} · {t("port", "port")} {change.portId} · {displayModes(change.previousModes)} → {displayModes(change.nextModes)}
      </li>)}</ul>}
    {preview.removedRules.length > 0 && <details><summary>{t("Règles retirées avec les liaisons", "Rules removed with the bindings")} ({preview.removedRules.length})</summary>
      <ul>{preview.removedRules.map(rule => <li key={`${rule.fromPort}:${rule.toPort}`}>{rule.fromPort} → {rule.toPort}</li>)}</ul>
    </details>}
    {preview.blockers.length > 0 && <><p>{t("Droits qui resteront en attente", "Permissions that will remain pending")}</p>
      <ul>{preview.blockers.map(entry => <li key={entry.subjectId}>
        {entry.username} · {displayModes(entry.modes)} · {entry.reason === "binding_missing" ? t("Liaison réseau à définir", "Network binding required") : t("Identité révoquée", "Revoked identity")}
      </li>)}</ul></>}
    {preview.review && <><p>{t("Révision proposée", "Proposed revision")} {preview.review.revision} · {t("Échéance conservée", "Expiry retained")} {new Date(preview.review.expiresAt * 1000).toLocaleString(language)}</p>
      <p>{t("Empreinte de politique", "Policy fingerprint")} <code>{preview.review.policySha256}</code></p></>}
  </section>;
}
