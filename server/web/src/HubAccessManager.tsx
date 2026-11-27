import { useLanguage, translate } from "./i18n";
import { auditHeaders } from "./auditReason";
import { lazy, Suspense, useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import EngineConnectionWizard from "./EngineConnectionWizard";
import HubAccountEditor, { type ClientCertificateAuthority, type HubAccountChange, type HubAuthentication } from "./HubAccountEditor";
import HubProfileExport, { type ProfileExportTarget } from "./HubProfileExport";
import { certificateFingerprint } from "./authorityPolicy";
import { localRightsPreview } from "./LocalRightsPublicationReview";
import { applyPublishedPolicy, confirmReviewedLocalRights, readTransitionRecovery } from "./policyTransition";
import { parseHubSnapshot, type HubSession, type HubSnapshot } from "./commercialSessionSnapshot";
import "./HubAccessManager.css";
import { validApplication, type PolicyApplication, localHubAccountsPath, localNetworkPath, readLocalHubAccounts, readLocalNetwork, validLocalHubSnapshot,
  type LocalAccount, type LocalHubScope, type LocalHubSnapshot, type LocalNetworkSelection } from "./localHubAccountApi";

const LocalHubAccounts = lazy(() => import("./LocalHubAccounts"));

type AccessView = "users" | "groups" | "sessions";
type Props = { organizationId: string; hubId: string; disabled: boolean; token?: string; view: AccessView; onEditingChange?: (editing: boolean) => void;
  onReviewPolicy?: (scope: LocalHubScope) => void; onUsersChanged?: () => void; onCreateAdAttachment?: () => void };
type Group = { id: string; organizationId: string; hubId: string; name: string; enabled: boolean; [key: string]: unknown };
type User = { id: string; organizationId: string; hubId: string; displayName: string; certificateSha256: string; certificateDerBase64?: string; groupIds: string[]; enabled: boolean; [key: string]: unknown };
type AuthType = HubAuthentication | "certificate" | "ad";
type Directory = { schemaVersion: 1; revision: number; groups: Group[]; users: User[]; [key: string]: unknown };
type Editor = { kind: "user"; originalId: string | null; originalFingerprint: string | null; value: User } | { kind: "group"; originalId: string | null; originalFingerprint: string | null; value: Group };
const idPattern = /^[A-Za-z0-9_-]{1,64}$/;
const hashPattern = /^[a-fA-F0-9]{64}$/;
function rowFingerprint(kind: "user" | "group", row: User | Group): string {
  if (kind === "user") {
    const user = row as User;
    return JSON.stringify([user.id, user.organizationId, user.hubId, user.displayName, user.certificateSha256, user.groupIds, user.enabled]);
  }
  const group = row as Group;
  return JSON.stringify([group.id, group.organizationId, group.hubId, group.name, group.enabled]);
}
const isObject = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === "object" && !Array.isArray(x);
const validDirectory = (x: unknown): x is Directory => {
  if (!isObject(x) || x.schemaVersion !== 1 || !Number.isSafeInteger(x.revision) || (x.revision as number) < 0 || !Array.isArray(x.users) || !Array.isArray(x.groups)) return false;
  const common = (v: unknown): v is Record<string, unknown> => isObject(v) && typeof v.id === "string" && typeof v.organizationId === "string" && typeof v.hubId === "string" && typeof v.enabled === "boolean";
  return x.groups.every((v: unknown) => common(v) && typeof v.name === "string") && x.users.every((v: unknown) => common(v) && typeof v.displayName === "string" && typeof v.certificateSha256 === "string" && Array.isArray(v.groupIds) && v.groupIds.every((id: unknown) => typeof id === "string"));
};
class ApiError extends Error { constructor(public status: number, message: string, readonly code?: string) { super(message); } }
function message(error: unknown): string {
  if (error instanceof ApiError && error.status === 401) return translate("Connexion administrateur requise. Reconnectez-vous.", "Administrator sign-in required. Please sign in again.");
  if (error instanceof ApiError && error.status === 409) return translate("La révision ou la session a changé. Rechargez les données avant de réessayer ; votre saisie est conservée.", "The revision or session changed. Reload before retrying; your input is preserved.");
  if (error instanceof ApiError && error.status === 403) return translate("Accès refusé pour ce compte administrateur.", "Access denied for this administrator account.");
  return error instanceof Error ? error.message : translate("Service indisponible.", "Service unavailable.");
}
async function request(path: string, token: string, init: RequestInit = {}): Promise<unknown> {
  const headers = new Headers(init.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...init, headers, credentials: "same-origin", cache: "no-store" });
  let data: unknown;
  try { data = await response.json(); } catch { data = null; }
  if (!response.ok) {
    if (response.status === 503 && isObject(data) && data.available === false) throw new ApiError(503, data.reason === "unconfigured" ? translate("Moteur non configuré : les sessions sont indisponibles.", "Engine not configured: sessions unavailable.") : data.reason === "unreachable" || data.reason === "unreachable_or_invalid_engine_response" ? translate("Moteur inaccessible ou réponse invalide : les sessions sont indisponibles.", "Engine unreachable or invalid response: sessions unavailable.") : translate("Service indisponible.", "Service unavailable."));
    const code = isObject(data) && typeof data.error === "string" ? data.error : undefined;
    throw new ApiError(response.status, `${translate("Service indisponible ou requête refusée", "Service unavailable or request denied")} (HTTP ${response.status}).`, code);
  }
  return data;
}

export default function HubAccessManager({ organizationId, hubId, disabled, token = "", view: tab, onEditingChange, onReviewPolicy,
  onUsersChanged, onCreateAdAttachment }: Props) {
  const { t, language } = useLanguage();
  const [directory, setDirectory] = useState<Directory | null>(null);
  const [directoryError, setDirectoryError] = useState("");
  const [editor, setEditor] = useState<Editor | null>(null);
  const [authType, setAuthType] = useState<AuthType | null>(null);
  const [radiusConfigured, setRadiusConfigured] = useState(false);
  const [certificateAuthority, setCertificateAuthority] = useState<ClientCertificateAuthority | null>(null);
  const [localEdit, setLocalEdit] = useState<LocalAccount | null>(null);
  const [profileExport, setProfileExport] = useState<ProfileExportTarget | null>(null);
  const [localAccounts, setLocalAccounts] = useState<LocalHubSnapshot | null>(null);
  const accountReads = useRef(0);
  const [passwordNetwork, setPasswordNetwork] = useState<LocalNetworkSelection | null>(null);
  const [localError, setLocalError] = useState("");
  const [application, setApplication] = useState<PolicyApplication | null>(null);
  const [observedAt, setObservedAt] = useState<Date | null>(null);
  const [applicationError, setApplicationError] = useState(false);
  const [editError, setEditError] = useState("");
  const [busy, setBusy] = useState(false);
  const [sessions, setSessions] = useState<HubSnapshot | null>(null);
  const [sessionError, setSessionError] = useState("");
  const [sessionObservedAt, setSessionObservedAt] = useState<Date | null>(null);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const sessionReads = useRef(0);
  const [notice, setNotice] = useState("");
  const [revocationObservation, setRevocationObservation] = useState<{ revision: string; subjectId: string; savedLabel: string } | null>(null);
  const disconnectReason = "Déconnexion administrative de session depuis la console";
  const attempt = useRef<{ signature: string; key: string } | null>(null);
  const [engineOpen, setEngineOpen] = useState(false);
  const [localEditing, setLocalEditing] = useState(false);
  const editing = editor !== null || authType !== null || localEdit !== null;
  const currentApplication = application?.desiredRevision === localAccounts?.revision ? application : null;
  const applicationState = applicationError || currentApplication?.observationState === "error" ? "error"
    : currentApplication?.observationState === "not_configured" ? "not_configured" : currentApplication?.state ?? "checking";
  const observedRevocation = revocationObservation !== null && currentApplication?.desiredRevision === revocationObservation.revision &&
    currentApplication.policyRevision !== null && !currentApplication.differences.some(item => item.subjectId === revocationObservation.subjectId);
  useEffect(() => { onEditingChange?.(editing || busy || engineOpen || localEditing || profileExport !== null); return () => onEditingChange?.(false); },
    [editing, busy, engineOpen, localEditing, profileExport, onEditingChange]);
  const scope = `${organizationId}\u0000${hubId}`;
  const currentScope = useRef(scope); currentScope.current = scope;
  const sessionPath = `/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/sessions`;
  const localPath = localHubAccountsPath(organizationId, hubId);
  const inScope = (item: { organizationId: string; hubId: string }) => item.organizationId === organizationId && item.hubId === hubId;
  const users = directory?.users.filter(inScope) ?? [];
  const groups = directory?.groups.filter(inScope) ?? [];

  const loadDirectory = useCallback(async () => {
    try {
      const data = await request("/api/v1/identities", token);
      if (!validDirectory(data)) throw new Error(translate("Annuaire indisponible : réponse invalide ou contrat incompatible.", "Directory unavailable: invalid response or incompatible contract."));
      if (currentScope.current !== scope) return;
      setDirectory(data); setDirectoryError("");
    } catch (e) { if (currentScope.current === scope) { setDirectory(null); setDirectoryError(message(e)); } }
  }, [scope, token]);
  const loadLocalAccounts = useCallback(async () => {
    const generation = ++accountReads.current;
    try {
      const data = await readLocalHubAccounts(localPath, token);
      if (currentScope.current === scope && accountReads.current === generation) { setLocalAccounts(data); setLocalError(""); }
    } catch (error) {
      if (currentScope.current === scope && accountReads.current === generation) { setLocalAccounts(null); setLocalError(message(error)); }
    }
  }, [localPath, scope, token]);
  const loadSessions = useCallback(async (): Promise<HubSnapshot | null> => {
    const generation = ++sessionReads.current;
    setSessions(null); setSessionObservedAt(null); setSessionError(""); setSessionsLoading(true);
    try {
      const snapshot = parseHubSnapshot(await request(sessionPath, token, { signal: AbortSignal.timeout(8000) }), hubId);
      if (!snapshot) throw new Error(translate("Session indisponible. Le moteur a renvoyé une réponse incompatible.", "Session unavailable. The engine returned an incompatible response."));
      if (currentScope.current !== scope || sessionReads.current !== generation) return null;
      setSessions(snapshot); setSessionObservedAt(new Date());
      setSessionError(""); return snapshot;
    } catch (e) {
      if (currentScope.current === scope && sessionReads.current === generation) {
        setSessions(null); setSessionObservedAt(null);
        setSessionError(e instanceof DOMException && e.name === "TimeoutError"
          ? translate("Délai de lecture des sessions dépassé. Actualisez pour réessayer.", "Session read timed out. Refresh to retry.") : message(e));
      }
      return null;
    }
    finally { if (currentScope.current === scope && sessionReads.current === generation) setSessionsLoading(false); }
  }, [hubId, scope, sessionPath, token]);
  useEffect(() => { setDirectory(null); setSessions(null); setEditor(null); setNotice(""); setRevocationObservation(null); setEngineOpen(false); void loadDirectory(); }, [loadDirectory]);
  useEffect(() => { setLocalAccounts(null); setAuthType(null); setLocalEdit(null); void loadLocalAccounts(); }, [loadLocalAccounts]);
  useEffect(() => {
    setApplication(null); setObservedAt(null); setApplicationError(false);
    if (!localAccounts || tab !== "users") return;
    const controller = new AbortController();
    const desiredRevision = localAccounts.revision;
    let reading = false;
    async function observe() {
      if (reading || document.hidden) return;
      reading = true;
      try {
        const data = await request(`${localPath}/application`, token, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]) });
        if (!validApplication(data) || data.desiredRevision !== desiredRevision) throw new Error("invalid_application");
        if (!controller.signal.aborted) { setApplication(data); setObservedAt(new Date()); setApplicationError(false); }
      } catch {
        if (!controller.signal.aborted) { setApplication(null); setObservedAt(null); setApplicationError(true); }
      } finally { reading = false; }
    }
    function onVisibilityChange() {
      if (!document.hidden) { setApplication(null); setObservedAt(null); void observe(); }
    }
    void observe();
    const poll = window.setInterval(() => void observe(), 15_000);
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => { controller.abort(); window.clearInterval(poll); document.removeEventListener("visibilitychange", onVisibilityChange); };
  }, [localPath, localAccounts, tab, token]);
  useEffect(() => {
    if (tab === "sessions") void loadSessions();
    return () => { sessionReads.current++; };
  }, [tab, loadSessions]);
  function openEditor(kind: "user" | "group", row?: User | Group) {
    setEditError("");
    const originalFingerprint = row ? rowFingerprint(kind, row) : null;
    if (kind === "user") setEditor({ kind, originalId: row?.id ?? null, originalFingerprint, value: row ? { ...(row as User), groupIds: [...(row as User).groupIds] } : { id: `user_${crypto.randomUUID()}`, organizationId, hubId, displayName: "", certificateSha256: "", groupIds: [], enabled: true } });
    else setEditor({ kind, originalId: row?.id ?? null, originalFingerprint, value: row ? { ...(row as Group) } : { id: `group_${crypto.randomUUID()}`, organizationId, hubId, name: "", enabled: true } });
  }
  function changeAuthType(type: AuthType) {
    setAuthType(type);
    setEditError("");
    if (type === "certificate") openEditor("user");
    else setEditor(null);
  }
  async function createUser() {
    if (disabled || busy) return;
    setBusy(true);
    try {
      const [network, radius, authority] = await Promise.all([
        readLocalNetwork(localNetworkPath(organizationId, hubId), token).catch(() => null),
        request(`/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/radius`, token).catch(() => null),
        request(`/api/v1/hubs/${encodeURIComponent(organizationId)}/${encodeURIComponent(hubId)}/certificate-authority`, token).catch(() => null)
      ]);
      if (currentScope.current !== scope) return;
      setPasswordNetwork(network);
      setRadiusConfigured(isObject(radius) && radius.organizationId === organizationId && radius.hubId === hubId && isObject(radius.settings));
      setCertificateAuthority(isObject(authority) && authority.configured === true && authority.organizationId === organizationId &&
        authority.hubId === hubId && typeof authority.authoritySha256 === "string" && /^[a-f0-9]{64}$/.test(authority.authoritySha256) &&
        typeof authority.subject === "string" ? { sha256: authority.authoritySha256, subject: authority.subject } : null);
      changeAuthType("password");
    } finally { setBusy(false); }
  }
  function closeEditor() {
    setAuthType(null); setLocalEdit(null); setEditor(null); setEditError("");
  }
  async function importCertificate(file?: File) {
    if (!file || editor?.kind !== "user") return;
    if (!file.size || file.size > 8192) {
      setEditError(t("Choisis un certificat public DER de 8 192 octets maximum.", "Choose a public DER certificate of at most 8,192 bytes."));
      return;
    }
    setBusy(true); setEditError("");
    try {
      const data = new Uint8Array(await file.arrayBuffer());
      const certificateDerBase64 = btoa(Array.from(data, byte => String.fromCharCode(byte)).join(""));
      const certificateSha256 = await certificateFingerprint(certificateDerBase64);
      setEditor(current => current?.kind === "user" && current.value.id === editor.value.id ?
        { ...current, value: { ...current.value, certificateDerBase64, certificateSha256 } } : current);
    } catch { setEditError(t("Impossible de lire le certificat public.", "Unable to read the public certificate.")); }
    finally { setBusy(false); }
  }
  async function readAccountCertificate(file: File): Promise<{ sha256: string; derBase64: string }> {
    if (!file.size || file.size > 8192) throw new Error("certificate_size");
    const data = new Uint8Array(await file.arrayBuffer());
    const certificateDerBase64 = btoa(Array.from(data, byte => String.fromCharCode(byte)).join(""));
    const result = await request("/api/v1/policy-authoring/certificate/import", token, {
      method: "POST", body: JSON.stringify({ certificateDerBase64 })
    });
    if (!isObject(result) || typeof result.certificateSha256 !== "string" || !/^[a-f0-9]{64}$/.test(result.certificateSha256))
      throw new Error("certificate_invalid");
    return { sha256: result.certificateSha256, derBase64: certificateDerBase64 };
  }
  function accountInput(account: LocalAccount): HubAccountChange {
    const { username, enabled, groupIds, allowModes, denyModes } = account;
    return { username, enabled, groupIds, allowModes, denyModes };
  }
  async function saveAccounts(accounts: HubAccountChange[], reason: string): Promise<LocalHubSnapshot | null> {
    if (!localAccounts || disabled || busy) return null;
    ++accountReads.current;
    setBusy(true); setEditError(""); setNotice(""); setRevocationObservation(null);
    try {
      const state = await request(localPath, token, { method: "PUT",
        headers: { "If-Match": localAccounts.revision, ...auditHeaders(reason) },
        body: JSON.stringify({ groups: localAccounts.groups, accounts }) });
      if (!validLocalHubSnapshot(state)) throw new Error(t("Réponse inconnue. Recharge la liste des utilisateurs avant de réessayer.", "Unknown response. Reload users before retrying."));
      if (currentScope.current !== scope) return null;
      ++accountReads.current;
      setLocalAccounts(state); setLocalError(""); onUsersChanged?.();
      return state;
    } catch (error) {
      if (currentScope.current === scope) {
        setEditError(message(error));
        if (!(error instanceof ApiError) || error.status >= 500)
          setLocalAccounts(null);
      }
      return null;
    } finally { setBusy(false); }
  }
  async function applySavedAccountRights(saved: LocalHubSnapshot, target: LocalAccount | null, savedAccount: LocalAccount | null,
    acceptInterruption = false) {
    const revoking = !!target && !savedAccount?.enabled;
    const subjectId = savedAccount?.subjectId ?? target?.subjectId;
    if (!subjectId) return;
    const savedLabel = !savedAccount ? t("Compte supprimé.", "Account deleted.") : revoking
      ? t("Compte désactivé.", "Account disabled.") : t("Compte enregistré.", "Account saved.");
    const confirmed = revoking
      ? t("Le moteur confirme le retrait des droits de ce compte.", "The engine confirms this account's access was withdrawn.")
      : t("Droits locaux confirmés par le moteur.", "Local permissions confirmed by the engine.");
    const before = (target?.effective ?? []).filter(mode => mode.allowed).map(mode => mode.mode);
    const after = (savedAccount?.effective ?? []).filter(mode => mode.allowed).map(mode => mode.mode);
    const sameModes = (left: string[], right: string[]) => left.length === right.length && left.every(mode => right.includes(mode));
    const sameCertificate = target?.signedCertificate?.authoritySha256 === savedAccount?.signedCertificate?.authoritySha256 &&
      target?.signedCertificate?.commonName === savedAccount?.signedCertificate?.commonName;
    if (!revoking && sameModes(before, after) && (after.length === 0 || sameCertificate)) {
      setNotice(savedLabel);
      return;
    }
    setBusy(true);
    if (revoking) setRevocationObservation({ revision: saved.revision, subjectId, savedLabel });
    setNotice(savedLabel + " " + t("Application des droits en cours…", "Applying access permissions…"));
    try {
      const post = (path: string, body: unknown) => request(`/api/v1/policy-authoring/${path}`, token,
        { method: "POST", body: JSON.stringify(body) });
      if ((await readTransitionRecovery(token)).manualReviewRequired) throw new Error("engine_recovery_pending");
      const result = await post("local-rights/prepare-current", { organizationId, hubId, accountRevision: saved.revision,
        ...(revoking ? { revokeLocalSubjectId: subjectId } : {}) });
      if (!isObject(result) || typeof result.baseRevision !== "number" || !Number.isSafeInteger(result.baseRevision))
        throw new Error("invalid_review");
      const preview = localRightsPreview(result, hubId, saved.revision, result.baseRevision);
      if (preview.changes.length === 0 && !preview.review) {
        const observed = await request(`${localPath}/application`, token);
        if (!validApplication(observed) || observed.desiredRevision !== saved.revision) throw new Error("status_unavailable");
        if (currentScope.current === scope) {
          setApplication(observed);
          const observedWithdrawal = revoking && observed.policyRevision !== null &&
            !observed.differences.some(difference => difference.subjectId === subjectId);
          setNotice(savedLabel + " " + (observed.state === "applied" || observedWithdrawal ? confirmed :
            t("L’application des droits reste en attente.", "Access application remains pending.")));
        }
        return;
      }
      // The account action can authorize only this account's delta. A hub change
      // that also contains other identities, ACLs or VLANs needs its own review.
      const reviewed = preview.changes.length === 1 ? preview.changes[0] : null;
      const onlyAccount = !preview.bridgeChanged && !preview.renewalReviewedHubs && reviewed?.subjectId === subjectId &&
        (revoking ? reviewed.previousModes.length > 0 && reviewed.nextModes.length === 0 && preview.addedBindings.length === 0 &&
          preview.createdLocalVlan == null && preview.removedRules.every(rule => rule.fromPort === reviewed.portId || rule.toPort === reviewed.portId) :
          sameModes(reviewed.previousModes, before) && sameModes(reviewed.nextModes, after) &&
          preview.addedBindings.every(binding => binding.subjectId === subjectId) && preview.removedRules.length === 0) &&
        preview.blockers.length === 0 && preview.addedRules.length === 0 &&
        !preview.managedChanges?.bindingsChanged && !preview.managedChanges?.bindingsRemoved &&
        !preview.managedChanges?.vlanSegmentsChanged && !preview.managedChanges?.ipAclChanged;
      const review = preview.review;
      if (!onlyAccount || !review?.authorityId || !review.trustSha256 || currentScope.current !== scope)
        throw new Error("hub_review_required");
      const binding = preview.addedBindings.find(item => item.subjectId === subjectId);
      const networkChange = preview.createdLocalVlan != null
        ? t(`Créer le segment Ethernet du VLAN ${preview.createdLocalVlan} et y autoriser ce compte ?`,
          `Create the Ethernet segment for VLAN ${preview.createdLocalVlan} and grant this account access?`)
        : preview.retiredLocalVlan != null
        ? t(`Retirer l’accès et fermer le segment Ethernet vide du VLAN ${preview.retiredLocalVlan} ?`,
          `Remove access and close the empty Ethernet segment for VLAN ${preview.retiredLocalVlan}?`)
        : binding?.joinsEthernetSegment
        ? t(`Accorder à ce compte l’accès Ethernet au VLAN ${binding.vlanId} ?`,
          `Grant this account Ethernet access to VLAN ${binding.vlanId}?`)
        : revoking ? t("Retirer les droits de ce compte du moteur VPN ?", "Withdraw this account’s access from the VPN engine?")
        : t("Appliquer les droits maintenant ?", "Apply access now?");
      if (!acceptInterruption && !window.confirm(networkChange + " " + t(
        "Le service peut redémarrer et interrompre les sessions actives.",
        "The service may restart and interrupt active sessions."
      ))) {
        setNotice(savedLabel + " " + t("L’application des droits reste en attente.", "Access application remains pending."));
        return;
      }
      const queued = await confirmReviewedLocalRights(review.confirmationSha256, review.policySha256, post, true);
      const applied = queued ? null : await applyPublishedPolicy({ organizationId, authorityId: review.authorityId, revision: review.revision,
        policySha256: review.policySha256, trustSha256: review.trustSha256 }, token,
        revoking ? "Retrait des droits d’un compte VPN local" : "Activation d’un compte VPN local", post, false, true);
      if (currentScope.current === scope) {
        setNotice(savedLabel + " " + (applied?.applicationState === "applied" ? confirmed :
          t("Vérification des droits du moteur en cours.", "Checking engine access permissions.")));
        void loadLocalAccounts();
      }
    } catch (error) {
      if (currentScope.current === scope) {
        const code = error instanceof ApiError ? error.code : undefined;
        setNotice(savedLabel + " " + (code === "local_rights_engine_unavailable"
          ? t("Droits en attente. Vérifiez que le moteur VPN est configuré et démarré.", "Access is pending. Check that the VPN engine is configured and running.")
          : code === "local_binding_trunk_requires_managed_membership"
          ? t("Autorisez son accès au trunk dans Groupes et accès.", "Authorize its trunk access under Groups and access.")
          : code === "local_network_vlan_in_use" || code === "local_network_signed_segment_unavailable"
          ? t("Vérifiez le VLAN et le segment Ethernet dans les réglages réseau du hub.", "Check the VLAN and Ethernet segment in the hub network settings.")
          : t("L’application des droits n’a pas été confirmée. Vérifiez les droits du hub et les sessions actives.", "Access application was not confirmed. Check hub permissions and active sessions.")));
        if (revoking) void loadLocalAccounts();
      }
    } finally { setBusy(false); }
  }
  async function saveLocalAccount(change: HubAccountChange, activate: boolean, target: LocalAccount | null = localEdit,
    acceptInterruption = false) {
    if (!localAccounts) return;
    if (!target && localAccounts.accounts.some(account => account.username.toLowerCase() === change.username.toLowerCase())) {
      setEditError(t("Cet identifiant existe déjà dans ce hub.", "This username already exists in this hub."));
      return;
    }
    const accounts = target ? localAccounts.accounts.map(account => account.subjectId === target.subjectId ? change : accountInput(account)) :
      [...localAccounts.accounts.map(accountInput), change];
    const saved = await saveAccounts(accounts, target ? "Modification d’un compte VPN local" : "Création d’un compte VPN local");
    if (!saved) return;
    closeEditor();
    const savedAccount = saved.accounts.find(account => account.username.toLowerCase() === change.username.toLowerCase());
    if (target && (savedAccount?.subjectId !== target.subjectId || savedAccount.enabled !== change.enabled)) {
      setEditError(t("L’état du compte n’a pas été confirmé. Actualisez les utilisateurs.", "The account state was not confirmed. Refresh users."));
      return;
    }
    if (!activate || !savedAccount) {
      setNotice(t("Compte enregistré. L’application des droits reste à vérifier.", "Account saved. Access application remains to be verified."));
      return;
    }
    await applySavedAccountRights(saved, target, savedAccount, acceptInterruption);
  }
  async function deleteLocalAccount(account: LocalAccount) {
    if (!localAccounts) return;
    const remaining = localAccounts.accounts.filter(item => item.subjectId !== account.subjectId).map(accountInput);
    const saved = await saveAccounts(remaining, "Suppression d’un compte VPN local");
    if (!saved) return;
    if (saved.accounts.some(item => item.subjectId === account.subjectId)) {
      setEditError(t("La suppression du compte n’a pas été confirmée. Actualisez les utilisateurs.", "Account deletion was not confirmed. Refresh users."));
      return;
    }
    await applySavedAccountRights(saved, account, null, true);
  }
  const defaultGroup = !localEdit && passwordNetwork?.defaultGroupId &&
    localAccounts?.groups.some(group => group.id === passwordNetwork.defaultGroupId && group.allowModes.includes("l2") && !group.denyModes.includes("l2"))
    ? passwordNetwork.defaultGroupId : null;
  const defaultEthernetVlan = !localEdit && passwordNetwork?.canApplyNewAccounts && !passwordNetwork.defaultGroupId
    ? passwordNetwork.vlanId : null;
  async function saveDirectory(next: Directory, changeReason: string): Promise<boolean> {
    setBusy(true); setEditError("");
    try {
      const payload = { schemaVersion: next.schemaVersion, revision: next.revision,
        groups: next.groups.map(({ id, organizationId, hubId, name, enabled }) => ({ id, organizationId, hubId, name, enabled })),
        users: next.users.map(({ id, organizationId, hubId, displayName, certificateSha256, certificateDerBase64, groupIds, enabled }) => ({ id, organizationId, hubId, displayName, certificateSha256, certificateDerBase64, groupIds, enabled })) };
      const data = await request("/api/v1/identities", token, { method: "PUT", headers: { "If-Match": String(next.revision), ...auditHeaders(changeReason.trim()) }, body: JSON.stringify(payload) });
      if (!validDirectory(data)) { setDirectory(null); throw new Error(translate("Réponse d’enregistrement invalide : résultat inconnu. Rechargez l’annuaire avant toute nouvelle modification.", "Invalid save response: outcome unknown. Reload the directory before making another change.")); }
      if (currentScope.current !== scope) return false;
      setDirectory(data); setDirectoryError(""); onUsersChanged?.(); return true;
    } catch (e) { if (currentScope.current === scope) setEditError(message(e)); return false; } finally { setBusy(false); }
  }
  async function submitEditor(event: FormEvent) {
    event.preventDefault(); if (!editor || !directory || disabled || busy) return;
    const value = editor.value;
    if (!idPattern.test(value.id)) { setEditError(translate("Identifiant : 1 à 64 lettres, chiffres, tirets ou underscores.", "Identifier: 1 to 64 letters, digits, hyphens or underscores.")); return; }
    if (editor.kind === "user" && (!editor.value.displayName.trim() || !hashPattern.test(editor.value.certificateSha256) ||
        !editor.originalId && !editor.value.certificateDerBase64)) { setEditError(t("Indique un nom et sélectionne le certificat public DER de l’utilisateur.", "Enter a name and select the user’s public DER certificate.")); return; }
    if (editor.kind === "group" && !(value as Group).name.trim()) { setEditError(translate("Indiquez le nom du groupe.", "Enter the group name.")); return; }
    const rows = editor.kind === "user" ? directory.users : directory.groups;
    if (editor.originalId !== null) {
      const current = rows.find(row => inScope(row) && row.id === editor.originalId);
      if (!current || rowFingerprint(editor.kind, current) !== editor.originalFingerprint) {
        setEditError(translate("Cette fiche a été modifiée ou supprimée depuis l’ouverture du formulaire. Votre saisie est conservée, mais ne peut pas être enregistrée : annulez, puis rouvrez la fiche actuelle pour rapprocher les changements.", "This record was changed or deleted since the form opened. Your input is preserved but cannot be saved: cancel and reopen the current record to reconcile changes."));
        return;
      }
    }
    if (rows.some(row => inScope(row) && row.id === value.id && row.id !== editor.originalId)) { setEditError(translate("Cet identifiant existe déjà dans ce hub.", "This identifier already exists in this hub.")); return; }
    const next = editor.kind === "user" ? { ...directory, users: [...directory.users.filter(row => !(inScope(row) && row.id === editor.originalId)), editor.value] } : { ...directory, groups: [...directory.groups.filter(row => !(inScope(row) && row.id === editor.originalId)), editor.value] };
    if (await saveDirectory(next, `${editor.originalId ? "Modification" : "Création"} ${editor.kind === "user" ? "utilisateur" : "groupe"} ${value.id} dans le hub ${hubId}`)) { closeEditor(); setNotice(translate("Annuaire enregistré par le serveur.", "Directory saved by the server.")); }
  }
  async function removeRow(kind: "user" | "group", id: string) {
    if (!directory || disabled || busy) return;
    setEditError("");
    if (kind === "group" && users.some(user => user.groupIds.includes(id))) { setEditError(translate("Ce groupe est encore référencé par un utilisateur du hub. Retirez d’abord ses appartenances.", "A hub user still references this group. Remove the memberships first.")); return; }
    if (!window.confirm(`${translate("Supprimer", "Delete")} ${kind === "user" ? translate("l’utilisateur", "user") : translate("le groupe", "group")} ${id} ?`)) return;
    const why = `Suppression ${kind === "user" ? "utilisateur" : "groupe"} ${id} dans le hub ${hubId}`;
    const next = kind === "user" ? { ...directory, users: directory.users.filter(row => !(inScope(row) && row.id === id)) } : { ...directory, groups: directory.groups.filter(row => !(inScope(row) && row.id === id)) };
    if (await saveDirectory(next, why)) setNotice(translate("Suppression enregistrée par le serveur.", "Deletion saved by the server."));
  }
  function sessionIdentity(session: HubSession) {
    if (session.local_account_id) {
      return localAccounts?.accounts.find(account => account.subjectId === session.local_account_id)?.username
        ?? t("Compte par certificat signé", "Signed-certificate account");
    }
    if (session.identity_type === "directory") {
      return localAccounts?.accounts.find(account => account.subjectId === session.directory_subject_id)?.username
        ?? t("Compte d’annuaire", "Directory account");
    }
    const matches = users.filter(user => user.certificateSha256.toLowerCase() === session.certificateThumbprint?.toLowerCase());
    return matches.length === 1 ? matches[0].displayName : t("Certificat client", "Client certificate");
  }
  async function disconnect(session: HubSession) {
    if (disabled || busy || !window.confirm(t(`Déconnecter la session de ${sessionIdentity(session)} ?`, `Disconnect the session for ${sessionIdentity(session)}?`))) return;
    const signature = JSON.stringify([organizationId, hubId, session.portId, session.generation, disconnectReason]);
    if (!attempt.current || attempt.current.signature !== signature) attempt.current = { signature, key: crypto.randomUUID() };
    setBusy(true); setSessionError(""); setNotice("");
    try {
      let acknowledged = false;
      try {
        const ack = await request(`${sessionPath}/disconnect`, token, { method: "POST", signal: AbortSignal.timeout(8000),
          body: JSON.stringify({ portId: session.portId, generation: session.generation, reason: disconnectReason, idempotencyKey: attempt.current.key }) });
        acknowledged = isObject(ack) && ack.available === true && ack.source === "engine" && (ack.result === "disconnected" || ack.result === "replayed");
      } catch (error) {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          if (currentScope.current === scope) setSessionError(message(error));
          return;
        }
      }
      if (currentScope.current !== scope) return;
      const refreshed = await loadSessions();
      if (currentScope.current !== scope) return;
      if (!refreshed) {
        setNotice(t("Impossible de confirmer l’état après la demande de déconnexion. Actualisez les sessions.",
          "Could not confirm the state after the disconnect request. Refresh the sessions."));
        return;
      }
      if (refreshed.sessions.some(item => item.portId === session.portId && item.generation === session.generation)) {
        setSessionError(t("La session ciblée est encore active. Vous pouvez réessayer la déconnexion.",
          "The selected session is still active. You can retry the disconnect."));
        return;
      }
      attempt.current = null;
      setNotice(acknowledged ? t("Le moteur confirme la déconnexion.", "The engine confirmed the disconnection.") :
        t("La session ciblée n’est plus active.", "The selected session is no longer active."));
    } finally { setBusy(false); }
  }
  return <section className="ham" aria-label={t("Accès au hub", "Hub access")}>
    {observedRevocation ? <p role="status">{revocationObservation!.savedLabel} {t("Le moteur confirme le retrait des droits de ce compte.",
      "The engine confirms this account's access was withdrawn.")}</p> : notice && <p role="status">{notice}</p>}
    {tab === "users" && <>
      <div className="ham-actions">
        <button type="button" className="primary" disabled={disabled || busy || editing}
          onClick={() => void createUser()}>{t("Créer un utilisateur", "Create user")}</button>
        <button type="button" className="secondary" disabled={busy || editing} onClick={() => { void loadDirectory(); void loadLocalAccounts(); }}>
          {t("Actualiser les utilisateurs", "Refresh users")}
        </button>
      </div>
      {localAccounts && <p role="status" className="ham-status">
        <strong className={`ham-state ham-state-${applicationState}`}>{
          applicationState === "applied" ? t("Appliqué", "Applied") :
          applicationState === "error" ? t("Erreur", "Error") :
          applicationState === "not_configured" ? t("Non configuré", "Not configured") :
          applicationState === "pending" ? t("En attente", "Pending") : t("Vérification…", "Checking…")
        }</strong>{" "}
        {applicationState === "applied" ? t("Le moteur confirme les droits locaux du hub.", "The engine confirms the hub’s local permissions.") :
          applicationState === "error" ? t("Le moteur n’a pas renvoyé ses droits. Actualisez pour réessayer.", "The engine did not return its permissions. Refresh to try again.") :
          applicationState === "not_configured" ? t("Aucun moteur n’est raccordé à cette organisation.", "No engine is linked to this organization.") :
          applicationState === "pending" ? t("L’application des droits locaux reste à confirmer.", "Application of the local permissions is unconfirmed.") : null}
        {applicationState === "applied" && observedAt && <> <time dateTime={observedAt.toISOString()}>{observedAt.toLocaleTimeString()}</time></>}
      </p>}
      {localError && <p role="alert">{localError}</p>}
      {directoryError && <p role="alert">{directoryError}</p>}
      {editError && !editing && <p role="alert">{editError}</p>}
      <div className="table-wrap"><table><thead><tr><th>{t("Utilisateur", "User")}</th><th>{t("Authentification", "Authentication")}</th>
        <th>{t("Groupes", "Groups")}</th><th>{t("État", "Status")}</th><th>{t("Actions", "Actions")}</th></tr></thead><tbody>
        {localAccounts?.accounts.map(account => <tr key={account.subjectId}>
          <td>{account.username}{account.fullName && <span className="ham-secondary-text">{account.fullName}</span>}</td>
          <td>{account.authenticationType === "radius" ? "RADIUS" : account.authenticationType === "signed_certificate"
            ? t("Certificat signé", "Signed certificate") : account.authenticationType === "certificate_password"
            ? t("Certificat et mot de passe", "Certificate and password") : t("Mot de passe local", "Local password")}</td>
          <td>{account.groupIds.map(id => localAccounts.groups.find(group => group.id === id)?.name ?? id).join(", ") || "—"}</td>
          <td>{account.enabled ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</td>
          <td className="ham-actions">
            {account.enabled && account.effective.some(entry => entry.allowed) && <button type="button" className="secondary"
              disabled={disabled || busy || editing || profileExport !== null}
              onClick={() => setProfileExport({ id: account.subjectId, name: account.fullName ?? account.username,
                modes: account.effective.filter(entry => entry.allowed).map(entry => entry.mode),
                usesClientCertificate: account.authenticationType === "certificate_password" || account.authenticationType === "signed_certificate" })}>{t("Exporter le profil", "Export profile")}</button>}
            <button type="button" className="secondary" disabled={disabled || busy || editing}
              onClick={() => { setEditError(""); setLocalEdit(account); }}>{t("Modifier", "Edit")}</button>
            {account.enabled && <button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => {
              if (!window.confirm(t(`Désactiver ${account.username} et retirer ses droits du moteur VPN ? Le service peut redémarrer et interrompre les sessions actives.`,
                `Disable ${account.username} and withdraw its VPN access? The service may restart and interrupt active sessions.`))) return;
              void saveLocalAccount({ ...accountInput(account), enabled: false }, true, account, true);
            }}>{t("Désactiver", "Disable")}</button>}
            <button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => {
              if (!window.confirm(t(`Supprimer ${account.username} et retirer ses droits du moteur VPN ? Le service peut redémarrer et interrompre les sessions actives.`,
                `Delete ${account.username} and withdraw its VPN access? The service may restart and interrupt active sessions.`))) return;
              void deleteLocalAccount(account);
            }}>{t("Supprimer", "Delete")}</button>
          </td>
        </tr>)}
        {users.map(user => <tr key={user.id}><td>{user.displayName}</td><td>{t("Certificat client", "Client certificate")}</td>
          <td>{user.groupIds.map(id => groups.find(group => group.id === id)?.name ?? id).join(", ") || "—"}</td>
          <td>{user.enabled ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</td>
          <td className="ham-actions">{user.enabled && <button type="button" className="secondary"
            disabled={disabled || busy || editing || profileExport !== null}
            onClick={() => setProfileExport({ id: user.id, name: user.displayName, modes: ["l2", "l3"], usesClientCertificate: true })}>{t("Exporter le profil", "Export profile")}</button>}
            <button type="button" className="secondary" disabled={disabled || busy || editing}
            onClick={() => openEditor("user", user)}>{t("Modifier", "Edit")}</button>
            <button type="button" className="secondary" disabled={disabled || busy || editing}
              onClick={() => void removeRow("user", user.id)}>{t("Supprimer", "Delete")}</button></td>
        </tr>)}
      </tbody></table></div>
      {localAccounts && directory && !localAccounts.accounts.length && !users.length && <p>{t("Aucun utilisateur dans ce hub.", "No users in this hub.")}</p>}
    </>}
    {tab === "groups" && <>
      <div className="ham-actions"><button type="button" className="secondary" onClick={() => void loadDirectory()}>{t("Actualiser l’annuaire", "Refresh directory")}</button>
        <button type="button" className="primary" disabled={disabled || busy || !directory || editing} onClick={() => openEditor("group")}>{t("Créer un groupe de certificat", "Create certificate group")}</button></div>
      {directoryError && <p role="alert">{directoryError}</p>}{editError && !editing && <p role="alert">{editError}</p>}
      <table><thead><tr><th>{t("Groupe", "Group")}</th><th>{t("État", "Status")}</th><th>{t("Actions", "Actions")}</th></tr></thead><tbody>
        {groups.map(group => <tr key={group.id}><td>{group.name}</td><td>{group.enabled ? t("Activé", "Enabled") : t("Désactivé", "Disabled")}</td>
          <td><button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => openEditor("group", group)}>{t("Modifier", "Edit")}</button>{" "}
            <button type="button" className="secondary" disabled={disabled || busy || editing} onClick={() => void removeRow("group", group.id)}>{t("Supprimer", "Delete")}</button></td></tr>)}
      </tbody></table>
      {directory && !groups.length && <p>{t("Aucun groupe de certificat dans ce hub.", "No certificate groups in this hub.")}</p>}
    </>}
    {tab === "groups" && <Suspense fallback={<p role="status">{t("Chargement des groupes de hub…", "Loading hub groups…")}</p>}><LocalHubAccounts organizationId={organizationId} hubId={hubId} token={token} disabled={disabled || busy || editor !== null || engineOpen} onEditingChange={setLocalEditing} onSaved={onUsersChanged} onReviewPolicy={onReviewPolicy} /></Suspense>}
    {tab === "sessions" && <>
      <div className="ham-actions"><button type="button" className="secondary" disabled={busy || sessionsLoading} onClick={() => void loadSessions()}>{t("Actualiser les sessions", "Refresh sessions")}</button></div>
      {sessionError && <p role="alert">{sessionError}</p>}
      {!sessions && !sessionError && <p role="status">{t("Lecture des sessions…", "Reading sessions…")}</p>}
      {sessions && sessionObservedAt && <section aria-label={t("Statistiques des sessions observées", "Observed session statistics")}>
        <dl className="ham-session-stats">
          <div><dt>{t("Sessions observées", "Observed sessions")}</dt><dd>{sessions.sessions.length}</dd></div>
          <div><dt>L2</dt><dd>{sessions.sessions.filter(session => session.layer === "L2").length}</dd></div>
          <div><dt>L3</dt><dd>{sessions.sessions.filter(session => session.layer === "L3").length}</dd></div>
          {sessions.sessions.some(session => !session.layer) && <div><dt>{t("Mode non indiqué", "Mode unspecified")}</dt><dd>{sessions.sessions.filter(session => !session.layer).length}</dd></div>}
        </dl>
        <p className="ham-secondary-text">{t("Observé le", "Observed at")} <time dateTime={sessionObservedAt.toISOString()}>{sessionObservedAt.toLocaleString(language === "fr" ? "fr-FR" : "en-GB")}</time></p>
      </section>}
      {sessions && (sessions.sessions.length === 0 ? <p>{t("Le moteur ne signale aucune session.", "The engine reports no sessions.")}</p> :
        <div className="table-wrap"><table><thead><tr><th>{t("Identité", "Identity")}</th><th>{t("Mode", "Mode")}</th><th>{t("État observé", "Observed state")}</th><th>{t("Actions", "Actions")}</th></tr></thead>
        <tbody>{sessions.sessions.map(session => <tr key={`${session.portId}:${session.generation}`}>
          <td>{sessionIdentity(session)}<details><summary>{t("Détails", "Details")}</summary><code>{session.directory_subject_id ?? session.certificateThumbprint}</code><br/><code>{session.portId} · {session.generation}</code></details></td>
          <td>{session.layer ?? "—"}</td><td>{session.state === "admitted" ? t("Admis par le moteur", "Admitted by engine") : t("Connecté", "Connected")}</td>
          <td><button type="button" className="secondary" disabled={disabled || busy} onClick={() => void disconnect(session)}>{t("Déconnecter", "Disconnect")}</button></td>
        </tr>)}</tbody></table></div>)}
      {sessions && <details><summary>{t("Détails de l’observation", "Observation details")}</summary><code>{sessions.revision}</code></details>}
    </>}
    {tab === "users" && <details><summary>{t("Outils avancés", "Advanced tools")}</summary><button type="button" className="secondary" disabled={disabled || busy || editing || localEditing}
      onClick={() => setEngineOpen(true)}>{t("Relier le moteur et l’annuaire", "Link engine and directory")}</button></details>}
    {profileExport && <HubProfileExport organizationId={organizationId} hubId={hubId} token={token} target={profileExport}
      disabled={disabled} onClose={() => setProfileExport(null)}/>}
    {editing && <div className="ham-overlay"><div role="dialog" aria-modal="true" aria-labelledby="ham-editor-title" className="ham-dialog">
      <h3 id="ham-editor-title">{localEdit || editor?.originalId ? t("Modifier", "Edit") : t("Créer", "Create")}{" "}
        {editor?.kind === "group" ? t("un groupe de certificat", "a certificate group") : t("un utilisateur", "a user")}</h3>
      {authType && <label>{t("Type d’authentification", "Authentication type")}<select value={authType} disabled={busy || disabled}
        onChange={event => changeAuthType(event.target.value as AuthType)}>
        <option value="password">{t("Mot de passe local", "Local password")}</option>
        <option value="certificate">{t("Certificat individuel", "Individual certificate")}</option>
        {onCreateAdAttachment && <option value="ad">Active Directory</option>}
        <option value="radius" disabled={!radiusConfigured}>{radiusConfigured ? "RADIUS" :
          t("RADIUS — fournisseur à configurer", "RADIUS — provider setup required")}</option>
        <option value="signed_certificate" disabled={!certificateAuthority}>{certificateAuthority ? t("Certificat signé", "Signed certificate") :
          t("Certificat signé — autorité à configurer", "Signed certificate — configure an authority")}</option>
        <option value="certificate_password">{t("Certificat et mot de passe", "Certificate and password")}</option>
      </select></label>}
      {(authType === "password" || authType === "radius" || authType === "certificate_password" || authType === "signed_certificate" || localEdit) && (localAccounts ?
        <HubAccountEditor key={authType ?? localEdit?.subjectId} account={localEdit} groups={localAccounts.groups} disabled={disabled || busy}
          authentication={localEdit?.authenticationType ?? (authType === "radius" || authType === "certificate_password" ||
            authType === "signed_certificate" ? authType : "password")}
          authority={certificateAuthority}
          onReadCertificate={readAccountCertificate}
          defaultGroupId={defaultGroup} automaticActivation={passwordNetwork?.canApplyNewAccounts === true}
          defaultEthernetVlan={defaultEthernetVlan} onSave={saveLocalAccount}/> :
        <p role="status">{t("Les comptes locaux doivent être chargés avant l’enregistrement.", "Local accounts must be loaded before saving.")}</p>)}
      {authType === "ad" && <><p>{t("Choisis un utilisateur et son groupe de sécurité dans l’annuaire Active Directory.", "Choose a user and security group from Active Directory.")}</p>
        <button type="button" className="primary" disabled={disabled || busy} onClick={() => { closeEditor(); onCreateAdAttachment?.(); }}>{t("Choisir dans Active Directory", "Choose from Active Directory")}</button></>}
      {editor && <form onSubmit={event => void submitEditor(event)}><fieldset disabled={disabled || busy || !directory}>
        {editor.kind === "user" ? <>
          <label>{t("Nom affiché", "Display name")}<input required maxLength={256} value={editor.value.displayName}
            onChange={event => setEditor({ ...editor, value: { ...editor.value, displayName: event.target.value } })}/></label>
          <label>{t("Certificat public de l’utilisateur (DER)", "User’s public certificate (DER)")}
            <input type="file" accept=".cer,.der,application/pkix-cert" onChange={event => void importCertificate(event.target.files?.[0])}/></label>
          {editor.value.certificateSha256 && <p role="status">{t("Certificat associé.", "Certificate associated.")}</p>}
          {groups.length > 0 && <fieldset><legend>{t("Groupes de certificat", "Certificate groups")}</legend>
            {groups.map(group => <label key={group.id}><input type="checkbox" checked={editor.value.groupIds.includes(group.id)}
              onChange={event => setEditor({ ...editor, value: { ...editor.value, groupIds: event.target.checked ?
                [...editor.value.groupIds, group.id] : editor.value.groupIds.filter(id => id !== group.id) } })}/>{group.name}</label>)}
          </fieldset>}
        </> : <label>{t("Nom du groupe", "Group name")}<input required maxLength={256} value={editor.value.name}
          onChange={event => setEditor({ ...editor, value: { ...editor.value, name: event.target.value } })}/></label>}
        <label><input type="checkbox" checked={editor.value.enabled}
          onChange={event => setEditor({ ...editor, value: { ...editor.value, enabled: event.target.checked } } as Editor)}/>{t("Activé", "Enabled")}</label>
        <button className="primary" type="submit" disabled={editor.kind === "user" && !editor.value.certificateSha256}>{t("Enregistrer", "Save")}</button>
      </fieldset></form>}
      {editError && <p role="alert">{editError}</p>}
      {!localAccounts && (authType === "password" || !!localEdit) && <button type="button" className="secondary" disabled={busy}
        onClick={() => void loadLocalAccounts()}>{t("Recharger les comptes locaux", "Reload local accounts")}</button>}
      <button type="button" className="secondary" disabled={busy} onClick={closeEditor}>{t("Annuler", "Cancel")}</button>
    </div></div>}
    {engineOpen && <EngineConnectionWizard organizationId={organizationId} token={token} disabled={disabled} onClose={refresh => { setEngineOpen(false); if (refresh) void loadSessions(); }} />}
  </section>;
}
