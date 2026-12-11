import { useCallback, useEffect, useState, type FormEvent } from "react";
import { auditHeaders } from "./auditReason";
import { certificateFingerprint } from "./authorityPolicy";
import { isObject, localHubAccountsPath, readLocalHubAccounts, type LocalAccount, type LocalHubScope } from "./localHubAccountApi";
import { attachmentPath, readAttachmentApplication, readAttachmentSnapshot, sameAttachments, sameSavedAttachments, validAttachmentDraft,
  type ManagedAttachment, type AttachmentSnapshot, type ManagedAttachmentApplication } from "./managedAttachments";
import { localRightsPreview } from "./LocalRightsPublicationReview";
import { requestLocalRightsApplication, readTransitionRecovery } from "./policyTransition";
import { useLanguage } from "./i18n";
import AdAttachmentSelector from "./AdAttachmentSelector";
import DirectoryGroupMemberPicker from "./DirectoryGroupMemberPicker";
import HubProfileExport, { type ProfileExportTarget } from "./HubProfileExport";

type Identity = { id: string; displayName: string; certificateSha256: string; certificateDerBase64?: string; enabled: boolean };
const blank = (): ManagedAttachment => ({ kind: "local", identityId: "", vlanId: 0, sourceMac: "", allowedModes: [], joinedEthernet: false });
const groupAttachment = (): ManagedAttachment => ({ ...blank(), kind: "ad_group", allowedModes: ["l2"], joinedEthernet: true });

export default function ManagedAttachmentsPanel({ organizationId, hubId, token, disabled, onEditingChange, onReviewPolicy,
  startAdAttachment, onAdAttachmentOpened }: {
  organizationId: string; hubId: string; token: string; disabled: boolean; onEditingChange: (editing: boolean) => void; onReviewPolicy?: (scope: LocalHubScope) => void;
  startAdAttachment?: boolean; onAdAttachmentOpened?: () => void;
}) {
  const { t } = useLanguage();
  const [rowGeneration, setRowGeneration] = useState(0);
  const [snapshot, setSnapshot] = useState<AttachmentSnapshot | null>(null);
  const [draft, setDraft] = useState<ManagedAttachment[]>([]);
  const [accounts, setAccounts] = useState<LocalAccount[] | null>(null);
  const [identities, setIdentities] = useState<Identity[] | null>(null);
  const [busy, setBusy] = useState(false), [dirty, setDirty] = useState(false), [uncertain, setUncertain] = useState(false);
  const [error, setError] = useState(""), [notice, setNotice] = useState("");
  const [observedApplication, setObservedApplication] = useState<(ManagedAttachmentApplication & { revision: string }) | null>(null);
  const [profileExport, setProfileExport] = useState<ProfileExportTarget | null>(null);
  const [groupProfile, setGroupProfile] = useState<{ sid: string; name: string; revision: string } | null>(null);
  const [observation, setObservation] = useState(0);
  const path = attachmentPath(organizationId, hubId);
  useEffect(() => { onEditingChange(dirty || busy || uncertain || profileExport !== null || groupProfile !== null); return () => onEditingChange(false); },
    [dirty, busy, uncertain, profileExport, groupProfile, onEditingChange]);
  useEffect(() => {
    if (!startAdAttachment || !snapshot || disabled || busy || uncertain) return;
    setDraft(current => [...current, { ...blank(), kind: "ad" }]);
    setDirty(true);
    onAdAttachmentOpened?.();
  }, [startAdAttachment, snapshot, disabled, busy, uncertain, onAdAttachmentOpened]);
  const read = useCallback(async (signal?: AbortSignal) => {
    const response = await fetch(path, { credentials: "same-origin", cache: "no-store", signal, headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return readAttachmentSnapshot(await response.json());
  }, [path, token]);
  useEffect(() => {
    const controller = new AbortController();
    setSnapshot(null); setDraft([]); setDirty(false); setUncertain(false); setError(""); setNotice("");
    void read(controller.signal).then(value => { if (!controller.signal.aborted) { setSnapshot(value); setDraft(value.attachments); } }).catch(() => { if (!controller.signal.aborted) setError(t("Liaisons indisponibles ou contrat non reconnu. Aucun enregistrement possible.", "Attachments unavailable or contract unrecognized. Saving is unavailable.")); });
    void readLocalHubAccounts(localHubAccountsPath(organizationId, hubId), token, controller.signal).then(value => { if (!controller.signal.aborted) setAccounts(value.accounts); }).catch(() => { if (!controller.signal.aborted) setAccounts(null); });
    void fetch("/api/v1/identities", { credentials: "same-origin", cache: "no-store", signal: controller.signal, headers: token ? { Authorization: `Bearer ${token}` } : {} }).then(async response => {
      if (!response.ok) throw new Error(); const data: unknown = await response.json();
      if (!isObject(data) || !Array.isArray(data.users) || !data.users.every((row: unknown) => isObject(row) && typeof row.id === "string" && typeof row.organizationId === "string" && typeof row.hubId === "string" && typeof row.displayName === "string" && typeof row.certificateSha256 === "string" && /^[a-fA-F0-9]{64}$/.test(row.certificateSha256) && typeof row.enabled === "boolean")) throw new Error();
      return data.users.filter((row: Record<string, unknown>) => row.organizationId === organizationId && row.hubId === hubId) as Identity[];
    }).then(value => { if (!controller.signal.aborted) setIdentities(value); }).catch(() => { if (!controller.signal.aborted) setIdentities(null); });
    return () => controller.abort();
  }, [read, organizationId, hubId, token, t]);
  const savedRevision = snapshot?.revision;
  const application = observedApplication?.revision === savedRevision ? observedApplication : null;
  useEffect(() => {
    setObservedApplication(null);
    const revision = savedRevision;
    if (!revision) return;
    const controller = new AbortController();
    let reading = false;
    const observe = async () => {
      if (reading || document.hidden) return;
      reading = true;
      try {
        const response = await fetch(`${path}/application`, { credentials: "same-origin", cache: "no-store",
          headers: token ? { Authorization: `Bearer ${token}` } : {}, signal: AbortSignal.any([controller.signal, AbortSignal.timeout(8000)]) });
        if (!response.ok) throw new Error();
        const value = readAttachmentApplication(await response.json(), organizationId, hubId, revision);
        if (!controller.signal.aborted) setObservedApplication({ ...value, revision });
      } catch { if (!controller.signal.aborted) setObservedApplication({ state: "error", reason: "observation_unavailable", revision }); }
      finally { reading = false; }
    };
    void observe();
    const timer = window.setInterval(() => void observe(), 15_000);
    return () => { controller.abort(); window.clearInterval(timer); };
  }, [savedRevision, path, organizationId, hubId, token, observation]);
  function update(index: number, changes: Partial<ManagedAttachment>) { setDraft(rows => rows.map((row, i) => i === index ? { ...row, ...changes } : row)); setDirty(true); setNotice(""); }
  async function setCertificate(index: number, file: File | undefined) {
    if (!file) { update(index, { certificateDerBase64: null }); return; }
    if (file.size < 1 || file.size > 8192) { update(index, { certificateDerBase64: null }); setError(t("Le certificat public doit contenir entre 1 et 8192 octets.", "The public certificate must contain 1–8192 bytes.")); return; }
    setBusy(true);
    try { const bytes = new Uint8Array(await file.arrayBuffer()); update(index, { certificateDerBase64: btoa(Array.from(bytes, b => String.fromCharCode(b)).join("")) }); setError(""); }
    catch { update(index, { certificateDerBase64: null }); setError(t("Lecture du certificat impossible.", "Unable to read the certificate.")); }
    finally { setBusy(false); }
  }
  async function reload() {
    if (busy || dirty && !window.confirm(t("Abandonner les modifications non enregistrées ?", "Discard unsaved changes?"))) return;
    setBusy(true); setError(""); try { const value = await read(); setSnapshot(value); setDraft(value.attachments); setRowGeneration(v => v + 1); setDirty(false); setUncertain(false); setNotice(""); setObservation(v => v + 1); }
    catch { setError(t("Relecture impossible ; la saisie est conservée.", "Unable to reload; your input is preserved.")); } finally { setBusy(false); }
  }
  const reason = t("Modification des liaisons VPN du hub", "Change VPN attachments for the hub");
  async function apply(revision: string) {
    try {
      const [accounts, recovery] = await Promise.all([
        readLocalHubAccounts(localHubAccountsPath(organizationId, hubId), token), readTransitionRecovery(token),
      ]);
      if (recovery.manualReviewRequired) throw new Error("recovery_required");
      async function post(route: string, body: unknown) {
        const response = await fetch(`/api/v1/policy-authoring/${route}`, { method: "POST", credentials: "same-origin", cache: "no-store",
          headers: { "Content-Type": "application/json", ...auditHeaders(reason), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          body: JSON.stringify(body) });
        const result: unknown = await response.json();
        if (!response.ok) throw new Error(isObject(result) && typeof result.error === "string" ? result.error : "application_unavailable");
        return result;
      }
      const prepared = await post("local-rights/prepare-current", { organizationId, hubId, accountRevision: accounts.revision, managedAttachmentRevision: revision });
      if (!isObject(prepared) || prepared.managedAttachmentRevision !== revision || typeof prepared.baseRevision !== "number")
        throw new Error("managed_attachments_changed");
      const preview = localRightsPreview(prepared, hubId, accounts.revision, prepared.baseRevision);
      if (preview.bridgeChanged || preview.renewalReviewedHubs || preview.managedChanges?.ipAclChanged !== false || preview.changes.length ||
          preview.blockers.length || preview.addedBindings.length || preview.addedRules.length || preview.removedRules.length)
        throw new Error("managed_application_contains_other_changes");
      const target = preview.review;
      if (!target) return;
      if (!target.authorityId || !target.trustSha256) throw new Error("application_unavailable");
      const physical = preview.physicalBridgeVlans ?? [];
      const warning = physical.length ? t(
        `Autoriser les liaisons enregistrées à rejoindre les réseaux physiques reliés aux VLAN ${physical.join(", ")} ?`,
        `Allow the saved attachments to join the physical networks bridged to VLANs ${physical.join(", ")}?`) :
        t("Appliquer les liaisons enregistrées de ce hub ?", "Apply the saved attachments for this hub?");
      if (!window.confirm(`${warning} ${t("Le service VPN peut redémarrer et interrompre les sessions actives.",
        "The VPN service may restart and interrupt active sessions.")}`)) return;
      await requestLocalRightsApplication(target.confirmationSha256, target.policySha256, post, physical.length > 0);
      setNotice(t("Demande d’application transmise. L’état est vérifié auprès du moteur.", "Application requested. Checking the state with the engine."));
    } catch (failure) {
      const code = failure instanceof Error ? failure.message : "application_unavailable";
      setNotice(code === "managed_application_contains_other_changes" ? t("Les liaisons sont enregistrées. D’autres changements sont en attente dans ce hub. Consultez la revue des accès.",
        "Attachments are saved. Other changes are pending in this hub. Check the hub access review.") : code === "managed_attachments_changed" ?
        t("Les liaisons ont changé depuis l’enregistrement. Rechargez leur dernière version pour l’appliquer.", "Attachments have changed since the save. Reload their latest version to apply it.") :
        code === "managed_bridge_observation_unavailable" ? t("Les liaisons sont enregistrées. Vérifiez le pont dans Réseau et VLAN avant de réessayer.",
          "Attachments are saved. Check the bridge under Network and VLAN before retrying.") :
        t("Les liaisons sont enregistrées. Leur application au moteur reste à confirmer.", "Attachments are saved. Engine application is still unconfirmed."));
    } finally { setObservation(value => value + 1); }
  }
  async function save(refreshGroups = false, reconfirmBridgeGroup?: string) {
    if (!snapshot || disabled || busy || uncertain || !dirty && !refreshGroups && !reconfirmBridgeGroup) return;
    if (!draft.every(validAttachmentDraft) || new Set(draft.map(row => `${row.kind}:${row.identityId}`)).size !== draft.length) { setError(t("Vérifiez les identités, le VLAN et les modes autorisés. Une adresse MAC saisie doit être unicast et une IPv4 de routage doit être valide.", "Check the identities, VLAN and allowed modes. An entered MAC address must be unicast, and a routing IPv4 address must be valid.")); return; }
    const consent = draft.some(row => row.kind === "ad_group" && row.automaticMembership && !snapshot.attachments.some(old =>
      old.kind === "ad_group" && old.identityId === row.identityId && old.automaticMembership && old.vlanId === row.vlanId &&
      old.joinedEthernet === row.joinedEthernet));
    const bridgeGroups = draft.filter(row => row.kind === "ad_group" && row.automaticBridgeMembership &&
      (row.identityId === reconfirmBridgeGroup || !snapshot.attachments.some(old => old.kind === "ad_group" &&
        old.identityId === row.identityId && old.automaticBridgeMembership && old.vlanId === row.vlanId))).map(row => row.identityId);
    if (bridgeGroups.length) {
      if (!window.confirm(t("Autoriser l’ajout automatique de membres sur les réseaux physiques actuellement reliés aux VLAN de ces groupes ? Le service pourra redémarrer et interrompre les sessions actives.",
        "Allow automatic member additions to the physical networks currently bridged to these groups’ VLANs? The service may restart and interrupt active sessions."))) return;
    } else if (consent && !window.confirm(t("Autoriser la mise à jour automatique des accès de ces groupes AD dans les VLAN indiqués ? Le service pourra redémarrer et interrompre les sessions actives.",
      "Allow automatic access updates for these AD groups on the selected VLANs? The service may restart and interrupt active sessions."))) return;
    setBusy(true); setError(""); setNotice("");
    try {
      for (const row of draft) {
        if (row.kind === "local" && !accounts?.some(a => a.subjectId === row.identityId && a.enabled)) throw new Error("local_identity_unavailable");
        if (row.kind === "certificate") {
          const identity = identities?.find(a => a.id === row.identityId && a.enabled);
          if (!identity || !row.certificateDerBase64 || (await certificateFingerprint(row.certificateDerBase64)) !== identity.certificateSha256.toLowerCase()) throw new Error("certificate_mismatch");
        }
      }
      const response = await fetch(path, { method: "PUT", credentials: "same-origin", cache: "no-store", headers: { "Content-Type": "application/json", ...auditHeaders(reason), ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify({ expectedRevision: snapshot.revision, attachments: draft, ...(consent ? { confirmAutomaticMembership: true } : {}),
        ...(bridgeGroups.length ? { confirmAutomaticBridgeGroups: bridgeGroups } : {}) }) });
      if (!response.ok) {
        const refused: unknown = await response.json().catch(() => null);
        const code = isObject(refused) && typeof refused.error === "string" ? refused.error : "";
        if (code === "managed_directory_unavailable" || code === "managed_security_group_unavailable" ||
            code === "managed_group_member_limit" || code === "managed_group_members_overlap" || code === "managed_group_refresh_pending" ||
            code === "managed_group_refresh_unavailable" || code === "managed_bridge_observation_unavailable") throw new Error(code);
        if (response.status === 409 || response.status === 412 || response.status >= 500) setUncertain(true);
        throw new Error(response.status === 409 || response.status === 412 ? "revision_changed" : "save_refused");
      }
      setUncertain(true);
      const saved = readAttachmentSnapshot(await response.json());
      const value = await read(); if (value.revision !== saved.revision || !sameSavedAttachments(draft, saved.attachments, snapshot.attachments) ||
        !sameAttachments(saved.attachments, value.attachments)) throw new Error("readback_mismatch");
      setSnapshot(value); setDraft(value.attachments); setDirty(false); setUncertain(false);
      setNotice(t("Les liaisons sont enregistrées.", "Attachments are saved."));
      await apply(value.revision);
    } catch (e) {
      const code = e instanceof Error ? e.message : "error";
      const groupError = code === "managed_directory_unavailable" || code === "managed_security_group_unavailable"
        ? t("L’annuaire n’a pas confirmé le groupe et ses membres. Vérifiez le groupe ainsi que la connexion Active Directory.",
          "The directory could not confirm the group and its members. Check the group and Active Directory connection.")
        : code === "managed_group_member_limit" ? t("Ce groupe dépasse la capacité de cette configuration. La limite est de 128 liaisons effectives par hub.",
          "This group exceeds the capacity of this configuration. The limit is 128 effective attachments per hub.")
        : code === "managed_group_members_overlap" ? t("Au moins un compte est présent dans plusieurs liaisons. Vérifiez les groupes et les liaisons individuelles.",
          "At least one account appears in multiple attachments. Check the groups and individual attachments.")
        : code === "managed_group_refresh_pending" ? t("La synchronisation du groupe est en cours. Rechargez les liaisons avant de les modifier.",
          "Group synchronization is in progress. Reload the attachments before editing them.")
        : code === "managed_group_refresh_unavailable" ? t("La synchronisation exige un moteur actif en garde locale et le compte propriétaire de sa politique.",
          "Synchronization requires a running locally managed engine and the policy owner’s account.")
        : code === "managed_bridge_observation_unavailable" ? t("Le pont actuel n’a pas pu être confirmé. Vérifiez le raccordement dans Réseau et VLAN.",
          "The current bridge could not be confirmed. Check the connection under Network and VLAN.") : null;
      if (groupError) { setError(groupError); return; }
      if (!["local_identity_unavailable", "certificate_mismatch", "save_refused", "revision_changed"].includes(code)) setUncertain(true);
      setError(code === "local_identity_unavailable" ? t("Compte local indisponible ou désactivé.", "Local account unavailable or disabled.") : code === "certificate_mismatch" ? t("Le certificat public ne correspond pas à l’identité choisie, ou celle-ci est indisponible.", "The public certificate does not match the selected identity, or the identity is unavailable.") : code === "revision_changed" ? t("Les liaisons ont changé. Rechargez avant de recommencer.", "Attachments changed. Reload before retrying.") : t("Enregistrement refusé ou résultat inconnu. Vérifiez et rechargez les liaisons avant de reprendre.", "Save refused or outcome unknown. Check and reload the attachments before continuing."));
    } finally { setBusy(false); }
  }
  const states = {
    applied: t("Appliqué", "Applied"), pending: t("En attente", "Pending"),
    not_configured: t("Non configuré", "Not configured"), error: t("Erreur", "Error"),
  };
  async function review() {
    if (!onReviewPolicy || disabled || busy || dirty || uncertain) return;
    setBusy(true); setError(""); try { const value = await readLocalHubAccounts(localHubAccountsPath(organizationId, hubId), token); onReviewPolicy({ organizationId, hubId, revision: value.revision }); }
    catch { setError(t("Comptes locaux indisponibles : la revue existante ne peut pas être ouverte.", "Local accounts unavailable: the existing review cannot be opened.")); } finally { setBusy(false); }
  }
  return <section className="panel ham" aria-label={t("Liaisons VPN par utilisateur", "VPN user attachments")}>
    <h3>{t("Liaisons VPN par utilisateur", "VPN user attachments")}</h3>
    {application && <p role="status">{t("Application au moteur", "Engine application")} · <strong>{states[application.state]}</strong></p>}
    {application?.reason === "directory_group_refresh_in_progress" && <p role="status">{t("Synchronisation des groupes AD en cours.", "Active Directory group synchronization in progress.")}</p>}
    {application?.reason === "managed_bridge_not_open" && <p role="status">{t("Le moteur ne confirme pas encore l’ouverture du pont physique.", "The engine has yet to confirm that the physical bridge is open.")}</p>}
    {application?.automaticBridgeAuthorizationRequired && <p role="status">{t("Un pont a changé. Confirmez le pont courant pour reprendre les ajouts automatiques.", "A bridge changed. Confirm the current bridge to resume automatic additions.")}</p>}
    <p>{t("Le raccordement au segment Ethernet permet les échanges avec ses membres selon la commutation et les ACL du hub. L’accès à un réseau physique déjà relié demande une confirmation.",
      "Joining an Ethernet segment allows traffic through the hub’s switching and ACLs. Access to an existing bridged physical network requires confirmation.")}</p>
    {error && <p role="alert">{error}</p>}{notice && <p role="status">{notice}</p>}
    {!snapshot && !error && <p role="status">{t("Chargement des liaisons…", "Loading attachments…")}</p>}
    <button type="button" disabled={busy} onClick={() => void reload()}>{t("Recharger les liaisons", "Reload attachments")}</button>
    {snapshot && savedRevision !== "0" && application?.state !== "applied" && <button type="button" disabled={disabled || busy || dirty || uncertain}
      onClick={() => { setBusy(true); setError(""); void apply(snapshot.revision).finally(() => setBusy(false)); }}>
      {t("Appliquer les liaisons enregistrées", "Apply saved attachments")}</button>}
    {snapshot && <form onSubmit={(event: FormEvent) => { event.preventDefault(); void save(); }}><fieldset disabled={disabled || busy || uncertain}>
      {draft.map((row, index) => <fieldset key={`${rowGeneration}:${index}`}><legend>{t("Liaison", "Attachment")} {index + 1}</legend>
        <label>{t("Type d’identité", "Identity type")}<select value={row.kind} onChange={e => update(index, e.target.value === "ad_group" ? groupAttachment() :
          { ...blank(), kind: e.target.value as ManagedAttachment["kind"] })}><option value="local">{t("Compte local", "Local account")}</option><option value="ad">{t("Utilisateur Active Directory", "Active Directory user")}</option><option value="ad_group">{t("Groupe Active Directory", "Active Directory group")}</option><option value="certificate">{t("Certificat", "Certificate")}</option></select></label>
        {row.kind === "local" ? <label>{t("Compte local", "Local account")}<select value={row.identityId} onChange={e => update(index, { identityId: e.target.value })}><option value="">{accounts ? t("Choisir…", "Choose…") : t("Comptes indisponibles", "Accounts unavailable")}</option>{accounts?.filter(a => a.enabled).map(a => <option key={a.subjectId} value={a.subjectId}>{a.username}</option>)}{row.identityId && !accounts?.some(a => a.enabled && a.subjectId === row.identityId) && <option value={row.identityId}>{t("Compte enregistré indisponible", "Saved account unavailable")}</option>}</select></label> : row.kind === "ad" ? <AdAttachmentSelector organizationId={organizationId} token={token} userSid={row.identityId} groupSid={row.groupSid ?? ""} onUserChange={identityId => update(index, { identityId })} onGroupChange={groupSid => update(index, { groupSid: groupSid || null })}/> : row.kind === "ad_group" ? <AdAttachmentSelector organizationId={organizationId} token={token} groupOnly groupSid={row.identityId} savedGroupName={row.groupDisplayName ?? undefined} onGroupChange={identityId => update(index, { identityId, groupDisplayName: null })}/> : <><label>{t("Identité certifiée", "Certificate identity")}<select value={row.identityId} onChange={e => { const identityId = e.target.value; update(index, { identityId, certificateDerBase64: identities?.find(a => a.id === identityId)?.certificateDerBase64 ?? null }); }}><option value="">{identities ? t("Choisir…", "Choose…") : t("Identités indisponibles", "Identities unavailable")}</option>{identities?.filter(a => a.enabled).map(a => <option key={a.id} value={a.id}>{a.displayName}</option>)}{row.identityId && !identities?.some(a => a.enabled && a.id === row.identityId) && <option value={row.identityId}>{t("Identité enregistrée indisponible", "Saved identity unavailable")}</option>}</select></label>{!identities?.find(a => a.id === row.identityId)?.certificateDerBase64 && <label>{t("Certificat public DER", "Public DER certificate")}<input type="file" accept=".cer,.der,application/pkix-cert" onChange={e => void setCertificate(index, e.target.files?.[0])}/></label>}{row.certificateDerBase64 && <p>{t("Certificat public présent ; sa correspondance sera vérifiée à l’enregistrement.", "Public certificate present; its match will be checked on save.")}</p>}</>}
        <label>VLAN<input type="number" min="1" max="4094" value={row.vlanId || ""} onChange={e => update(index, { vlanId: Number(e.target.value) })}/></label>
        {row.kind === "ad_group" ? <p>{t("Mode Ethernet L2", "L2 Ethernet mode")}{snapshot.groupMemberCounts?.[row.identityId] !== undefined &&
          <> · {t("Membres enregistrés", "Saved members")} {snapshot.groupMemberCounts[row.identityId]}</>}</p> : <>
        <details><summary>{t("Adresse MAC avancée", "Advanced MAC address")}</summary>
          <label>{t("Adresse MAC source", "Source MAC address")}<input value={row.sourceMac} onChange={e => update(index, { sourceMac: e.target.value.trim() })}/></label>
          <small>{t("Si le champ est vide, le serveur conserve l’adresse de la liaison existante ou en attribue une à une nouvelle liaison.",
            "An empty field keeps the existing attachment’s address or assigns one to a new attachment.")}</small>
        </details>
        {(["l2", "l3"] as const).map(mode => <label key={mode}><input type="checkbox" checked={row.allowedModes.includes(mode)} onChange={e => {
          const allowedModes = e.target.checked ? [...row.allowedModes, mode] : row.allowedModes.filter(m => m !== mode);
          update(index, { allowedModes, ...(mode === "l3" && !e.target.checked ? { neighborAddress: null } : {}),
            ...(allowedModes.length === 1 && allowedModes[0] === "l2" ? {} : { maxUnicastFramesPerSecond: null }) });
        }}/> {t("Autoriser", "Allow")} {mode.toUpperCase()}</label>)}
        {row.allowedModes.includes("l3") && <label>{t("IPv4 voisine", "Neighbor IPv4")}<input value={row.neighborAddress ?? ""} onChange={e => update(index, { neighborAddress: e.target.value })}/></label>}
        {(row.kind === "local" || row.kind === "ad") && row.allowedModes.length === 1 && row.allowedModes[0] === "l2" &&
          <label>{t("Quota unicast vers le pont (trames/s)", "Unicast quota to the bridge (frames/s)")}
            <input type="number" min={1} max={65536} step={1} value={row.maxUnicastFramesPerSecond ?? ""}
              placeholder={t("Quota ordinaire", "Ordinary quota")}
              onChange={e => update(index, { maxUnicastFramesPerSecond: e.target.value === "" ? null : Number(e.target.value) })}/>
          </label>}
        </>}
        <label><input type="checkbox" checked={row.joinedEthernet === true} onChange={e => update(index, { joinedEthernet: e.target.checked,
          ...(e.target.checked ? {} : { automaticBridgeMembership: false }) })}/>{t(" Raccorder au segment Ethernet du VLAN", " Join the VLAN Ethernet segment")}</label>
        {row.kind === "ad_group" && <label><input type="checkbox" checked={row.automaticMembership === true}
          onChange={event => update(index, { automaticMembership: event.target.checked, ...(event.target.checked ? {} : { automaticBridgeMembership: false }) })}/>{t("Synchroniser automatiquement les membres", "Automatically synchronize members")}</label>}
        {row.kind === "ad_group" && row.automaticMembership && row.joinedEthernet && <label><input type="checkbox"
          checked={row.automaticBridgeMembership === true} onChange={event => update(index, { automaticBridgeMembership: event.target.checked })}/>
          {t("Inclure le réseau physique du pont courant", "Include the current bridge’s physical network")}</label>}
        {row.kind === "ad_group" && !dirty && row.automaticBridgeMembership && <button type="button" onClick={() => void save(false, row.identityId)}>
          {t("Confirmer le pont courant", "Confirm the current bridge")}</button>}
        {row.kind === "ad" && !dirty && application?.state === "applied" && (row.joinedEthernet || row.allowedModes.includes("l3")) &&
          <button type="button" onClick={() => setProfileExport({ id: row.identityId, name: "Active Directory", directoryAccount: true,
            modes: row.allowedModes.filter(mode => mode === "l3" || row.joinedEthernet), usesClientCertificate: false, sourceMac: row.sourceMac })}>
            {t("Exporter le profil Active Directory", "Export Active Directory profile")}</button>}
        {row.kind === "ad_group" && row.joinedEthernet && !dirty && application?.state === "applied" && !!snapshot.groupMemberCounts?.[row.identityId] &&
          <button type="button" onClick={() => setGroupProfile({ sid: row.identityId, revision: snapshot.revision,
            name: row.groupDisplayName ?? t("Groupe Active Directory", "Active Directory group") })}>
            {t("Exporter le profil d’un membre", "Export a member profile")}</button>}
        <button type="button" onClick={() => { setDraft(rows => rows.filter((_, i) => i !== index)); setRowGeneration(v => v + 1); setDirty(true); }}>{t("Retirer la liaison", "Remove attachment")}</button>
      </fieldset>)}
      <button type="button" onClick={() => { setDraft(rows => [...rows, blank()]); setDirty(true); }}>{t("Ajouter une liaison", "Add attachment")}</button>{" "}
      <button type="button" onClick={() => { setDraft(rows => [...rows, groupAttachment()]); setDirty(true); }}>{t("Autoriser un groupe Active Directory", "Authorize an Active Directory group")}</button>{" "}
      {snapshot.attachments.some(row => row.kind === "ad_group") && <button type="button" disabled={dirty} onClick={() => void save(true)}>
        {t("Actualiser les membres AD", "Refresh AD members")}</button>}{" "}
      <button type="submit" className="primary" disabled={!dirty}>{t("Enregistrer les liaisons", "Save attachments")}</button>
    </fieldset></form>}
    {groupProfile && <DirectoryGroupMemberPicker organizationId={organizationId} hubId={hubId} groupSid={groupProfile.sid}
      groupName={groupProfile.name} revision={groupProfile.revision} token={token}
      disabled={disabled || busy || application?.state !== "applied" || savedRevision !== groupProfile.revision}
      onClose={() => setGroupProfile(null)} onSelect={member => {
        setProfileExport({ id: member.subjectId, name: member.displayName, modes: ["l2"], usesClientCertificate: false,
          directoryAccount: true, directoryGroup: { sid: groupProfile.sid, revision: groupProfile.revision }, sourceMac: member.sourceMac });
        setGroupProfile(null);
      }}/>}
    {profileExport && <HubProfileExport organizationId={organizationId} hubId={hubId} token={token} target={profileExport}
      disabled={disabled || busy} onClose={() => setProfileExport(null)}/>}
    {onReviewPolicy && <><p>{t("La revue présente les droits locaux, les liaisons et les changements VLAN et ACL IP avant toute confirmation.", "The review presents local rights, attachments, VLAN and IP ACL changes before confirmation.")}</p><button type="button" disabled={!snapshot || disabled || busy || dirty || uncertain} onClick={() => void review()}>{t("Ouvrir la revue des accès du hub", "Open hub access review")}</button></>}
  </section>;
}
