import { useEffect, useRef, useState, type FormEvent } from "react";
import { ManagedConfigurationEditor } from "./ManagedConfigurationEditor";
import { assertAdapterImportContext, parseAdapterRequest, prepareAdapterDraft } from "./adapterRequest";
import { currentManagedObservation, managedRevisionStatus } from "./managedObservation";

type Scope = { organizationId: string; machineId: string; enrollmentId: string };
type Adapter = { id: string; name: string; kind: "l2" | "l3"; generation: number; mac_hex?: string | null; macHex?: string | null };
type Profile = { id: string; name: string; adapterId: string; accessProfileId: string; defaultTrafficMode?: string };
type Policy = { scope: Scope; revision: number; adapters: Adapter[]; profiles: Profile[]; alwaysOnProfileId: string | null };
type Device = { clientId: string; enrollmentId: string; state: "enrolled" | "revoked" | "expired" | "pending"; online: boolean };
type Target = { adapterId: string; adapterGeneration: number; profileId: string };
type Session = { id: string; target: Target; phase: string; mode?: string | null };
type Operation = { operationId: string; configurationRevision: number; status: string; errorCode: string | null };
type Observation = { observedAt: string; desiredRevision: number; appliedRevision: number | null; status: string; adapters: { adapterId: string; status: string; addresses: string[] }[]; sessions: Session[] | null; overrideUntil: string | null; selectedAdapters?: Record<string, string> | null; temporarySessionId?: string | null; selectedTrafficModes?: Record<string, string> | null };
type DeviceDetail = {
  online: boolean; configurationDocument: Record<string, unknown> | null;
  snapshot: { scope: Scope; desired: Policy | null; applied: Policy | null; operations: { result: Operation }[];
    lastObservation: Observation | null; lastObservationReceivedAt: string | null; unreconciledAdapters?: Adapter[] | null };
};
type OperationKind = "apply_configuration" | "connect" | "disconnect";
type Rights = { csrf: string; organization: string; canConfigure: boolean; canOperate: boolean; canEnroll: boolean; canOverride: boolean };

const base = "/api/v1/managed-adapters";
const idPattern = /^[A-Za-z0-9_-]{1,64}$/;
const states: Record<string, string> = {
  enrolled: "Enrôlé", revoked: "Révoqué", expired: "Expiré", requested: "Demandé", pending: "En attente",
  applied: "Appliqué", failed: "Échec", present: "Présent", missing: "Manquant", unavailable: "Indisponible",
  connecting: "Connexion", connected: "Connectée", stopping: "Déconnexion", faulted: "Échec"
};
const trafficLabel = (mode: string | null | undefined) =>
  mode === "fullTunnel" ? "Tout Internet IPv4" : mode === "allowedNetworks" ? "Réseaux autorisés" : null;
const label = (state: string) => states[state] ?? "Indisponible";
const urlFor = (client: string) => base + "/" + encodeURIComponent(client);
const wireScope = (scope: Scope) => ({
  organization_id: scope.organizationId, machine_id: scope.machineId, enrollment_id: scope.enrollmentId
});

async function request<T>(url: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(url, { ...options, credentials: "same-origin", cache: "no-store" });
  if (!response.ok) {
    const message = response.status === 403 ? "Action non autorisée." :
      response.status === 409 ? "La révision, la session ou l’enrôlement a changé. Actualisez le poste." :
      "La gestion des postes est indisponible (HTTP " + response.status + ").";
    throw new Error(message);
  }
  return await response.json() as T;
}

export function ManagedAdaptersSection({ csrf, organization, canConfigure, canOperate, canEnroll, canOverride }: Rights) {
  const [devices, setDevices] = useState<Device[] | null>(null);
  const [selected, setSelected] = useState("");
  const [detail, setDetail] = useState<DeviceDetail | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [document, setDocument] = useState("");
  const [disconnect, setDisconnect] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const retry = useRef<{ fingerprint: string; id: string; expiresAt?: string } | null>(null);
  const selectedDevice = devices?.find(device => device.clientId === selected);

  useEffect(() => {
    if (busy) return;
    const timer = window.setInterval(() => setRefresh(value => value + 1), 5000);
    return () => window.clearInterval(timer);
  }, [busy]);

  useEffect(() => {
    const stop = new AbortController();
    void request<{ organization: string; devices: Device[] }>(base, { signal: stop.signal }).then(result => {
      if (stop.signal.aborted) return;
      if (result.organization !== organization || !Array.isArray(result.devices) ||
          result.devices.some(device => !idPattern.test(device.clientId))) throw new Error("Inventaire des postes incohérent.");
      setDevices(result.devices);
    }).catch(reason => { if (!stop.signal.aborted) { setDevices(null); setDetail(null); setError(message(reason)); } });
    return () => stop.abort();
  }, [organization, refresh]);

  const selectedEnrollment = selectedDevice?.state === "enrolled" ? selectedDevice.enrollmentId : "";
  useEffect(() => {
    if (!selected || !selectedEnrollment) return;
    const stop = new AbortController();
    void request<DeviceDetail>(urlFor(selected), { signal: stop.signal }).then(result => {
      if (stop.signal.aborted) return;
      const scope = result.snapshot?.scope;
      if (!scope || scope.organizationId !== organization || scope.machineId !== selected ||
          scope.enrollmentId !== selectedEnrollment) throw new Error("Détail d’un autre poste ou enrôlement.");
      setDetail(result);
    }).catch(reason => {
      if (!stop.signal.aborted) { setDetail(null); setError(message(reason)); }
    });
    return () => stop.abort();
  }, [organization, selected, selectedEnrollment, refresh]);

  function choose(client: string) {
    setSelected(client); setDetail(null); setDocument(""); setDisconnect(false); setError(""); setNotice("");
    setRecoveryCode("");
    retry.current = null;
  }

  async function perform(action: () => Promise<string>) {
    setBusy(true); setError(""); setNotice("");
    try { setNotice(await action()); setDetail(null); setRefresh(value => value + 1); }
    catch (reason) { setError(message(reason)); }
    finally { setBusy(false); }
  }

  const snapshot = selectedDevice?.state === "enrolled" && detail?.snapshot.scope.machineId === selected &&
    detail.snapshot.scope.enrollmentId === selectedEnrollment ? detail.snapshot : null;
  const desired = snapshot?.desired ?? null;
  const applied = snapshot?.applied ?? null;
  const retiredResources = snapshot?.unreconciledAdapters?.filter(adapter =>
    !desired?.adapters.some(current => current.id === adapter.id)) ?? [];
  const revision = desired?.revision;
  const pending = snapshot?.operations.some(item => item.result.status === "pending") ?? false;
  const importContext = { selected, organization, enrollment: selectedEnrollment, revision: desired?.revision,
    canConfigure, pending, draft: document, configuration: detail?.configurationDocument ?? null };
  const latestImportContext = useRef(importContext);
  latestImportContext.current = importContext;
  const candidate = snapshot?.lastObservation;
  const observed = currentManagedObservation(detail?.online === true, snapshot?.lastObservationReceivedAt ?? null,
    candidate?.observedAt ?? null, revision, candidate?.desiredRevision) ? candidate : null;
  const assignments = observed?.appliedRevision === revision ? observed?.selectedAdapters : null;
  const operationsEnabled = canOperate && !!snapshot && Number.isSafeInteger(revision) && !pending && !busy;
  const sessionEnabled = operationsEnabled && applied?.revision === revision && observed?.appliedRevision === revision && observed?.status === "applied";
  const headers = { "Content-Type": "application/json", "X-KVPN-CSRF": csrf };

  function createDraft() {
    if (!snapshot) return;
    if (detail?.configurationDocument) {
      setDocument(JSON.stringify({ ...detail.configurationDocument, revision: (snapshot.desired?.revision ?? 0) + 1 }, null, 2));
    } else {
      setDocument(JSON.stringify({
        version: 1, scope: wireScope(snapshot.scope), revision: 1, adapters: [], profiles: [], always_on_profile_id: null,
        permissions: { use_vpn: false, select_traffic_mode: false, manage_adapters: false, manage_profiles_and_assignments: false, manage_always_on: false },
        override_policy: null
      }, null, 2));
    }
  }

  // Initialize the administration draft from the real signed configuration.
  // Never submit or apply changes automatically: the operator must approve
  // the revision and use the authenticated command workflow.
  useEffect(() => {
    if (!canConfigure || !snapshot || document || !detail?.configurationDocument) return;
    setDocument(JSON.stringify({
      ...detail.configurationDocument,
      revision: (snapshot.desired?.revision ?? 0) + 1
    }, null, 2));
  }, [canConfigure, snapshot, detail, document]);
  async function importAdapterRequest(file: File | null) {
    if (!file) return;
    if (!canConfigure || !snapshot || !desired || pending || !detail?.configurationDocument) {
      setError("Import impossible : rôle administrateur, poste enrôlé et révision stable requis.");
      return;
    }
    setBusy(true);
    setError("");
    setNotice("");
    try {
      if (file.size > 4096) throw new Error("Fichier de demande trop volumineux.");
      const contents = await file.text();
      assertAdapterImportContext(importContext, latestImportContext.current);
      const request = parseAdapterRequest(contents, snapshot.scope, Date.now());
      const draft = prepareAdapterDraft(detail.configurationDocument, snapshot.scope,
        request, crypto.randomUUID(), desired.revision, Date.now(), document);
      setDocument(JSON.stringify(draft, null, 2));
      setNotice("Demande non signée importée : " + request.requestId +
        ". Vérifiez l'enrôlement et le nom du poste, puis approuvez la révision avant publication. Aucun adaptateur n'est créé par cet import.");
    } catch (reason) {
      setError(message(reason));
    } finally { setBusy(false); }
  }
  async function publish() {
    if (!snapshot || !canConfigure) throw new Error("Publication non autorisée.");
    await request(urlFor(selected) + "/configuration", { method: "PUT", headers, body: document });
    return "Configuration enregistrée. L’application attend un ordre.";
  }

  async function downloadEnrollment() {
    if (!snapshot || !canEnroll) throw new Error("Export de l’enrôlement non autorisé.");
    const bundle = await request<{ schema: string; mode: string; scope: Scope; expiresAt: string }>(urlFor(selected) + "/enrollment-file");
    if (bundle.schema !== "kermaria-managed-enrollment-v1" || bundle.mode !== "LAB_ONLY" ||
        bundle.scope.organizationId !== organization || bundle.scope.machineId !== selected ||
        bundle.scope.enrollmentId !== selectedEnrollment || !Number.isFinite(Date.parse(bundle.expiresAt)) || Date.parse(bundle.expiresAt) <= Date.now())
      throw new Error("Fichier d’enrôlement incohérent.");
    const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" }));
    const link = window.document.createElement("a");
    link.href = url; link.download = "kermaria-enrollment-" + selected + ".json"; link.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    return "Fichier public d’enrôlement téléchargé. Importez-le dans WPF sur ce poste avec un administrateur local élevé.";
  }

  async function order(kind: OperationKind, target: Target | null, expected: string | null) {
    if (!snapshot || !operationsEnabled || (kind !== "apply_configuration" && !sessionEnabled))
      throw new Error("Ordre indisponible pour cette révision.");
    const fingerprint = JSON.stringify([selected, snapshot.scope.enrollmentId, revision, kind, target, expected, disconnect]);
    if (retry.current?.fingerprint !== fingerprint) {
      retry.current = { fingerprint, id: crypto.randomUUID(), expiresAt: new Date(Date.now() + 60 * 60 * 1000).toISOString() };
    }
    const attempt = retry.current;
    const reply = await request<Operation>(urlFor(selected) + "/operations", {
      method: "POST", headers: { ...headers, "Idempotency-Key": attempt.id }, body: JSON.stringify({
        version: 1, scope: wireScope(snapshot.scope), id: attempt.id, configuration_revision: revision, kind,
        target: target === null ? null : { adapter_id: target.adapterId, adapter_generation: target.adapterGeneration, profile_id: target.profileId },
        expected_session_id: expected, disconnect_before_apply: !!(disconnect && (kind === "apply_configuration" ||
          kind === "connect" && desired?.profiles.some(profile => profile.id === target?.profileId &&
            (detail?.configurationDocument?.profiles as { id: string; network?: { address_mode?: string } }[] | undefined)
              ?.some(item => item.id === profile.id && item.network?.address_mode === "dhcp")))), expires_at: attempt.expiresAt
      })
    });
    if (reply.operationId !== attempt.id || reply.configurationRevision !== revision) throw new Error("Résultat d’un autre ordre.");
    retry.current = null;
    return reply.status === "pending" ? "Ordre en attente d’un résultat du poste." : "Résultat relu · " + label(reply.status);
  }

  function enroll(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const values = new FormData(event.currentTarget);
    const client = String(values.get("client"));
    const certificate = String(values.get("certificate"));
    const expiration = String(values.get("expiresAt"));
    void perform(async () => {
      if (!idPattern.test(client)) throw new Error("Identifiant de poste invalide.");
      const expires = new Date(expiration).toISOString();
      const fingerprint = JSON.stringify(["enroll", client, certificate, expires]);
      if (retry.current?.fingerprint !== fingerprint) retry.current = { fingerprint, id: crypto.randomUUID() };
      await request(urlFor(client) + "/enrollment/" + retry.current.id, {
        method: "PUT", headers, body: JSON.stringify({ certificate_request_id: certificate, expires_at: expires })
      });
      choose(client);
      return "Enrôlement enregistré.";
    });
  }

  return <section className="panel" aria-labelledby="managed-adapter-title">
    <div className="panel-heading">
      <h2 id="managed-adapter-title">Postes et adaptateurs administrés</h2>
      <button className="secondary" disabled={busy} onClick={() => { setError(""); setRefresh(value => value + 1); }}>Actualiser</button>
    </div>
    {error ? <p role="alert" className="panel-note">{error}</p> : null}
    {notice ? <p role="status" className="panel-note">{notice}</p> : null}
    {devices === null ? <p className="panel-note">{error ? "Inventaire indisponible." : "Lecture des postes…"}</p> :
      <label className="panel-note">Poste <select value={selected} disabled={busy} onChange={event => choose(event.target.value)}>
        <option value="">Sélectionner un poste</option>
        {devices.map(device => <option key={device.clientId} value={device.clientId}>
          {device.clientId} · {device.online ? "En ligne" : label(device.state)}
        </option>)}
      </select></label>}
    {canEnroll ? <details className="panel-note"><summary>Enrôler un poste</summary>
      <form onSubmit={enroll}>
        <label>Identifiant du poste <input name="client" required maxLength={64} /></label>
        <label>Demande de certificat approuvée <input name="certificate" required maxLength={36} /></label>
        <label>Expiration <input name="expiresAt" type="datetime-local" required /></label>
        <button className="secondary" disabled={busy}>Enrôler</button>
      </form>
    </details> : null}
    {snapshot && canEnroll ? <p className="panel-note"><button className="secondary" disabled={busy}
      onClick={() => void perform(downloadEnrollment)}>Télécharger le fichier d’enrôlement</button></p> : null}
    {selectedDevice?.state === "enrolled" && canEnroll ? <p className="panel-note"><button className="secondary" disabled={busy}
      onClick={() => {
        if (window.confirm("Révoquer l’enrôlement de " + selected + " ?")) void perform(async () => {
          await request(urlFor(selected) + "/enrollment/" + selectedEnrollment, { method: "DELETE", headers });
          setDetail(null);
          return "Enrôlement révoqué.";
        });
      }}>Révoquer l’enrôlement</button></p> : null}
    {canOverride && window.location.protocol === "https:" ? <details className="panel-note"><summary>Identifiants de dérogation</summary>
      <form onSubmit={event => {
        event.preventDefault();
        const values = new FormData(event.currentTarget);
        const version = Number(values.get("revision"));
        const password = String(values.get("password"));
        event.currentTarget.reset();
        void perform(async () => {
          if (!Number.isSafeInteger(version) || version <= 0) throw new Error("Révision invalide.");
          await request(base + "/override-password/" + version, { method: "PUT", headers, body: JSON.stringify({ password }) });
          return "Vérificateur du parc enregistré. Les postes le reçoivent selon leur politique.";
        });
      }}>
        <label>Révision du mot de passe <input name="revision" type="number" min={1} step={1} required /></label>
        <label>Mot de passe du parc <input name="password" type="password" minLength={12} maxLength={128} pattern="[A-Za-z0-9]{12,128}" autoComplete="new-password" required /></label>
        <button className="secondary" disabled={busy}>Enregistrer le mot de passe</button>
      </form>
      {selectedDevice?.state === "enrolled" ? <form onSubmit={event => {
        event.preventDefault();
        const version = Number(new FormData(event.currentTarget).get("revision"));
        void perform(async () => {
          if (!Number.isSafeInteger(version) || version <= 0) throw new Error("Révision invalide.");
          const result = await request<{ revision: number; code: string }>(urlFor(selected) + "/override-recovery/" + version, {
            method: "POST", headers
          });
          if (result.revision !== version || !/^[A-F0-9]{32}$/.test(result.code)) throw new Error("Code de secours incohérent.");
          setRecoveryCode(result.code);
          return "Code émis pour ce poste. Il est affiché une seule fois.";
        });
      }}>
        <label>Révision du code de secours <input name="revision" type="number" min={1} step={1} required /></label>
        <button className="secondary" disabled={busy}>Émettre le code de secours du poste</button>
      </form> : null}
      {recoveryCode ? <p><code>{recoveryCode}</code> <button className="secondary" onClick={() => setRecoveryCode("")}>Masquer</button></p> : null}
    </details> : null}

    {snapshot ? <>
      <p className="panel-note">{detail?.online ? "Canal en ligne" : "Canal hors ligne"} · Révision demandée {revision ?? "—"} ·
        Dernière révision acquittée dans le journal {applied?.revision ?? "—"} · {managedRevisionStatus(revision, applied?.revision ?? null, observed ?? null)}</p>
      {observed?.overrideUntil ? <p className="panel-note">Dérogation relevée jusqu’à {new Date(observed.overrideUntil).toLocaleString("fr-FR")}</p> : null}
      {snapshot.lastObservationReceivedAt ? <p className="panel-note">Dernier relevé reçu {new Date(snapshot.lastObservationReceivedAt).toLocaleString("fr-FR")}</p> : null}
      {desired ? <div className="table-wrap"><table><thead><tr>
        <th>Carte</th><th>État Windows</th><th>Adresses</th><th>Profils et sessions</th>
      </tr></thead><tbody>
        {desired.adapters.map(adapter => {
          const native = observed?.adapters.find(item => item.adapterId === adapter.id);
          const session = observed?.sessions?.find(item => item.target.adapterId === adapter.id);
          const temporary = session?.id === observed?.temporarySessionId ? session : undefined;
          return <tr key={adapter.id}><td>{adapter.name} · {adapter.kind.toUpperCase()}{(adapter.mac_hex ?? adapter.macHex) ? <div><small>MAC déclarée : {adapter.mac_hex ?? adapter.macHex}</small></div> : null}</td>
            <td>{label(native?.status ?? "unavailable")}</td><td>{native?.addresses.join(", ") || "—"}</td>
            <td>{temporary ? <div>
              {applied?.profiles.find(profile => profile.id === temporary.target.profileId)?.name ?? "Profil provisionné"}
              {" · Session temporaire · " + label(temporary.phase)}
              {trafficLabel(temporary.mode) ? " · " + trafficLabel(temporary.mode) : ""}
              {canOperate ? <button className="secondary" disabled={!sessionEnabled}
                onClick={() => void perform(() => order("disconnect", temporary.target, temporary.id))}>Déconnecter</button> : null}
            </div> : null}{desired.profiles.filter(profile => (assignments?.[profile.id] ?? profile.adapterId) === adapter.id && profile.id !== temporary?.target.profileId).map(profile => <div key={profile.id}>
              {profile.name}{desired.alwaysOnProfileId === profile.id ? " · Always On" : ""}
              {session?.target.profileId === profile.id ? " · " + label(session.phase) : ""}
              {session?.target.profileId === profile.id && trafficLabel(session.mode) ? " · " + trafficLabel(session.mode) : ""}
              {trafficLabel(observed?.selectedTrafficModes?.[profile.id] ?? profile.defaultTrafficMode)
                ? <small> · Prochaine connexion {trafficLabel(observed?.selectedTrafficModes?.[profile.id] ?? profile.defaultTrafficMode)}</small> : null}
              {canOperate ? session?.target.profileId === profile.id ?
                <button className="secondary" disabled={!sessionEnabled} onClick={() => void perform(() => order("disconnect", session.target, session.id))}>Déconnecter</button> :
                <button className="secondary" disabled={!sessionEnabled || !!session || !!observed?.sessions?.some(item => item.target.profileId === profile.id)}
                  onClick={() => void perform(() => order("connect", { adapterId: adapter.id, adapterGeneration: adapter.generation, profileId: profile.id }, null))}>Connecter</button> : null}
            </div>)}</td></tr>;
        })}
        {!desired.adapters.length ? <tr><td colSpan={4}>Aucune carte demandée.</td></tr> : null}
      </tbody></table></div> : null}
      {retiredResources.length ? <div className="table-wrap"><table>
        <caption>Ressources d’une application incomplète — retrait à vérifier</caption>
        <thead><tr><th>Carte</th><th>État Windows</th><th>Adresses</th></tr></thead><tbody>
          {retiredResources.map(adapter => {
            const native = observed?.adapters.find(current => current.adapterId === adapter.id);
            return <tr key={adapter.id}><td>{adapter.name} · {adapter.kind.toUpperCase()}{(adapter.mac_hex ?? adapter.macHex) ? <div><small>MAC déclarée : {adapter.mac_hex ?? adapter.macHex}</small></div> : null}</td>
              <td>{label(native?.status ?? "unavailable")}</td><td>{native?.addresses.join(", ") || "—"}</td></tr>;
          })}
        </tbody></table></div> : null}
      {canConfigure ? <details className="panel-note" open key={selected}><summary>Ajouter / retirer des cartes VPN L2/L3 et gérer les profils</summary>
        <p>Depuis la console : préparez une nouvelle révision, choisissez Ajouter une carte L2/L3, publiez, puis demandez son application. Vérifiez ensuite l adaptateur réellement créé sur Windows. Un brouillon non publié ne crée aucune carte.</p>
        <button className="secondary" disabled={busy} onClick={createDraft}>Charger le brouillon</button>
        <label>Importer une demande WPF de carte L2/L3
          <input type="file" accept=".json,application/json" disabled={busy || pending}
            onChange={event => { const file = event.currentTarget.files?.[0] ?? null;
              event.currentTarget.value = ""; void importAdapterRequest(file); }} />
        </label>
        <p className="panel-note">Le fichier WPF est une demande déclarative non signée, jamais une preuve d'identité. L'administrateur vérifie l'enrôlement, publie une nouvelle révision et commande son application.</p>
        <form onSubmit={event => { event.preventDefault(); void perform(publish); }}>
          <ManagedConfigurationEditor key={selectedEnrollment} value={document} onChange={setDocument} disabled={busy || pending} currentRevision={revision ?? 0} />
          <details><summary>Document avancé</summary><label>Document JSON <textarea rows={12} value={document} maxLength={1048576} onChange={event => setDocument(event.target.value)} required /></label></details>
          <button className="primary" disabled={busy || pending || !document.trim()}>Publier la configuration</button>
        </form>
      </details> : null}
      {canOperate && desired ? <div className="panel-note">
        <label><input type="checkbox" checked={disconnect} onChange={event => setDisconnect(event.target.checked)} /> Autoriser la déconnexion avant application, ou la suspension des autres sessions pendant l’acquisition DHCP</label>
        <button className="secondary" disabled={!operationsEnabled} onClick={() => void perform(() => order("apply_configuration", null, null))}>Mettre l’application en attente</button>
      </div> : null}
      {snapshot.operations.length ? <div className="table-wrap"><table><thead><tr><th>Ordre</th><th>Révision</th><th>Résultat du poste</th></tr></thead><tbody>
        {snapshot.operations.slice(-10).reverse().map(({ result }) => <tr key={result.operationId}><td>{result.operationId}</td><td>{result.configurationRevision}</td><td>{label(result.status)}{result.errorCode ? " · " + result.errorCode : ""}</td></tr>)}
      </tbody></table></div> : null}
    </> : selectedDevice?.state === "enrolled" && !error ? <p className="panel-note">Lecture du poste…</p> : null}
  </section>;
}

function message(reason: unknown) {
  return reason instanceof Error ? reason.message : "Gestion des adaptateurs indisponible.";
}
